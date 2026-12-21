/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024, 2026 Lennert Buytenhek
 *
 * This library is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version
 * 2.1 as published by the Free Software Foundation.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License version 2.1 for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License version 2.1 along with this library; if not, write to the
 * Free Software Foundation, Inc., 51 Franklin Street - Fifth Floor,
 * Boston, MA 02110-1301, USA.
 */

use std::{
    io::{Error, ErrorKind},
    os::fd::AsRawFd,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use openssl::{
    pkey::{PKey, Private},
    ssl::{
        Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslOptions, SslVerifyMode,
        SslVersion,
    },
    x509::{X509, X509Ref},
};
use rand::Rng;
use tokio::{io::BufReader, net::TcpStream, time, time::timeout};
use tokio_openssl::SslStream;
use tracing::{debug, info, warn};

use crate::{
    ConfigPeerType, NodeId,
    dgp::instance::DgpInstance,
    tconn::{
        ALPN_PROTOCOLS, HANDSHAKE_TIMEOUT, alpn::TconnProtocol, bridge_tun, key_ids, rtt_monitor,
        tconn_mtu, verify_callback,
    },
    tun,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[allow(clippy::too_many_arguments)]
pub async fn connect(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificates: Arc<[X509]>,
    dgp_instance: DgpInstance,
    name: Arc<str>,
    hostname: Arc<str>,
    key_id: NodeId,
    config_peer_type: ConfigPeerType,
) -> ! {
    loop {
        if let Err(err) = try_connect(
            &local_id,
            &pkey,
            &x509_certificates,
            &dgp_instance,
            &name,
            &hostname,
            &key_id,
            config_peer_type,
        )
        .await
        {
            warn!(
                ?local_id,
                %name,
                %hostname,
                ?key_id,
                ?config_peer_type,
                ?err,
                "error connecting"
            );
        }

        let sleep_duration = Duration::from_millis(rand::thread_rng().gen_range(900..=1100));

        time::sleep(sleep_duration).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn try_connect(
    local_id: &NodeId,
    pkey: &Arc<PKey<Private>>,
    x509_certificates: &Arc<[X509]>,
    dgp_instance: &DgpInstance,
    name: &Arc<str>,
    hostname: &Arc<str>,
    key_id: &NodeId,
    config_peer_type: ConfigPeerType,
) -> Result<(), Error> {
    debug!(
        ?local_id,
        %name,
        %hostname,
        ?key_id,
        ?config_peer_type,
        "connecting"
    );

    let stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(&**hostname))
        .await
        .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
    {
        Ok(stream) => stream,
        Err(err) => {
            debug!(
                ?local_id,
                %name,
                %hostname,
                ?key_id,
                ?config_peer_type,
                ?err,
                "connection error"
            );

            return Ok(());
        }
    };

    debug!(
        ?local_id,
        %name,
        %hostname,
        ?key_id,
        ?config_peer_type,
        "connected"
    );

    stream.set_nodelay(true)?;

    let ssl_ctx = client_ssl_context(pkey, x509_certificates, *key_id)?;
    let ssl = Ssl::new(&ssl_ctx)?;

    let stream = BufReader::with_capacity(65536, stream);

    let mut tls_stream = SslStream::new(ssl, stream)?;

    if let Err(err) = timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut tls_stream).connect())
        .await
        .map(|connect_ret| {
            // map Result<(), ssl::Error> to Result<(), io::Error>
            connect_ret.map_err(|err| Error::other(format!("{}", err)))
        })
        .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
    {
        debug!(
            ?local_id,
            %name,
            %hostname,
            ?key_id,
            ?config_peer_type,
            ?err,
            "error performing TLS handshake"
        );

        return Ok(());
    }

    let tconn_protocol = TconnProtocol::from_bytes(tls_stream.ssl().selected_alpn_protocol());

    let leaf_key_id = NodeId::from_pkey(
        &tls_stream
            .ssl()
            .peer_certificate()
            .unwrap()
            .public_key()
            .unwrap(),
    )
    .unwrap();

    debug!(
        ?local_id,
        %name,
        %hostname,
        ?leaf_key_id,
        ?key_id,
        ?config_peer_type,
        ?tconn_protocol,
        "TLS handshake complete"
    );

    let raw_fd = tls_stream.get_ref().get_ref().as_raw_fd();

    let tun = tun::new("dvpn%d", tconn_mtu(raw_fd, tconn_protocol), local_id)?;

    let ifindex = tun.index().unwrap();

    debug!(
        ?local_id,
        %name,
        %hostname,
        ?leaf_key_id,
        ?key_id,
        ?config_peer_type,
        itf = tun.name(),
        ifindex,
        "created tun interface"
    );

    let (ingress_filter_rx, peer_interface_handle) = dgp_instance
        .new_peer_interface(
            ifindex,
            tun.name(),
            &leaf_key_id,
            name,
            true,
            config_peer_type,
        )
        .await;

    tokio::select! {
        ret = bridge_tun(tls_stream, &tun, tconn_protocol, ingress_filter_rx) => {
            if let Err(err) = ret {
                debug!(
                    ?local_id,
                    %name,
                    %hostname,
                    ?leaf_key_id,
                    ?key_id,
                    ?config_peer_type,
                    itf = tun.name(),
                    ?err,
                    "tun bridging error"
                );
            }
        },
        _ = rtt_monitor(
            raw_fd,
            &peer_interface_handle,
            |previous_metric, metric, removed_sample, rtts| {
                info!(
                    ?local_id,
                    %name,
                    %hostname,
                    ?leaf_key_id,
                    ?key_id,
                    ?config_peer_type,
                    itf = tun.name(),
                    previous_metric,
                    metric,
                    removed_sample,
                    ?rtts,
                    "updating peer metric"
                );
            },
        ) => {},
    }

    Ok(())
}

fn client_ssl_context(
    key: &PKey<Private>,
    x509_certificates: &[X509],
    expected_key_id: NodeId,
) -> Result<SslContext, Error> {
    let mut builder = SslContextBuilder::new(SslMethod::tls_client())?;

    builder.set_verify_callback(
        SslVerifyMode::PEER,
        move |preverify_ok, x509_store_context| {
            if !verify_callback(preverify_ok, x509_store_context) {
                info!(
                    %expected_key_id,
                    preverify_ok,
                    current_cert =
                        x509_store_context
                            .chain()
                            .unwrap()
                            .iter()
                            .position(|cert| std::ptr::eq(
                                cert,
                                x509_store_context.current_cert().unwrap()
                            )),
                    error = ?x509_store_context.error(),
                    error_depth = x509_store_context.error_depth(),
                    "error verifying certificate chain"
                );

                return false;
            }

            let chain = x509_store_context.chain().unwrap();

            if preverify_ok
                && std::ptr::eq(
                    x509_store_context.current_cert().unwrap(),
                    chain.get(0).unwrap(),
                )
            {
                match key_ids(&chain.into_iter().collect::<Vec<&X509Ref>>()) {
                    Err(err) => {
                        info!(
                            %expected_key_id,
                            ?err,
                            "error mapping certificate chain to NodeIds"
                        );

                        return false;
                    }
                    Ok(key_ids) => {
                        if !key_ids.contains(&expected_key_id) {
                            warn!(
                                ?expected_key_id,
                                ?key_ids,
                                "peer presented unexpected public key"
                            );

                            return false;
                        }
                    }
                }
            }

            true
        },
    );

    builder.set_mode(
        SslMode::RELEASE_BUFFERS
            | SslMode::AUTO_RETRY
            | SslMode::ACCEPT_MOVING_WRITE_BUFFER
            | SslMode::ENABLE_PARTIAL_WRITE,
    );

    builder.set_options(
        (SslOptions::ALL
            | SslOptions::NO_COMPRESSION
            | SslOptions::NO_SSL_MASK
            | SslOptions::NO_RENEGOTIATION)
            & !SslOptions::NO_TLSV1_3,
    );

    builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;

    builder.set_private_key(key)?;

    builder.set_certificate(x509_certificates[0].as_ref())?;

    for x509_certificate in x509_certificates.iter().skip(1) {
        builder.add_extra_chain_cert(x509_certificate.clone())?;
    }

    builder.set_ciphersuites("TLS_AES_256_GCM_SHA384")?;

    builder.set_alpn_protos(ALPN_PROTOCOLS)?;

    Ok(builder.build())
}

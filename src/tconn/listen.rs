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
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use openssl::{
    pkey::{PKey, Private},
    ssl::{
        AlpnError, Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslOptions,
        SslVerifyMode, SslVersion, select_next_proto,
    },
    x509::{X509, X509Ref},
};
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tokio_openssl::SslStream;
use tracing::{Span, debug, field, info, instrument, warn};

use crate::{
    ConfigListenEntries, NodeId,
    dgp::instance::DgpInstance,
    set_thread_name,
    tconn::{
        ALPN_PROTOCOLS, ArcTcpStream, HANDSHAKE_TIMEOUT, alpn::TconnProtocol, bridge_tun, key_ids,
        rtt_monitor, tconn_mtu, verify_callback,
    },
    threaded_spawn, tun,
};

#[allow(clippy::too_many_arguments)]
#[instrument(
    level = "info",
    skip(local_id, pkey, x509_certificates, dgp_instance, configured_peers)
)]
pub async fn listen(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificates: Arc<[X509]>,
    dgp_instance: DgpInstance,
    listen_addr: SocketAddr,
    configured_peers: Arc<Mutex<ConfigListenEntries>>,
) -> ! {
    let listener = loop {
        match TcpListener::bind(&listen_addr).await {
            Ok(listener) => break listener,
            Err(err) => {
                warn!(?err, "error opening listening tconn socket, retrying");

                sleep(Duration::from_secs(1)).await;
            }
        }
    };

    debug!("listening for tconn connections");

    loop {
        match listener.accept().await {
            Ok((stream, remote_addr)) => {
                let pkey = pkey.clone();
                let x509_certificates = x509_certificates.clone();
                let dgp_instance = dgp_instance.clone();
                let configured_peers = configured_peers.clone();

                // TODO: save join handle somewhere
                threaded_spawn(format!("{}", remote_addr), move || {
                    incoming_connection(
                        local_id,
                        pkey,
                        x509_certificates,
                        dgp_instance,
                        stream,
                        remote_addr,
                        configured_peers,
                    )
                })
                .await;
            }
            Err(err) => {
                info!(?err, "error accepting tconn connection");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[instrument(
    level = "info",
    skip(
        local_id,
        pkey,
        x509_certificates,
        dgp_instance,
        stream,
        configured_peers
    )
)]
async fn incoming_connection(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificates: Arc<[X509]>,
    dgp_instance: DgpInstance,
    stream: TcpStream,
    remote_addr: SocketAddr,
    configured_peers: Arc<Mutex<ConfigListenEntries>>,
) {
    if let Err(err) = inner(
        local_id,
        pkey,
        x509_certificates,
        dgp_instance,
        stream,
        configured_peers,
    )
    .await
    {
        warn!(?err, "error handling incoming connection");
    }
}

#[allow(clippy::too_many_arguments)]
#[instrument(
    level = "info",
    skip_all,
    fields(
        tconn_protocol = field::Empty,
        key_ids = field::Empty,
        name = field::Empty,
        peer_type = field::Empty,
        ifindex = field::Empty,
        itf = field::Empty
    )
)]
async fn inner(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificates: Arc<[X509]>,
    dgp_instance: DgpInstance,
    stream: TcpStream,
    configured_peers: Arc<Mutex<ConfigListenEntries>>,
) -> Result<(), Error> {
    debug!(
        configured_peers = ?configured_peers.lock().unwrap(),
        "handling incoming connection"
    );

    stream.set_nodelay(true)?;

    let ssl_ctx = server_ssl_context(&pkey, &x509_certificates, configured_peers.clone())?;
    let ssl = Ssl::new(&ssl_ctx)?;

    let arc_tcp_stream = Arc::new(stream);

    let stream = BufReader::with_capacity(65536, ArcTcpStream::new(&arc_tcp_stream));

    let mut tls_stream = SslStream::new(ssl, stream)?;

    if let Err(err) = timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut tls_stream).accept())
        .await
        .map(|accept_ret| {
            // map Result<(), ssl::Error> to Result<(), io::Error>
            accept_ret.map_err(|err| Error::other(format!("{}", err)))
        })
        .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
    {
        debug!(?err, "error performing TLS handshake");

        return Ok(());
    }

    let tconn_protocol = TconnProtocol::from_bytes(tls_stream.ssl().selected_alpn_protocol());

    Span::current().record("tconn_protocol", field::debug(&tconn_protocol));

    let key_ids = tls_stream
        .ssl()
        .verified_chain()
        .unwrap()
        .into_iter()
        .map(|cert| NodeId::from_pkey(&cert.public_key().unwrap()).unwrap())
        .collect::<Vec<NodeId>>();

    Span::current().record("key_ids", field::debug(&key_ids));

    let name_config_peer_type = {
        let configured_peers = configured_peers.lock().unwrap();

        key_ids
            .iter()
            .find_map(|key_id| configured_peers.get(key_id).cloned())
    };

    let Some((name, config_peer_type)) = name_config_peer_type else {
        info!(
            configured_peers = ?configured_peers.lock().unwrap(),
            "can't find peer entry after TLS handshake complete"
        );

        return Ok(());
    };

    Span::current().record("name", field::debug(&name));

    Span::current().record("config_peer_type", field::debug(&config_peer_type));

    debug!("TLS handshake complete");

    set_thread_name(&*name);

    let tun = tun::new(
        "dvpn%d",
        tconn_mtu(&arc_tcp_stream, tconn_protocol),
        &local_id,
    )?;

    let ifindex = tun.index().unwrap();
    Span::current().record("ifindex", ifindex);

    Span::current().record("itf", tun.name());

    debug!("created tun interface");

    let (ingress_filter_rx, peer_interface_handle) = dgp_instance
        .new_peer_interface(
            ifindex,
            tun.name(),
            &key_ids[0],
            &name,
            false,
            config_peer_type,
        )
        .await;

    tokio::select! {
        ret = bridge_tun(tls_stream, &tun, tconn_protocol, ingress_filter_rx) => {
            if let Err(err) = ret {
                debug!(?err, "tun bridging error");
            }
        },
        _ = rtt_monitor(
            arc_tcp_stream.clone(),
            &peer_interface_handle,
            |previous_metric, metric, removed_sample, rtts| {
                info!(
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

fn server_ssl_context(
    key: &PKey<Private>,
    x509_certificates: &[X509],
    configured_peers: Arc<Mutex<ConfigListenEntries>>,
) -> Result<SslContext, Error> {
    let mut builder = SslContextBuilder::new(SslMethod::tls_server())?;

    builder.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        move |preverify_ok, x509_store_context| {
            if !verify_callback(preverify_ok, x509_store_context) {
                info!(
                    configured_peers = ?configured_peers.lock().unwrap(),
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
                            configured_peers = ?configured_peers.lock().unwrap(),
                            ?err,
                            "error mapping certificate chain to NodeIds"
                        );

                        return false;
                    }
                    Ok(key_ids) => {
                        let configured_peers = configured_peers.lock().unwrap();

                        if !key_ids
                            .iter()
                            .any(|key_id| configured_peers.contains_key(key_id))
                        {
                            warn!(
                                ?configured_peers,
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

    builder.set_alpn_select_callback(|_ssl_ref, client_protos| {
        select_next_proto(ALPN_PROTOCOLS, client_protos).ok_or(AlpnError::ALERT_FATAL)
    });

    Ok(builder.build())
}

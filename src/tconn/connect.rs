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
    x509::X509,
};
use rand::Rng;
use tokio::{io::BufReader, net::TcpStream, time, time::timeout};
use tokio_openssl::SslStream;
use tracing::{debug, info, warn};

use crate::{
    NodeId,
    dgp::instance::DgpInstance,
    lsa::valid::PeerType,
    tconn::{
        ALPN_PROTOCOLS, HANDSHAKE_TIMEOUT, alpn::TconnProtocol, bridge_tun, rtt_monitor, tconn_mtu,
    },
    tun,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[allow(clippy::too_many_arguments)]
pub async fn connect(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificate: Arc<X509>,
    dgp_instance: DgpInstance,
    name: String,
    hostname: String,
    peer_id: NodeId,
    peer_type: PeerType,
) -> Result<(), Error> {
    loop {
        debug!(
            ?local_id,
            name,
            hostname,
            ?peer_id,
            ?peer_type,
            "connecting"
        );

        match timeout(CONNECT_TIMEOUT, TcpStream::connect(&hostname))
            .await
            .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
        {
            Err(err) => {
                debug!(
                    ?local_id,
                    name,
                    hostname,
                    ?peer_id,
                    ?peer_type,
                    ?err,
                    "connection error"
                );
            }
            Ok(stream) => {
                debug!(?local_id, name, hostname, ?peer_id, ?peer_type, "connected");

                stream.set_nodelay(true)?;

                let ssl_ctx = client_ssl_context(&pkey, &x509_certificate, peer_id)?;
                let ssl = Ssl::new(&ssl_ctx)?;

                let stream = BufReader::with_capacity(65536, stream);

                let mut tls_stream = SslStream::new(ssl, stream)?;

                match timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut tls_stream).connect())
                    .await
                    .map(|connect_ret| {
                        // map Result<(), ssl::Error> to Result<(), io::Error>
                        connect_ret.map_err(|err| Error::other(format!("{}", err)))
                    })
                    .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
                {
                    Err(err) => {
                        debug!(
                            ?local_id,
                            name,
                            hostname,
                            ?peer_id,
                            ?peer_type,
                            ?err,
                            "error performing TLS handshake"
                        );
                    }
                    Ok(_) => {
                        let tconn_protocol =
                            TconnProtocol::from_bytes(tls_stream.ssl().selected_alpn_protocol());

                        debug!(
                            ?local_id,
                            name,
                            hostname,
                            ?peer_id,
                            ?peer_type,
                            ?tconn_protocol,
                            "TLS handshake complete"
                        );

                        let raw_fd = tls_stream.get_ref().get_ref().as_raw_fd();

                        let tun = tun::new("dvpn%d", tconn_mtu(raw_fd, tconn_protocol), &local_id)?;

                        let ifindex = tun.index().unwrap();

                        debug!(
                            ?local_id,
                            name,
                            hostname,
                            ?peer_id,
                            ?peer_type,
                            itf = tun.name(),
                            ifindex,
                            "created tun interface"
                        );

                        // This must be declared before peer_guard, so that peer_guard
                        // is dropped first in case this Future is cancelled.
                        let mut tconn_shutdown_feedback_tx = None;

                        // tconn_shutdown_rx must be declared before peer_guard, so that
                        // peer_guard is dropped first in case this Future is cancelled.
                        let (ingress_filter_rx, tconn_shutdown_rx, mut peer_guard) = dgp_instance
                            .new_direct_peer(&name, &peer_id, tun.name(), ifindex, true, peer_type)
                            .await;

                        tokio::select! {
                            ret = tconn_shutdown_rx => {
                                tconn_shutdown_feedback_tx = Some(ret);
                            },
                            ret = bridge_tun(tls_stream, &tun, tconn_protocol, ingress_filter_rx) => {
                                if let Err(err) = ret {
                                    debug!(
                                        ?local_id,
                                        name,
                                        hostname,
                                        ?peer_id,
                                        ?peer_type,
                                        itf = tun.name(),
                                        ?err,
                                        "tun bridging error"
                                    );
                                }
                            },
                            _ = rtt_monitor(
                                raw_fd,
                                &mut peer_guard,
                                |previous_metric, metric, removed_sample, rtts| {
                                    info!(
                                        ?local_id,
                                        name,
                                        hostname,
                                        ?peer_id,
                                        ?peer_type,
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

                        peer_guard.drop_async().await;

                        // If we terminate this connection normally, we don't want
                        // tconn_shutdown_feedback_tx dropped until after
                        // peer_guard.drop_async() completes.
                        drop(tconn_shutdown_feedback_tx);
                    }
                }
            }
        }

        let sleep_duration = Duration::from_millis(rand::thread_rng().gen_range(900..=1100));

        time::sleep(sleep_duration).await;
    }
}

fn client_ssl_context(
    key: &PKey<Private>,
    x509_certificate: &X509,
    expected_peer_id: NodeId,
) -> Result<SslContext, Error> {
    let mut builder = SslContextBuilder::new(SslMethod::tls_client())?;

    builder.set_verify_callback(
        SslVerifyMode::PEER,
        move |_verify_ok, x509_store_context| {
            let Some(chain) = x509_store_context.chain() else {
                info!(
                    ?expected_peer_id,
                    "verification callback called with no certificate chain"
                );
                return false;
            };

            if chain.len() != 1 {
                info!(
                    ?expected_peer_id,
                    len = chain.len(),
                    "verification callback called with unexpected certificate count",
                );
                return false;
            }

            let Ok(public_key) = chain[0].public_key() else {
                info!(
                    ?expected_peer_id,
                    "peer presented certificate with no public key"
                );
                return false;
            };

            let Ok(peer_id) = NodeId::from_pkey(&public_key) else {
                info!(
                    ?expected_peer_id,
                    "peer presented public key that does not map to a NodeId"
                );
                return false;
            };

            if peer_id != expected_peer_id {
                warn!(
                    ?peer_id,
                    ?expected_peer_id,
                    "peer presented unexpected public key"
                );
                return false;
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

    builder.set_certificate(x509_certificate)?;

    builder.set_ciphersuites("TLS_AES_256_GCM_SHA384")?;

    builder.set_alpn_protos(ALPN_PROTOCOLS)?;

    Ok(builder.build())
}

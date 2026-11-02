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
    ffi::CString,
    io::{Error, ErrorKind},
    os::fd::AsRawFd,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use libc::if_nametoindex;
use openssl::{
    pkey::{PKey, Private},
    ssl::{
        Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslOptions, SslVerifyMode,
        SslVersion,
    },
    x509::X509,
};
use rand::Rng;
use tokio::{
    io::BufReader,
    net::TcpStream,
    time,
    time::{sleep, timeout},
};
use tokio_openssl::SslStream;
use tracing::{debug, info, warn};

use crate::{
    NodeId,
    config::PeerType,
    dgp::DgpTask,
    tconn::{HANDSHAKE_TIMEOUT, bridge_tun, tcp_rtt},
    tun,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub async fn connect(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificate: Arc<X509>,
    dgp_task: DgpTask,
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

                let raw_fd = stream.as_raw_fd();

                let ssl_ctx = client_ssl_context(&pkey, &x509_certificate, peer_id)?;
                let ssl = Ssl::new(&ssl_ctx)?;

                let stream = BufReader::new(stream);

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
                        debug!(
                            ?local_id,
                            name,
                            hostname,
                            ?peer_id,
                            ?peer_type,
                            "TLS handshake complete"
                        );

                        let itf = tun::new("dvpn%d", 1448, &local_id)?;

                        let ifindex = unsafe { if_nametoindex(CString::new(itf.name())?.as_ptr()) };

                        // TODO: make this non-lethal
                        assert_ne!(ifindex, 0);

                        debug!(
                            ?local_id,
                            name,
                            hostname,
                            ?peer_id,
                            ?peer_type,
                            itf = itf.name(),
                            ifindex,
                            "created tun interface"
                        );

                        // This must be declared before peer_guard, so that peer_guard
                        // is dropped first in case this Future is cancelled.
                        let mut tconn_shutdown_feedback_tx = None;

                        // tconn_shutdown_rx must be declared before peer_guard, so that
                        // peer_guard is dropped first in case this Future is cancelled.
                        let (tconn_shutdown_rx, mut peer_guard) = dgp_task
                            .new_direct_peer(&name, &peer_id, itf.name(), ifindex, true, peer_type)
                            .await;

                        tokio::select! {
                            ret = tconn_shutdown_rx => {
                                tconn_shutdown_feedback_tx = Some(ret);
                            },
                            ret = bridge_tun(tls_stream, &itf) => {
                                if let Err(err) = ret {
                                    debug!(
                                        ?local_id,
                                        name,
                                        hostname,
                                        ?peer_id,
                                        ?peer_type,
                                        itf = itf.name(),
                                        ?err,
                                        "tun bridging error"
                                    );
                                }
                            },
                            _ = async {
                                sleep(Duration::from_secs(5)).await;

                                loop {
                                    let rtt = tcp_rtt(raw_fd).unwrap();

                                    let previous_metric = peer_guard.update_metric(rtt);

                                    if previous_metric != rtt {
                                        info!(
                                            ?local_id,
                                            name,
                                            hostname,
                                            ?peer_id,
                                            ?peer_type,
                                            itf = itf.name(),
                                            previous_metric,
                                            rtt,
                                            "updating peer RTT"
                                        );
                                    }

                                    sleep(Duration::from_secs(60)).await;
                                }
                            } => { },
                        }

                        peer_guard.sync_stop_dgp().await;

                        // If we terminate this connection normally, we don't want
                        // tconn_shutdown_feedback_tx dropped until after
                        // peer_guard.sync_stop_dgp() completes.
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
        (SslOptions::ALL | SslOptions::NO_COMPRESSION | SslOptions::NO_SSL_MASK)
            & !SslOptions::NO_TLSV1_3,
    );

    builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;

    builder.set_private_key(key)?;

    builder.set_certificate(x509_certificate)?;

    builder.set_ciphersuites("TLS_AES_256_GCM_SHA384")?;

    Ok(builder.build())
}

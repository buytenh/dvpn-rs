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
    collections::BTreeMap,
    ffi::CString,
    io::{Error, ErrorKind},
    net::SocketAddr,
    os::fd::AsRawFd,
    pin::Pin,
    sync::{Arc, Mutex},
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
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    spawn,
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

pub async fn listen(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificate: Arc<X509>,
    dgp_task: DgpTask,
    local_addr: SocketAddr,
    configured_peers: Arc<Mutex<BTreeMap<NodeId, (String, PeerType)>>>,
) -> Result<(), Error> {
    let listener = TcpListener::bind(&local_addr).await?;

    debug!(?local_id, ?local_addr, "listening for tconn connections");

    loop {
        match listener.accept().await {
            Ok((stream, remote_addr)) => {
                // TODO: save join handle somewhere
                spawn(listen_connection(
                    local_id,
                    pkey.clone(),
                    x509_certificate.clone(),
                    dgp_task.clone(),
                    local_addr,
                    stream,
                    remote_addr,
                    configured_peers.clone(),
                ));
            }
            Err(err) => {
                info!(
                    ?local_id,
                    ?local_addr,
                    ?err,
                    "error accepting tconn connection"
                );
            }
        }
    }
}

async fn listen_connection(
    local_id: NodeId,
    pkey: Arc<PKey<Private>>,
    x509_certificate: Arc<X509>,
    dgp_task: DgpTask,
    local_addr: SocketAddr,
    stream: TcpStream,
    remote_addr: SocketAddr,
    configured_peers: Arc<Mutex<BTreeMap<NodeId, (String, PeerType)>>>,
) -> Result<(), Error> {
    debug!(
        ?local_id,
        ?local_addr,
        ?remote_addr,
        configured_peers = ?configured_peers.lock().unwrap(),
        "starting connection task"
    );

    let raw_fd = stream.as_raw_fd();

    let ssl_ctx = server_ssl_context(&pkey, &x509_certificate, configured_peers.clone())?;
    let ssl = Ssl::new(&ssl_ctx)?;

    let stream = BufReader::new(stream);

    let mut tls_stream = SslStream::new(ssl, stream)?;

    match timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut tls_stream).accept())
        .await
        .map(|accept_ret| {
            // map Result<(), ssl::Error> to Result<(), io::Error>
            accept_ret.map_err(|err| Error::other(format!("{}", err)))
        })
        .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
    {
        Err(err) => {
            debug!(
                ?local_id,
                ?local_addr,
                ?remote_addr,
                ?err,
                "error performing TLS handshake"
            );
        }
        Ok(_) => {
            let peer_id = NodeId::from_pkey(
                &tls_stream
                    .ssl()
                    .peer_certificate()
                    .unwrap()
                    .public_key()
                    .unwrap(),
            )
            .unwrap();

            let Some((section, peer_type)) =
                configured_peers.lock().unwrap().get(&peer_id).cloned()
            else {
                info!(
                    ?local_id,
                    ?local_addr,
                    ?remote_addr,
                    ?peer_id,
                    "can't find peer entry after TLS handshake complete"
                );
                return Ok(());
            };

            debug!(
                ?local_id,
                ?local_addr,
                ?remote_addr,
                ?peer_id,
                section,
                ?peer_type,
                "TLS handshake complete",
            );

            let itf = tun::new("dvpn%d", 1448, &local_id)?;

            let ifindex = unsafe { if_nametoindex(CString::new(itf.name())?.as_ptr()) };

            // TODO: make this non-lethal
            assert_ne!(ifindex, 0);

            debug!(
                ?local_id,
                ?local_addr,
                ?remote_addr,
                ?peer_id,
                itf = itf.name(),
                "TLS handshake complete"
            );

            // This must be declared before peer_guard, so that peer_guard
            // is dropped first in case this Future is cancelled.
            let mut tconn_shutdown_feedback_tx = None;

            // tconn_shutdown_rx must be declared before peer_guard, so that
            // peer_guard is dropped first in case this Future is cancelled.
            let (tconn_shutdown_rx, mut peer_guard) = dgp_task
                .new_direct_peer(&peer_id, itf.name(), ifindex, false, peer_type)
                .await;

            tokio::select! {
                ret = tconn_shutdown_rx => {
                    tconn_shutdown_feedback_tx = Some(ret);
                },
                ret = bridge_tun(tls_stream, &itf) => {
                    if let Err(err) = ret {
                        debug!(
                            ?local_id,
                            ?local_addr,
                            ?remote_addr,
                            ?peer_id,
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
                                ?local_addr,
                                ?remote_addr,
                                ?peer_id,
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

            // If we terminate this connection normally, we don't want tconn_shutdown_feedback_tx
            // dropped until after peer_guard.sync_stop_dgp() completes.
            drop(tconn_shutdown_feedback_tx);
        }
    }

    Ok(())
}

fn server_ssl_context(
    key: &PKey<Private>,
    x509_certificate: &X509,
    configured_peers: Arc<Mutex<BTreeMap<NodeId, (String, PeerType)>>>,
) -> Result<SslContext, Error> {
    let mut builder = SslContextBuilder::new(SslMethod::tls_server())?;

    builder.set_verify_callback(
        SslVerifyMode::PEER,
        move |_verify_ok, x509_store_context| {
            let configured_peers = configured_peers.lock().unwrap();

            let Some(chain) = x509_store_context.chain() else {
                info!(
                    ?configured_peers,
                    "verification callback called with no certificate chain"
                );
                return false;
            };

            if chain.len() != 1 {
                info!(
                    ?configured_peers,
                    len = chain.len(),
                    "verification callback called with unexpected certificate count",
                );
                return false;
            }

            let Ok(public_key) = chain[0].public_key() else {
                info!(
                    ?configured_peers,
                    "peer presented certificate with no public key"
                );
                return false;
            };

            let Ok(peer_id) = NodeId::from_pkey(&public_key) else {
                info!(
                    ?configured_peers,
                    "peer presented public key that does not map to a NodeId"
                );
                return false;
            };

            if !configured_peers.contains_key(&peer_id) {
                warn!(
                    ?peer_id,
                    ?configured_peers,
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

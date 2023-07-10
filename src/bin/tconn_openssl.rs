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

// TODO: handle MTU properly

use std::{
    collections::BTreeMap,
    ffi::CString,
    io::{Error, ErrorKind},
    os::fd::AsRawFd,
    panic,
    pin::Pin,
    process,
    time::Duration,
};

use dvpn::{
    Config, NodeId, cert,
    dgp::DgpTask,
    tconn::{bridge_tun, tcp_rtt},
    tun,
};
use libc::if_nametoindex;
use openssl::{
    pkey::{PKey, Private},
    ssl::{
        Ssl, SslContext, SslContextBuilder, SslMethod, SslMode, SslOptions, SslVerifyMode,
        SslVersion,
    },
};
use rand::Rng;
use tokio::{
    io::BufReader,
    net::TcpStream,
    signal,
    task::spawn,
    time,
    time::{sleep, timeout},
};
use tokio_openssl::SslStream;

#[tokio::main]
async fn main() -> Result<(), Error> {
    {
        let orig_panic_hook = panic::take_hook();

        panic::set_hook(Box::new(move |panic_info| {
            orig_panic_hook(panic_info);
            process::exit(1);
        }));
    }

    let config = Config::parse_file("dvpn.ini");

    let pkey = config.private_key.as_ref().unwrap();

    let dgp_task = DgpTask::new(&config.local_id, pkey, "dvpn-rs-test");

    let mut peer_tasks = BTreeMap::new();

    for (name, (hostname, peer_id)) in &config.connect_entries {
        let join_handle = spawn(do_connect(
            config.local_id,
            pkey.clone(),
            dgp_task.clone(),
            hostname.to_string(),
            *peer_id,
        ));

        peer_tasks.insert(name, join_handle);
    }

    signal::ctrl_c().await.unwrap();

    eprintln!("SIGINT received, shutting down");

    for (name, join_handle) in peer_tasks {
        println!("shutting down {}", name);

        join_handle.abort();

        match join_handle.await {
            Ok(res) => res.unwrap(),
            Err(err) => assert!(err.is_cancelled()),
        }
    }

    // TODO; shut down DGP task properly
    sleep(Duration::from_millis(200)).await;

    Ok(())
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

async fn do_connect(
    local_id: NodeId,
    pkey: PKey<Private>,
    dgp_task: DgpTask,
    server: String,
    peer_id: NodeId,
) -> Result<(), Error> {
    loop {
        eprintln!("tconn: connecting to {}", server);

        match timeout(CONNECT_TIMEOUT, TcpStream::connect(&server))
            .await
            .unwrap_or(Err(Error::from(ErrorKind::TimedOut)))
        {
            Err(err) => {
                eprintln!("tconn: error connecting to {}: {}", server, err);
            }
            Ok(stream) => {
                eprintln!("tconn: connected to {}", server);

                let raw_fd = stream.as_raw_fd();

                let ssl_ctx = client_ssl_context(&pkey, peer_id)?;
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
                        eprintln!(
                            "tconn: error performing TLS handshake with {}: {}",
                            server, err
                        );
                    }
                    Ok(_) => {
                        let itf = tun::new("dvpn%d", 1448, &local_id)?;

                        let ifindex = unsafe { if_nametoindex(CString::new(itf.name())?.as_ptr()) };
                        // TODO: check for zero ifindex

                        let mut peer_guard = dgp_task
                            .new_direct_peer(&peer_id, itf.name(), ifindex)
                            .await;

                        tokio::select! {
                            ret = bridge_tun(tls_stream, &itf) => {
                                if let Err(err) = ret {
                                    eprintln!("tconn: error with {}: {}", server, err);
                                }
                            },
                            _ = async {
                                sleep(Duration::from_secs(5)).await;

                                loop {
                                    peer_guard.update_rtt(tcp_rtt(raw_fd).unwrap());
                                    sleep(Duration::from_secs(60)).await;
                                }
                            } => { },
                        }

                        peer_guard.sync_stop_dgp().await;
                    }
                }
            }
        }

        let sleep_duration = Duration::from_millis(rand::thread_rng().gen_range(900..=1100));

        time::sleep(sleep_duration).await;
    }
}

pub fn client_ssl_context(
    key: &PKey<Private>,
    expected_peer_id: NodeId,
) -> Result<SslContext, Error> {
    let mut builder = SslContextBuilder::new(SslMethod::tls_client())?;

    builder.set_verify_callback(
        SslVerifyMode::PEER,
        move |_verify_ok, x509_store_context| {
            let Some(chain) = x509_store_context.chain() else {
                eprintln!("verification callback called with no certificate chain");
                return false;
            };

            if chain.len() != 1 {
                eprintln!(
                    "verification callback called with {} != 1 certificates",
                    chain.len()
                );
                return false;
            }

            let Ok(public_key) = chain[0].public_key() else {
                eprintln!("peer presented certificate with no public key");
                return false;
            };

            let Ok(peer_id) = NodeId::from_pkey(&public_key) else {
                eprintln!("peer presented public key that does not map to a NodeId");
                return false;
            };

            if peer_id != expected_peer_id {
                eprintln!(
                    "peer presented public key with ID {} but we expected {}",
                    peer_id, expected_peer_id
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

    let x509_certificate = cert::generate_self_signed(key)?;
    builder.set_certificate(&x509_certificate)?;

    builder.set_ciphersuites("TLS_AES_256_GCM_SHA384")?;

    Ok(builder.build())
}

/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024, 2026 Lennert Buytenhek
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
    io::Error,
    pin::pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use dvpn::{Config, cert, dgp::instance::DgpInstance, tconn, threaded_spawn, tun};
use openssl::x509::X509;
use tokio::{signal, time::sleep};
use tracing::{Span, debug, field, info, instrument};

#[instrument(
    level = "info",
    skip(config),
    fields(local_id = field::Empty, node_name = field::Empty)
)]
pub async fn dvpn(config: Option<&str>) -> Result<(), Error> {
    println!(
        "dvpn {} {} ({}) starting",
        env!("PROFILE"),
        env!("CARGO_PKG_VERSION"),
        env!("GIT_VERSION")
    );

    let config = Config::parse(config).unwrap();

    Span::current().record("local_id", field::debug(&config.local_id));

    if let Some(node_name) = config.node_name() {
        Span::current().record("node_name", field::debug(&node_name));
    }

    info!("dvpn starting");

    let pkey = config
        .private_key
        .as_ref()
        .expect("no private key available")
        .clone();

    let _tun_anchor = tun::new_addr_anchor(&config.local_id).unwrap();

    let mut keys = Vec::with_capacity(1 + config.ca_keys.len());

    keys.push(&pkey);

    for ca_key in &config.ca_keys {
        keys.push(ca_key);
    }

    let x509_certificates: Arc<[X509]> = Arc::from(cert::generate_self_signed(&keys).unwrap());

    let pkey = Arc::new(pkey);

    let (dgp_instance, dgp_worker) = DgpInstance::new(&config.local_id, &pkey, config.node_name());

    let mut connect_tasks = BTreeMap::new();

    for (name, (hostname, peer_id, peer_type)) in &config.connect_entries {
        debug!(
            %name,
            %hostname,
            ?peer_id,
            "starting peer connect task"
        );

        let pkey = pkey.clone();
        let x509_certificates = x509_certificates.clone();
        let dgp_instance = dgp_instance.clone();
        let name_ = name.clone();
        let hostname = hostname.clone();
        let peer_id = *peer_id;
        let peer_type = *peer_type;

        let join_handle = threaded_spawn(&**name, move || {
            tconn::connect(
                config.local_id,
                pkey,
                x509_certificates,
                dgp_instance,
                name_,
                hostname,
                peer_id,
                peer_type,
            )
        })
        .await;

        connect_tasks.insert(name, join_handle);
    }

    let mut listen_tasks = BTreeMap::new();

    for (listen_addr, configured_peers) in &config.listen_entries {
        debug!(?listen_addr, "starting listen task");

        let pkey = pkey.clone();
        let x509_certificates = x509_certificates.clone();
        let dgp_instance = dgp_instance.clone();
        let listen_addr = *listen_addr;
        let configured_peers = Arc::new(Mutex::new(configured_peers.clone()));

        let join_handle = threaded_spawn(format!("{}", listen_addr), move || {
            tconn::listen(
                config.local_id,
                pkey,
                x509_certificates,
                dgp_instance,
                listen_addr,
                configured_peers,
            )
        })
        .await;

        listen_tasks.insert(listen_addr, join_handle);
    }

    let mut dgp_worker = pin!(dgp_worker);

    tokio::select! {
        _ = &mut dgp_worker => {},
        _ = signal::ctrl_c() => {
            eprintln!("SIGINT received, shutting down");
        },
    }

    for (name, join_handle) in connect_tasks {
        debug!(%name, "shutting down peer connect task");

        join_handle.abort();

        assert!(join_handle.await.unwrap_err().is_cancelled());
    }

    for (listen_addr, join_handle) in listen_tasks {
        debug!(?listen_addr, "shutting down listen task");

        join_handle.abort();

        assert!(join_handle.await.unwrap_err().is_cancelled());
    }

    // TODO: bit of a hack
    tokio::select! {
        _ = dgp_worker => {},
        _ = sleep(Duration::from_millis(250)) => {},
    }

    Ok(())
}

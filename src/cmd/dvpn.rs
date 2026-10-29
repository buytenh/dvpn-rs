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

use std::{collections::BTreeMap, io::Error, time::Duration};

use dvpn::{Config, dgp::DgpTask, tconn};
use tokio::{signal, task::spawn, time::sleep};
use tracing::debug;

pub async fn dvpn(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let pkey = config
        .private_key
        .as_ref()
        .expect("no private key available");

    let dgp_task = DgpTask::new(&config.local_id, pkey, config.node_name().as_deref());

    let mut peer_tasks = BTreeMap::new();

    for (name, (hostname, peer_id)) in &config.connect_entries {
        debug!(name, hostname, ?peer_id, "starting peer connect task");

        let join_handle = spawn(tconn::connect(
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
        debug!(name, "shutting down peer connect task");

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

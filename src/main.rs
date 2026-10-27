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

use std::{collections::BTreeMap, io::Error, panic, process, time::Duration};

use dvpn::{Config, dgp::DgpTask, tconn};
use tokio::{signal, task::spawn, time::sleep};

#[tokio::main]
async fn main() -> Result<(), Error> {
    {
        let orig_panic_hook = panic::take_hook();

        panic::set_hook(Box::new(move |panic_info| {
            orig_panic_hook(panic_info);
            process::exit(1);
        }));
    }

    let config = Config::parse();

    let pkey = config.private_key.as_ref().unwrap();

    let dgp_task = DgpTask::new(
        &config.local_id,
        pkey,
        config
            .node_name
            .as_deref()
            .filter(|hostname| !hostname.is_empty()),
    );

    let mut peer_tasks = BTreeMap::new();

    for (name, (hostname, peer_id)) in &config.connect_entries {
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

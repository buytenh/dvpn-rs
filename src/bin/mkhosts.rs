/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024 Lennert Buytenhek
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

use std::{cell::Cell, env, mem::take, time::Duration};

use dvpn::{Config, dgp};
use tokio::{sync::oneshot, time};

#[tokio::main]
async fn main() {
    let config = Config::parse();

    let suffix = env::args()
        .collect::<Vec<String>>()
        .get_mut(1)
        .map(take)
        .unwrap_or_else(|| "".to_owned());

    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let shutdown_tx = Cell::new(Some(shutdown_tx));

    let monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if let Some(sender) = shutdown_tx.take() {
            for update in updates {
                let addr = update.node_id().to_orchid();
                let new_name = update.new_lsa.as_ref().and_then(|lsa| lsa.node_name());

                if let Some(new_name) = new_name {
                    println!("{} {}{}", addr, new_name, suffix);
                }
            }

            sender.send(()).unwrap();
        }
    });

    tokio::select! (
        _ = monitor => { },
        _ = shutdown_rx => { },
        _ = time::sleep(Duration::from_secs(10)) => {
            eprintln!("timeout reading from remote")
        },
    )
}

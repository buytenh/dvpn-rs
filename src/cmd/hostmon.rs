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

use std::{cell::Cell, io::Error};

use dvpn::{Config, dgp};
use tokio::signal;

pub async fn hostmon(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config).unwrap();

    let shutdown = Cell::new(false);

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() {
            for update in updates {
                let addr = update.node_id().to_orchid();
                let old_name = update.old_lsa.as_ref().and_then(|lsa| lsa.node_name());
                let new_name = update.new_lsa.as_ref().and_then(|lsa| lsa.node_name());

                if let Some(old_name) = old_name {
                    if let Some(new_name) = new_name {
                        if old_name != new_name {
                            println!("-{} {}", addr, old_name);
                            println!("+{} {}", addr, new_name);
                        }
                    } else {
                        println!("-{} {}", addr, old_name);
                    }
                } else if let Some(new_name) = new_name {
                    println!("+{} {}", addr, new_name);
                }
            }
        }
    });

    let ctrl_c_monitor = async {
        signal::ctrl_c().await.unwrap();

        eprintln!("SIGINT received, shutting down");
        shutdown.set(true);
    };

    tokio::select! {
        _ = dgp_monitor => { },
        _ = ctrl_c_monitor => { },
    }

    Ok(())
}

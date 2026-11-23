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

use std::{cell::Cell, collections::BTreeMap, io::Error};

use dvpn::{
    Config, NodeId, dgp,
    lsa::{LsaCollection, valid::Remote},
    rib::{CspfCollection, LsaSet},
};
use tokio::signal;

pub async fn rtmon(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config).unwrap();

    let shutdown = Cell::new(false);

    let mut lsas: LsaSet<Remote> = LsaSet::new();
    let mut routes: BTreeMap<NodeId, NodeId> = BTreeMap::new();

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() {
            lsas.update_adj_rib(&updates);

            let mut routes_computed = lsas.cspf_tree(&config.local_id).nexthop;

            routes.retain(|dest, nh| {
                let addr = dest.to_orchid();
                let destname = lsas.lsa_name_or_base32hex(dest);

                match routes_computed.remove(dest) {
                    None => {
                        println!(
                            "-{}({}) via {}",
                            addr,
                            destname,
                            lsas.lsa_name_or_base32hex(nh)
                        );
                        false
                    }
                    Some(nh_new) => {
                        if *nh != nh_new {
                            println!(
                                "-{}({}) via {}",
                                addr,
                                destname,
                                lsas.lsa_name_or_base32hex(nh)
                            );
                            println!(
                                "+{}({}) via {}",
                                addr,
                                destname,
                                lsas.lsa_name_or_base32hex(&nh_new)
                            );
                        }
                        true
                    }
                }
            });

            for (dest, nh) in routes_computed {
                let addr = dest.to_orchid();
                let destname = lsas.lsa_name_or_base32hex(&dest);

                println!(
                    "+{}({}) via {}",
                    addr,
                    destname,
                    lsas.lsa_name_or_base32hex(&nh)
                );

                routes.insert(dest, nh);
            }
        }
    });

    let ctrl_c_monitor = async {
        signal::ctrl_c().await.unwrap();

        eprintln!("SIGINT received, shutting down");
        shutdown.set(true);
    };

    tokio::select! {
        _ = dgp_monitor => {},
        _ = ctrl_c_monitor => {},
    }

    Ok(())
}

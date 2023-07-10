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

use std::{cell::Cell, collections::BTreeMap};

use dvpn::{
    Config, NodeId, dgp,
    lsa::valid::Remote,
    rib::{CspfCollection, LsaSet},
};
use tokio::signal;

#[tokio::main]
async fn main() {
    let config = Config::parse();

    let shutdown = Cell::new(false);

    let mut lsa_set: LsaSet<Remote> = LsaSet::new();
    let mut routes: BTreeMap<NodeId, NodeId> = BTreeMap::new();

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() {
            lsa_set.update_adj_rib(updates);

            let mut routes_computed = lsa_set.cspf_tree(&config.local_id).nexthop;

            routes.retain(|dest, nexthop| match routes_computed.remove(dest) {
                None => {
                    println!(
                        "-{}({}) via {}",
                        dest.to_orchid(),
                        lsa_set.lsa_name(dest),
                        lsa_set.lsa_name(nexthop),
                    );

                    false
                }
                Some(nexthop_new) => {
                    if *nexthop != nexthop_new {
                        println!(
                            "-{}({}) via {}",
                            dest.to_orchid(),
                            lsa_set.lsa_name(dest),
                            lsa_set.lsa_name(nexthop),
                        );
                        println!(
                            "+{}({}) via {}",
                            dest.to_orchid(),
                            lsa_set.lsa_name(dest),
                            lsa_set.lsa_name(&nexthop_new),
                        );
                    }
                    true
                }
            });

            for (dest, nexthop) in routes_computed {
                println!(
                    "+{}({}) via {}",
                    dest.to_orchid(),
                    lsa_set.lsa_name(&dest),
                    lsa_set.lsa_name(&nexthop),
                );

                routes.insert(dest, nexthop);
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
}

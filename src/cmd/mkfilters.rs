/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2026 Lennert Buytenhek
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

use std::{cell::Cell, collections::HashMap, io::Error, net::Ipv6Addr, time::Duration};

use dvpn::{
    Config, dgp,
    lsa::{Lsa, LsaCollection, Valid},
    rib::{IngressFilter, LsaSet},
};
use tokio::{sync::oneshot, time};

pub async fn mkfilters(config: Option<&str>, filtering_node: &str) -> Result<(), Error> {
    let config = Config::parse(config).unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let shutdown_tx = Cell::new(Some(shutdown_tx));

    let monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if let Some(sender) = shutdown_tx.take() {
            let mut lsa_set = LsaSet::new();

            lsa_set.update_adj_rib(&updates);

            let addr_to_name = lsa_set
                .lsas
                .values()
                .map(|lsa| {
                    let addr = lsa.id().to_orchid();

                    let name = lsa
                        .node_name()
                        .map(|str| str.to_string())
                        .unwrap_or_else(|| format!("{}", lsa.id()));

                    (addr, name)
                })
                .collect::<HashMap<Ipv6Addr, String>>();

            match find_node(&lsa_set, filtering_node) {
                None => {
                    println!("no node '{}' found", filtering_node);
                }
                Some(lsa) => {
                    let filtering_node_id = *lsa.id();

                    println!("computing reachability for {}", filtering_node);

                    for (peer_id, peer_info) in lsa.peers() {
                        println!();

                        if let Some(name) =
                            lsa_set.best_lsa(peer_id).and_then(|lsa| lsa.node_name())
                        {
                            println!("peer {}", name);
                        } else {
                            println!("peer {}", peer_id);
                        }

                        let ingress_filter = IngressFilter::new(
                            &lsa_set,
                            &filtering_node_id,
                            peer_id,
                            peer_info.is_customer,
                            peer_info.is_transit,
                        );

                        println!("    source addresses");
                        for (src_addr, node_relationship) in &ingress_filter.src_addrs {
                            println!(
                                "        {:20} {:?}",
                                addr_to_name.get(src_addr).unwrap(),
                                node_relationship
                            );
                        }
                        println!();

                        println!("    destination addresses");
                        for (dst_addr, node_relationship) in &ingress_filter.dst_addrs {
                            println!(
                                "        {:20} {:?}",
                                addr_to_name.get(dst_addr).unwrap(),
                                node_relationship
                            );
                        }
                        println!();

                        println!("    link_local_src: {}", ingress_filter.link_local_src);
                        println!("    link_local_dst: {}", ingress_filter.link_local_dst);
                    }
                }
            }

            sender.send(()).unwrap();
        }
    });

    tokio::select! {
        _ = monitor => {},
        _ = shutdown_rx => {},
        _ = time::sleep(Duration::from_secs(10)) => {
            eprintln!("timeout reading from remote")
        },
    }

    Ok(())
}

fn find_node<'a, T>(lsa_set: &'a LsaSet<T>, name: &str) -> Option<&'a Lsa<Valid<T>>> {
    for lsa in lsa_set.lsas.values() {
        if let Some(lsa_name) = lsa.node_name()
            && lsa_name == name
        {
            return Some(lsa);
        }
    }

    None
}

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
    net::Ipv6Addr,
    sync::{Arc, Mutex},
};

use futures::pending;
use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};
use tracing::{debug, info, instrument};

use crate::{NodeId, Tbf, dgp::instance::DgpInstanceState, itf, rib::CspfCollection};

#[instrument(level = "info", skip_all)]
pub async fn route_builder(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    mut route_rebuild_rx: watch::Receiver<()>,
) -> ! {
    {
        let mut dgp_instance_state_handle = dgp_instance_state_handle.lock().unwrap();

        let route_rebuild_tx = dgp_instance_state_handle.route_rebuild_tx.clone();

        dgp_instance_state_handle
            .loc_rib
            .subscribe_notifications_tx("route builder", route_rebuild_tx);
    }

    // Permit a maximum of 5 route table recomputations per second, with a burst of 5.
    let mut tbf = Tbf::new(5, 5, Instant::now());

    while route_rebuild_rx.changed().await.is_ok() {
        while let Err(refill_moment) = tbf.try_consume_token(Instant::now) {
            info!(
                wait = ?refill_moment.duration_since(Instant::now()),
                "throttling routing table update"
            );

            if let Ok(Err(_)) = timeout_at(refill_moment, route_rebuild_rx.changed()).await {
                break;
            }
        }

        debug!("recomputing routing table");

        let mut dgp_instance_state = dgp_instance_state_handle.lock().unwrap();

        let cspf = dgp_instance_state.loc_rib.cspf_tree(local_id);

        if false {
            cspf.print_successors(&dgp_instance_state.loc_rib, local_id);
        }

        let mut routes_computed = cspf
            .nexthop
            .into_iter()
            .filter_map(|(node_id, nexthop)| {
                dgp_instance_state.peers.get(&nexthop).and_then(|peer| {
                    peer.interfaces.iter().rev().find_map(|ifindex| {
                        let interface = dgp_instance_state.peer_interfaces.get(ifindex).unwrap();

                        if interface.dgp_session_up {
                            Some((node_id.to_orchid(), (*ifindex, interface.itf.clone())))
                        } else {
                            None
                        }
                    })
                })
            })
            .collect::<BTreeMap<Ipv6Addr, (u32, Arc<str>)>>();

        dgp_instance_state
            .routes_installed
            .retain(|addr, (ifindex, itf)| match routes_computed.remove(addr) {
                None => {
                    debug!(?addr, ifindex, %itf, "deleting route");

                    let _ = itf::del_v6_route_direct(addr, itf);
                    false
                }
                Some((ifindexnew, itfnew)) => {
                    if *itf != itfnew {
                        debug!(
                            ?addr,
                            old = ?(&ifindex, &itf),
                            new = ?(ifindexnew, &itfnew),
                            "changing route nexthop"
                        );

                        if itf::chg_v6_route_direct(addr, &itfnew).is_err() {
                            let _ = itf::add_v6_route_direct(addr, &itfnew);
                        }

                        *ifindex = ifindexnew;
                        *itf = itfnew;
                    }
                    true
                }
            });

        for (addr, (ifindex, itf)) in routes_computed {
            debug!(?addr, ifindex, %itf, "adding route");

            let _ = itf::add_v6_route_direct(&addr, &itf);

            dgp_instance_state
                .routes_installed
                .insert(addr, (ifindex, itf));
        }
    }

    loop {
        pending!();
    }
}

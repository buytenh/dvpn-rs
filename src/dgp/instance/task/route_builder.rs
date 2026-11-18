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

use tokio::time::{Instant, timeout_at};
use tracing::{debug, info};

use crate::{
    NodeId, Tbf,
    dgp::instance::task::DgpTaskState,
    itf,
    rib::{CspfCollection, LocRibHandle},
};

pub async fn route_builder(
    local_id: &NodeId,
    dgp_task_state_handle: &Arc<Mutex<DgpTaskState>>,
    loc_rib_handle: &LocRibHandle,
) {
    let mut rx = loc_rib_handle.subscribe_notifications("route builder");

    // Permit a maximum of 5 route table recomputations per second, with a burst of 5.
    let mut tbf = Tbf::new(5, 5, Instant::now());

    while rx.changed().await.is_ok() {
        while let Err(refill_moment) = tbf.try_consume_token(Instant::now) {
            info!(
                wait = ?refill_moment.duration_since(Instant::now()),
                "throttling routing table update"
            );

            if let Ok(Err(_)) = timeout_at(refill_moment, rx.changed()).await {
                break;
            }
        }

        debug!("recomputing routing table");

        let mut task_state = dgp_task_state_handle.lock().unwrap();

        let cspf = {
            let loc_rib = loc_rib_handle.inner.lock().unwrap();

            let cspf = loc_rib.cspf_tree(local_id);

            if false {
                cspf.print_successors(&*loc_rib, local_id);
            }

            cspf
        };

        let mut routes_computed = cspf
            .nexthop
            .into_iter()
            .filter_map(|(node_id, nexthop)| {
                task_state
                    .peer_state
                    .get(&nexthop)
                    .map(|direct_peer| (node_id.to_orchid(), direct_peer.itf().to_owned()))
            })
            .collect::<BTreeMap<Ipv6Addr, String>>();

        task_state
            .routes_installed
            .retain(|addr, itf| match routes_computed.remove(addr) {
                None => {
                    debug!(?addr, "deleting route to unreachable destination");

                    let _ = itf::del_v6_route_direct(addr, itf);
                    false
                }
                Some(itfnew) => {
                    if *itf != itfnew {
                        debug!(?addr, itfold = itf, itfnew, "changing route nexthop");

                        if itf::chg_v6_route_direct(addr, &itfnew).is_err() {
                            let _ = itf::add_v6_route_direct(addr, &itfnew);
                        }
                        *itf = itfnew;
                    }
                    true
                }
            });

        for (addr, itf) in routes_computed {
            debug!(?addr, itf, "adding route to newly reachable destination");

            let _ = itf::add_v6_route_direct(&addr, &itf);

            task_state.routes_installed.insert(addr, itf);
        }
    }
}

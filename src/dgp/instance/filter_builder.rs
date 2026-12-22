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
    sync::{Arc, Mutex},
};

use futures::pending;
use tokio::time::{Instant, timeout_at};
use tracing::{debug, info, instrument};

use crate::{NodeId, Tbf, dgp::instance::DgpInstanceState, lsa::LsaCollection, rib::IngressFilter};

#[instrument(level = "info", skip_all)]
pub async fn filter_builder(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
) -> ! {
    let mut rx = dgp_instance_state_handle
        .lock()
        .unwrap()
        .loc_rib
        .subscribe_notifications("filter builder");

    // Permit a maximum of 5 filter rebuilds per second, with a burst of 5.
    let mut tbf = Tbf::new(5, 5, Instant::now());

    while rx.changed().await.is_ok() {
        while let Err(refill_moment) = tbf.try_consume_token(Instant::now) {
            info!(
                wait = ?refill_moment.duration_since(Instant::now()),
                "throttling ingress filter update"
            );

            if let Ok(Err(_)) = timeout_at(refill_moment, rx.changed()).await {
                break;
            }
        }

        debug!("recomputing ingress filters");

        let mut dgp_instance_state = dgp_instance_state_handle.lock().unwrap();

        let mut new_filters = dgp_instance_state
            .peer_interfaces
            .iter()
            .map(|(ifindex, peer_interface)| {
                let peer_id = &peer_interface.peer_id;

                let ingress_filter = Arc::new(IngressFilter::new(
                    &dgp_instance_state.loc_rib,
                    local_id,
                    peer_id,
                    peer_interface.config_peer_type,
                ));

                if false {
                    println!(
                        "ingress filter for: {}",
                        dgp_instance_state.loc_rib.lsa_name_and_base32hex(peer_id)
                    );
                    println!("{}", ingress_filter.display(&dgp_instance_state.loc_rib));
                }

                (*ifindex, ingress_filter)
            })
            .collect::<BTreeMap<u32, Arc<IngressFilter>>>();

        for (ifindex, peer_interface) in &mut dgp_instance_state.peer_interfaces {
            let ingress_filter = new_filters.remove(ifindex).unwrap();

            peer_interface
                .filter_versions
                .retain(|filter| Arc::strong_count(filter) > 1);

            peer_interface.filter_versions.push(ingress_filter.clone());

            let _ = peer_interface.ingress_filter_tx.send(ingress_filter);
        }
    }

    loop {
        pending!();
    }
}

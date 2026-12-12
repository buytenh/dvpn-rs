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
    signal::unix::{SignalKind, signal},
    sync::{mpsc, watch},
    time::{Instant, timeout_at},
};
use tracing::{debug, info, trace};

use crate::{
    NodeId, TaskSet, TaskSetHandle, Tbf,
    dgp::instance::{
        DgpInstance, DgpInstanceState, connect_peer, dns_server, listen_peer, monitor,
    },
    itf,
    lsa::LsaCollection,
    rib::{CspfCollection, IngressFilter},
};

#[derive(Debug)]
pub enum DgpCommand {
    StartConnect {
        ifindex: u32,
        peer_id: NodeId,
        name: Arc<str>,
    },
    StartListen {
        ifindex: u32,
        peer_id: NodeId,
        name: Arc<str>,
    },
    Stop {
        ifindex: u32,
    },
}

pub async fn dgp_task(
    local_id: NodeId,
    node_name: Box<str>,
    dgp_command_rx: mpsc::UnboundedReceiver<DgpCommand>,
    local_lsa_update_rx: watch::Receiver<()>,
    dgp_instance_state_handle: Arc<Mutex<DgpInstanceState>>,
) -> ! {
    debug!(?local_id, "starting DGP task");

    let dgp_sessions = TaskSet::new();

    let dgp_command_listener = dgp_command_listener(
        &local_id,
        dgp_command_rx,
        &dgp_instance_state_handle,
        dgp_sessions.spawn_handle(),
    );

    let dns_server = dns_server(&node_name, &dgp_instance_state_handle);

    let filter_builder = filter_builder(&local_id, &dgp_instance_state_handle);

    let local_lsa_updater = local_lsa_updater(local_lsa_update_rx, &dgp_instance_state_handle);

    let monitor = monitor(&local_id, &dgp_instance_state_handle);

    let rib_dump_handler = rib_dump_handler(&dgp_instance_state_handle);

    let route_builder = route_builder(&local_id, &dgp_instance_state_handle);

    tokio::select! {
        _ = dgp_command_listener => unreachable!(),
        _ = dgp_sessions => unreachable!(),
        _ = dns_server => unreachable!(),
        _ = filter_builder => unreachable!(),
        _ = local_lsa_updater => unreachable!(),
        _ = monitor => unreachable!(),
        _ = rib_dump_handler => unreachable!(),
        _ = route_builder => unreachable!(),
    };
}

async fn dgp_command_listener(
    local_id: &NodeId,
    mut dgp_command_rx: mpsc::UnboundedReceiver<DgpCommand>,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    dgp_sessions_spawn_handle: TaskSetHandle<!>,
) -> ! {
    let mut abort_handles = BTreeMap::new();

    while let Some(cmd) = dgp_command_rx.recv().await {
        match cmd {
            DgpCommand::StartConnect {
                ifindex,
                peer_id,
                name,
            } => {
                // TODO: wrangle TaskSet so that we can pass references
                let abort_handle = dgp_sessions_spawn_handle
                    .spawn(connect_peer(
                        *local_id,
                        dgp_instance_state_handle.clone(),
                        ifindex,
                        peer_id,
                        name,
                    ))
                    .unwrap();

                assert!(abort_handles.insert(ifindex, abort_handle).is_none());
            }
            DgpCommand::StartListen {
                ifindex,
                peer_id,
                name,
            } => {
                // TODO: wrangle TaskSet so that we can pass references
                let abort_handle = dgp_sessions_spawn_handle
                    .spawn(listen_peer(
                        *local_id,
                        dgp_instance_state_handle.clone(),
                        ifindex,
                        peer_id,
                        name,
                    ))
                    .unwrap();

                assert!(abort_handles.insert(ifindex, abort_handle).is_none());
            }
            DgpCommand::Stop { ifindex } => {
                abort_handles.remove(&ifindex).unwrap().abort();
            }
        }
    }

    loop {
        pending!();
    }
}

async fn filter_builder(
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
                    peer_interface.peer_type,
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

impl DgpInstance {
    pub fn schedule_local_lsa_update(&self) {
        trace!(local_id = ?self.local_id, "scheduling local LSA update");

        self.local_lsa_update_tx.send(()).unwrap();
    }
}

async fn local_lsa_updater(
    mut local_lsa_update_rx: watch::Receiver<()>,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
) -> ! {
    // Permit a maximum of 5 local LSA updates per second, with a burst of 5.
    let mut tbf = Tbf::new(5, 5, Instant::now());

    while local_lsa_update_rx.changed().await.is_ok() {
        while let Err(refill_moment) = tbf.try_consume_token(Instant::now) {
            info!(
                wait = ?refill_moment.duration_since(Instant::now()),
                "throttling local LSA insertion into LOC-RIB"
            );

            if let Ok(Err(_)) = timeout_at(refill_moment, local_lsa_update_rx.changed()).await {
                break;
            }
        }

        {
            let mut dgp_instance_state = dgp_instance_state_handle.lock().unwrap();

            let local_lsa = dgp_instance_state.local_lsa.sign();

            debug!(
                version = format_args!("{:#012x}", local_lsa.version()),
                "inserting updated local LSA into LOC-RIB"
            );

            dgp_instance_state.loc_rib.update_local_lsa(local_lsa);
        }
    }

    loop {
        pending!();
    }
}

async fn rib_dump_handler(dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>) -> ! {
    let mut stream = signal(SignalKind::user_defined1()).unwrap();

    loop {
        stream.recv().await;

        println!("{}", dgp_instance_state_handle.lock().unwrap().loc_rib);
    }
}

async fn route_builder(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
) -> ! {
    let mut rx = dgp_instance_state_handle
        .lock()
        .unwrap()
        .loc_rib
        .subscribe_notifications("route builder");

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

        let mut dgp_instance_state = dgp_instance_state_handle.lock().unwrap();

        let cspf = dgp_instance_state.loc_rib.cspf_tree(local_id);

        if false {
            cspf.print_successors(&dgp_instance_state.loc_rib, local_id);
        }

        let mut routes_computed = cspf
            .nexthop
            .into_iter()
            .filter_map(|(node_id, nexthop)| {
                dgp_instance_state.peers.get(&nexthop).map(|peer| {
                    (
                        node_id.to_orchid(),
                        dgp_instance_state
                            .peer_interfaces
                            .get(peer.interfaces.last().unwrap())
                            .unwrap()
                            .itf
                            .clone(),
                    )
                })
            })
            .collect::<BTreeMap<Ipv6Addr, Arc<str>>>();

        dgp_instance_state.routes_installed.retain(|addr, itf| {
            match routes_computed.remove(addr) {
                None => {
                    debug!(?addr, "deleting route to unreachable destination");

                    let _ = itf::del_v6_route_direct(addr, itf);
                    false
                }
                Some(itfnew) => {
                    if *itf != itfnew {
                        debug!(
                            ?addr,
                            itfold = %itf,
                            %itfnew,
                            "changing route nexthop"
                        );

                        if itf::chg_v6_route_direct(addr, &itfnew).is_err() {
                            let _ = itf::add_v6_route_direct(addr, &itfnew);
                        }
                        *itf = itfnew;
                    }
                    true
                }
            }
        });

        for (addr, itf) in routes_computed {
            debug!(
                ?addr,
                %itf,
                "adding route to newly reachable destination"
            );

            let _ = itf::add_v6_route_direct(&addr, &itf);

            dgp_instance_state.routes_installed.insert(addr, itf);
        }
    }

    loop {
        pending!();
    }
}

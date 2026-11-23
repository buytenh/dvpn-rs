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
    pin::pin,
    sync::{Arc, Mutex},
};

use futures::StreamExt;
use openssl::pkey::{PKey, Private};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{mpsc, oneshot, watch},
    task::spawn_local,
    time::{Instant, timeout_at},
};
use tracing::{debug, info, trace};

use crate::{
    FuturePool, NodeId, Tbf,
    dgp::instance::{DgpInstance, DgpInstanceState, connect_peer, listen_peer, monitor},
    itf,
    lsa::{Lsa, Valid, valid::Local},
    rib::{CspfCollection, LocRib},
};

#[derive(Debug)]
pub enum DgpCommand {
    Connect {
        name: String,
        peer_id: NodeId,
        ifindex: u32,
        dgp_shutdown_rx: tokio::sync::oneshot::Receiver<tokio::sync::oneshot::Sender<()>>,
    },
    Listen {
        name: String,
        peer_id: NodeId,
        ifindex: u32,
        dgp_shutdown_rx: tokio::sync::oneshot::Receiver<tokio::sync::oneshot::Sender<()>>,
    },
}

impl DgpInstance {
    pub fn new(local_id: &NodeId, pkey: &PKey<Private>, node_name: Option<&str>) -> Self {
        let local_id = *local_id;

        let (dgp_command_tx, dgp_command_rx) = mpsc::channel(1);

        let (local_lsa_update_tx, local_lsa_update_rx) = watch::channel(());

        let mut loc_rib = LocRib::new(local_id);

        let mut local_lsa = Lsa::<Valid<Local>>::new(pkey.clone(), node_name);
        loc_rib.update_local_lsa(local_lsa.sign());

        let dgp_instance_state_handle = Arc::new(Mutex::new(DgpInstanceState {
            loc_rib,
            local_lsa,
            peer_state: BTreeMap::new(),
            routes_installed: BTreeMap::new(),
        }));

        spawn_local(dgp_task(
            local_id,
            dgp_command_rx,
            local_lsa_update_rx,
            dgp_instance_state_handle.clone(),
        ));

        DgpInstance {
            local_id,
            dgp_command_tx,
            local_lsa_update_tx,
            dgp_instance_state_handle,
        }
    }
}

pub async fn dgp_task(
    local_id: NodeId,
    mut dgp_command_rx: mpsc::Receiver<DgpCommand>,
    local_lsa_update_rx: watch::Receiver<()>,
    dgp_instance_state_handle: Arc<Mutex<DgpInstanceState>>,
) {
    debug!(?local_id, "starting DGP task");

    let mut connects = FuturePool::new();

    let mut listens = FuturePool::new();

    let mut local_lsa_updater = pin!(local_lsa_updater(
        local_lsa_update_rx,
        &dgp_instance_state_handle,
    ));

    let mut dgp_monitor = pin!(monitor(&local_id, &dgp_instance_state_handle));

    let mut route_builder = pin!(route_builder(&local_id, &dgp_instance_state_handle));

    let mut rib_dump_handler = pin!(async {
        let mut stream = signal(SignalKind::user_defined1()).unwrap();

        loop {
            stream.recv().await;

            println!("{}", dgp_instance_state_handle.lock().unwrap().loc_rib);
        }
    });

    loop {
        let ret = tokio::select! {
            ret = dgp_command_rx.recv() => ret.ok_or(()).map(Some),
            _ = connects.next() => Ok(None),
            _ = listens.next() => Ok(None),
            _ = &mut local_lsa_updater => Err(()),
            _ = &mut dgp_monitor => Err(()),
            _ = &mut route_builder => Err(()),
            _ = &mut rib_dump_handler => Err(()),
        };

        match ret {
            Ok(None) => {}
            Ok(Some(cmd)) => match cmd {
                DgpCommand::Connect {
                    name,
                    peer_id,
                    ifindex,
                    dgp_shutdown_rx,
                } => {
                    connects.push(peer_connect(
                        &local_id,
                        &dgp_instance_state_handle,
                        name,
                        peer_id,
                        ifindex,
                        dgp_shutdown_rx,
                    ));
                }
                DgpCommand::Listen {
                    name,
                    peer_id,
                    ifindex,
                    dgp_shutdown_rx,
                } => {
                    listens.push(peer_listen(
                        &local_id,
                        &dgp_instance_state_handle,
                        name,
                        peer_id,
                        ifindex,
                        dgp_shutdown_rx,
                    ));
                }
            },
            Err(_) => break,
        }
    }
}

async fn peer_connect(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    name: String,
    peer_id: NodeId,
    ifindex: u32,
    dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    tokio::select! {
        _ = connect_peer(local_id, dgp_instance_state_handle, &name, &peer_id, ifindex) => {},
        _ = dgp_shutdown_rx => {},
    }
}

async fn peer_listen(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    name: String,
    peer_id: NodeId,
    ifindex: u32,
    dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    tokio::select! {
        _ = listen_peer(local_id, dgp_instance_state_handle, &name, &peer_id, ifindex) => {},
        _ = dgp_shutdown_rx => {},
    }
}

impl DgpInstance {
    pub fn schedule_local_lsa_update(&self) {
        trace!(local_id = ?self.local_id, "scheduling local LSA update");

        self.local_lsa_update_tx.send(()).unwrap();
    }
}

pub async fn local_lsa_updater(
    mut local_lsa_update_rx: watch::Receiver<()>,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
) {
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
}

pub async fn route_builder(
    local_id: &NodeId,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
) {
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
                dgp_instance_state
                    .peer_state
                    .get(&nexthop)
                    .map(|direct_peer| (node_id.to_orchid(), direct_peer.itf().to_owned()))
            })
            .collect::<BTreeMap<Ipv6Addr, String>>();

        dgp_instance_state.routes_installed.retain(|addr, itf| {
            match routes_computed.remove(addr) {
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
            }
        });

        for (addr, itf) in routes_computed {
            debug!(?addr, itf, "adding route to newly reachable destination");

            let _ = itf::add_v6_route_direct(&addr, &itf);

            dgp_instance_state.routes_installed.insert(addr, itf);
        }
    }
}

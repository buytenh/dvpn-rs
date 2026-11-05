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

mod direct_peer;
mod route_builder;

use std::{
    collections::BTreeMap,
    net::Ipv6Addr,
    pin::pin,
    sync::{Arc, Mutex},
};

use direct_peer::DirectPeer;
pub use direct_peer::DirectPeerGuard;
use futures::StreamExt;
use openssl::pkey::{PKey, Private};
use route_builder::route_builder;
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::spawn,
    time::{Instant, timeout_at},
};
use tracing::{debug, info, trace};

use crate::{
    FuturePool, NodeId, Tbf, dgp,
    lsa::{Lsa, Valid, valid::Local},
    rib::LocRibHandle,
};

#[derive(Clone)]
pub struct DgpTask {
    local_id: NodeId,
    dgp_command_tx: mpsc::Sender<DgpCommand>,
    local_lsa_update_tx: watch::Sender<()>,
    dgp_task_state_handle: DgpTaskStateHandle,
}

#[derive(Clone)]
struct DgpTaskStateHandle {
    inner: Arc<Mutex<DgpTaskState>>,
}

struct DgpTaskState {
    peer_state: BTreeMap<NodeId, DirectPeer>,
    local_lsa: Lsa<Valid<Local>>,
    routes_installed: BTreeMap<Ipv6Addr, String>,
}

impl DgpTask {
    pub fn new(local_id: &NodeId, pkey: &PKey<Private>, node_name: Option<&str>) -> Self {
        let local_id = *local_id;

        let (dgp_command_tx, dgp_command_rx) = mpsc::channel(1);

        let (local_lsa_update_tx, local_lsa_update_rx) = watch::channel(());

        let dgp_task_state_handle = DgpTaskStateHandle {
            inner: Arc::new(Mutex::new(DgpTaskState {
                peer_state: BTreeMap::new(),
                local_lsa: Lsa::<Valid<Local>>::new(pkey.clone(), node_name),
                routes_installed: BTreeMap::new(),
            })),
        };

        spawn(dgp_task(
            local_id,
            dgp_command_rx,
            local_lsa_update_rx,
            dgp_task_state_handle.clone(),
        ));

        DgpTask {
            local_id,
            dgp_command_tx,
            local_lsa_update_tx,
            dgp_task_state_handle,
        }
    }

    fn schedule_local_lsa_update(&self) {
        trace!(local_id = ?self.local_id, "scheduling local LSA update");

        self.local_lsa_update_tx.send(()).unwrap();
    }
}

#[derive(Debug)]
enum DgpCommand {
    Connect {
        name: String,
        peer_id: NodeId,
        ifindex: u32,
        dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
    },
    Listen {
        name: String,
        peer_id: NodeId,
        ifindex: u32,
        dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
    },
}

async fn dgp_task(
    local_id: NodeId,
    mut dgp_command_rx: mpsc::Receiver<DgpCommand>,
    local_lsa_update_rx: watch::Receiver<()>,
    dgp_task_state_handle: DgpTaskStateHandle,
) {
    debug!(?local_id, "starting DGP task");

    let loc_rib_handle = LocRibHandle::new(local_id);
    loc_rib_handle
        .update_local_lsa({ dgp_task_state_handle.inner.lock().unwrap().local_lsa.sign() });

    let mut connects = FuturePool::new();

    let mut listens = FuturePool::new();

    let mut dgp_local_lsa_updater = pin!(dgp_local_lsa_updater(
        local_lsa_update_rx,
        &dgp_task_state_handle,
        &loc_rib_handle,
    ));

    let mut dgp_monitor = pin!(dgp::monitor(&local_id, &loc_rib_handle));

    let mut route_builder = pin!(route_builder(
        &local_id,
        &dgp_task_state_handle,
        &loc_rib_handle,
    ));

    let mut running = true;

    // TODO: find a cleaner way to prevent: `async fn` resumed after completion
    while running {
        tokio::select! {
            cmd = dgp_command_rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };

                match cmd {
                    DgpCommand::Connect {
                        name,
                        peer_id,
                        ifindex,
                        dgp_shutdown_rx,
                    } => {
                        connects.push(peer_connect(
                            &local_id,
                            name,
                            peer_id,
                            ifindex,
                            &loc_rib_handle,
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
                            name,
                            peer_id,
                            ifindex,
                            &loc_rib_handle,
                            dgp_shutdown_rx,
                        ));
                    }
                }
            },
            _ = connects.next() => { },
            _ = listens.next() => { },
            _ = &mut dgp_local_lsa_updater => { running = false; },
            _ = &mut dgp_monitor => { running = false; },
            _ = &mut route_builder => { running = false; },
        }
    }
}

async fn peer_connect(
    local_id: &NodeId,
    name: String,
    peer_id: NodeId,
    ifindex: u32,
    loc_rib_handle: &LocRibHandle,
    dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    tokio::select! {
        _ = dgp::connect_peer(local_id, &name, &peer_id, ifindex, loc_rib_handle) => { },
        _ = dgp_shutdown_rx => { },
    }
}

async fn peer_listen(
    local_id: &NodeId,
    name: String,
    peer_id: NodeId,
    ifindex: u32,
    loc_rib_handle: &LocRibHandle,
    dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    tokio::select! {
        _ = dgp::listen_peer(local_id, &name, &peer_id, ifindex, loc_rib_handle) => { },
        _ = dgp_shutdown_rx => { },
    }
}

async fn dgp_local_lsa_updater(
    mut local_lsa_update_rx: watch::Receiver<()>,
    dgp_task_state_handle: &DgpTaskStateHandle,
    loc_rib_handle: &LocRibHandle,
) {
    // Permit a maximum of 5 local LSA updates per second, with a burst of 5.
    let mut tbf = Tbf::new(5, 5);

    while local_lsa_update_rx.changed().await.is_ok() {
        while let Err(refill_moment) = tbf.try_consume_token() {
            info!(
                wait = ?refill_moment.duration_since(Instant::now()),
                "throttling local LSA update"
            );

            if let Ok(ret) = timeout_at(refill_moment, local_lsa_update_rx.changed()).await {
                ret.unwrap();
            }
        }

        let local_lsa = dgp_task_state_handle.inner.lock().unwrap().local_lsa.sign();

        debug!(
            version = format_args!("{:#012x}", local_lsa.version()),
            "updating local LSA"
        );

        loc_rib_handle.update_local_lsa(local_lsa);
    }
}

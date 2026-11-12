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
    task::spawn,
};
use tracing::debug;

use crate::{
    FuturePool, NodeId, dgp,
    dgp::task::{
        DgpCommand, direct_peer::DirectPeer, local_lsa_updater::dgp_local_lsa_updater,
        route_builder,
    },
    lsa::{Lsa, Valid, valid::Local},
    rib::LocRibHandle,
};

#[derive(Clone)]
pub struct DgpTask {
    pub local_id: NodeId,
    pub dgp_command_tx: mpsc::Sender<DgpCommand>,
    pub local_lsa_update_tx: watch::Sender<()>,
    pub dgp_task_state_handle: DgpTaskStateHandle,
}

#[derive(Clone)]
pub struct DgpTaskStateHandle {
    pub inner: Arc<Mutex<DgpTaskState>>,
}

pub struct DgpTaskState {
    pub peer_state: BTreeMap<NodeId, DirectPeer>,
    pub local_lsa: Lsa<Valid<Local>>,
    pub routes_installed: BTreeMap<Ipv6Addr, String>,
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
}

pub async fn dgp_task(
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

    let mut rib_dump_handler = pin!(async {
        let mut stream = signal(SignalKind::user_defined1()).unwrap();

        loop {
            stream.recv().await;

            println!("{}", loc_rib_handle.inner.lock().unwrap());
        }
    });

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
            _ = &mut rib_dump_handler => { running = false; },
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

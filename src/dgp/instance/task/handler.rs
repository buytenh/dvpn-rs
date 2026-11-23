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
};
use tracing::debug;

use crate::{
    FuturePool, NodeId,
    dgp::instance::{
        connect_peer, listen_peer, monitor,
        task::{
            DgpCommand, direct_peer::DirectPeer, local_lsa_updater::dgp_local_lsa_updater,
            route_builder::route_builder,
        },
    },
    lsa::{Lsa, Valid, valid::Local},
    rib::LocRib,
};

#[derive(Clone)]
pub struct DgpTask {
    pub local_id: NodeId,
    pub dgp_command_tx: mpsc::Sender<DgpCommand>,
    pub local_lsa_update_tx: watch::Sender<()>,
    pub dgp_task_state_handle: Arc<Mutex<DgpTaskState>>,
}

pub struct DgpTaskState {
    pub loc_rib: LocRib,
    pub local_lsa: Lsa<Valid<Local>>,
    pub peer_state: BTreeMap<NodeId, DirectPeer>,
    pub routes_installed: BTreeMap<Ipv6Addr, String>,
}

impl DgpTask {
    pub fn new(local_id: &NodeId, pkey: &PKey<Private>, node_name: Option<&str>) -> Self {
        let local_id = *local_id;

        let (dgp_command_tx, dgp_command_rx) = mpsc::channel(1);

        let (local_lsa_update_tx, local_lsa_update_rx) = watch::channel(());

        let mut loc_rib = LocRib::new(local_id);

        let mut local_lsa = Lsa::<Valid<Local>>::new(pkey.clone(), node_name);
        loc_rib.update_local_lsa(local_lsa.sign());

        let dgp_task_state_handle = Arc::new(Mutex::new(DgpTaskState {
            loc_rib,
            local_lsa,
            peer_state: BTreeMap::new(),
            routes_installed: BTreeMap::new(),
        }));

        spawn_local(dgp_task(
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
    dgp_task_state_handle: Arc<Mutex<DgpTaskState>>,
) {
    debug!(?local_id, "starting DGP task");

    let mut connects = FuturePool::new();

    let mut listens = FuturePool::new();

    let mut dgp_local_lsa_updater = pin!(dgp_local_lsa_updater(
        local_lsa_update_rx,
        &dgp_task_state_handle,
    ));

    let mut dgp_monitor = pin!(monitor(&local_id, &dgp_task_state_handle));

    let mut route_builder = pin!(route_builder(&local_id, &dgp_task_state_handle));

    let mut rib_dump_handler = pin!(async {
        let mut stream = signal(SignalKind::user_defined1()).unwrap();

        loop {
            stream.recv().await;

            println!("{}", dgp_task_state_handle.lock().unwrap().loc_rib);
        }
    });

    loop {
        let ret = tokio::select! {
            ret = dgp_command_rx.recv() => ret.ok_or(()).map(Some),
            _ = connects.next() => Ok(None),
            _ = listens.next() => Ok(None),
            _ = &mut dgp_local_lsa_updater => Err(()),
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
                        &dgp_task_state_handle,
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
                        &dgp_task_state_handle,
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
    dgp_task_state_handle: &Arc<Mutex<DgpTaskState>>,
    name: String,
    peer_id: NodeId,
    ifindex: u32,
    dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    tokio::select! {
        _ = connect_peer(local_id, dgp_task_state_handle, &name, &peer_id, ifindex) => {},
        _ = dgp_shutdown_rx => {},
    }
}

async fn peer_listen(
    local_id: &NodeId,
    dgp_task_state_handle: &Arc<Mutex<DgpTaskState>>,
    name: String,
    peer_id: NodeId,
    ifindex: u32,
    dgp_shutdown_rx: oneshot::Receiver<oneshot::Sender<()>>,
) {
    tokio::select! {
        _ = listen_peer(local_id, dgp_task_state_handle, &name, &peer_id, ifindex) => {},
        _ = dgp_shutdown_rx => {},
    }
}

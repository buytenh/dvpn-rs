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
    sync::{mpsc, oneshot, watch},
    task::spawn,
    time::{Instant, timeout_at},
};
use tracing::{debug, info, trace};

use crate::{
    FuturePool, NodeId, Tbf,
    config::PeerType,
    dgp, itf,
    lsa::{Lsa, PeerInfo, Valid, valid::Local},
    rib::{CspfCollection, LocRibHandle},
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

struct DirectPeer {
    name: String,
    itf: String,
    tconn_shutdown_tx: oneshot::Sender<oneshot::Sender<()>>,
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

    pub async fn new_direct_peer<'a>(
        &'a self,
        name: &'a str,
        peer_id: &'a NodeId,
        itf: &'a str,
        ifindex: u32,
        connect: bool,
        peer_type: PeerType,
    ) -> (oneshot::Receiver<oneshot::Sender<()>>, DirectPeerGuard<'a>) {
        debug!(
            local_id = ?self.local_id,
            name,
            ?peer_id,
            itf,
            connect,
            ?peer_type,
            "establishing new direct peer",
        );

        let metric = 10000;
        let is_customer = peer_type.is_customer();
        let is_transit = peer_type.is_transit();

        // We have to do a weird control flow dance here, as rustc insists that the
        // following (cleaner) variant holds the MutexGuard across the await:
        //
        // loop {
        //     let mut inner = self.dgp_task_state_handle.inner.lock().unwrap();
        //
        //     if let Some(old_direct_peer) = inner.peer_state.remove(peer_id) {
        //         drop(inner);
        //         old_direct_peer.kill().await;
        //         continue;
        //     }
        //
        //     [...]
        // }

        let tconn_shutdown_rx = loop {
            let ret = {
                let mut inner = self.dgp_task_state_handle.inner.lock().unwrap();

                match inner.peer_state.remove(peer_id) {
                    None => {
                        debug!(
                            local_id = ?self.local_id,
                            name,
                            ?peer_id,
                            itf,
                            connect,
                            ?peer_type,
                            "established new direct peer",
                        );

                        let (tconn_shutdown_tx, tconn_shutdown_rx) = oneshot::channel();

                        let direct_peer = DirectPeer {
                            name: name.to_owned(),
                            itf: itf.to_owned(),
                            tconn_shutdown_tx,
                        };

                        assert!(inner.peer_state.insert(*peer_id, direct_peer).is_none());

                        inner.local_lsa.add_peer(
                            peer_id,
                            &PeerInfo {
                                metric,
                                is_customer,
                                is_transit,
                            },
                        );
                        self.schedule_local_lsa_update();

                        Ok(tconn_shutdown_rx)
                    }
                    Some(old_direct_peer) => {
                        info!(
                            local_id = ?self.local_id,
                            old_name = old_direct_peer.name,
                            old_itf = old_direct_peer.itf,
                            name,
                            ?peer_id,
                            itf,
                            connect,
                            ?peer_type,
                            "killing old direct peer",
                        );

                        Err(old_direct_peer)
                    }
                }
            };

            match ret {
                Ok(tconn_shutdown_rx) => {
                    break tconn_shutdown_rx;
                }
                Err(old_direct_peer) => {
                    // Kill the old tconn for this peer_id, which kills the old DGP session
                    // for this peer_id strictly before tconn_shutdown_feedback_tx is dropped.

                    let (tconn_shutdown_feedback_tx, tconn_shutdown_feedback_rx) =
                        oneshot::channel();

                    let _ = old_direct_peer
                        .tconn_shutdown_tx
                        .send(tconn_shutdown_feedback_tx);

                    // This channel is always dropped without .send() being called on the other end.
                    tconn_shutdown_feedback_rx.await.unwrap_err();

                    info!(
                        local_id = ?self.local_id,
                        name,
                        ?peer_id,
                        old_itf = old_direct_peer.itf,
                        itf,
                        connect,
                        ?peer_type,
                        "killed old direct peer",
                    );
                }
            }
        };

        let (dgp_shutdown_tx, dgp_shutdown_rx) = oneshot::channel();

        if connect {
            self.dgp_command_tx
                .send(DgpCommand::Connect {
                    name: name.to_owned(),
                    peer_id: *peer_id,
                    ifindex,
                    dgp_shutdown_rx,
                })
                .await
                .unwrap();
        } else {
            self.dgp_command_tx
                .send(DgpCommand::Listen {
                    name: name.to_owned(),
                    peer_id: *peer_id,
                    ifindex,
                    dgp_shutdown_rx,
                })
                .await
                .unwrap();
        }

        let peer_guard = DirectPeerGuard {
            dgp_task: self,
            dgp_shutdown_tx: Some(dgp_shutdown_tx),
            name,
            peer_id,
            itf,
            metric,
            is_customer,
            is_transit,
        };

        (tconn_shutdown_rx, peer_guard)
    }

    pub fn drop_direct_peer(&self, name: &str, peer_id: &NodeId, itf: &str) {
        let mut inner = self.dgp_task_state_handle.inner.lock().unwrap();

        debug!(local_id = ?self.local_id, name, ?peer_id, itf, "dropping direct peer");

        inner.peer_state.remove(peer_id);

        inner.local_lsa.del_peer(peer_id);
        self.schedule_local_lsa_update();

        inner.routes_installed.retain(|addr, itf_installed| {
            if itf == itf_installed {
                debug!(
                    local_id = ?self.local_id,
                    ?addr,
                    name,
                    ?peer_id,
                    itf,
                    "deleting route due to peer being dropped"
                );

                let _ = itf::del_v6_route_direct(addr, itf);

                false
            } else {
                true
            }
        });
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

async fn route_builder(
    local_id: &NodeId,
    dgp_task_state_handle: &DgpTaskStateHandle,
    loc_rib_handle: &LocRibHandle,
) {
    let mut rx = loc_rib_handle.subscribe_notifications();

    // Permit a maximum of 5 route table recomputations per second, with a burst of 5.
    let mut tbf = Tbf::new(5, 5);

    while rx.changed().await.is_ok() {
        while let Err(refill_moment) = tbf.try_consume_token() {
            info!(
                wait = ?refill_moment.duration_since(Instant::now()),
                "throttling routing table update"
            );

            if let Ok(ret) = timeout_at(refill_moment, rx.changed()).await {
                ret.unwrap();
            }
        }

        debug!("recomputing routing table");

        let mut inner = dgp_task_state_handle.inner.lock().unwrap();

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
                inner
                    .peer_state
                    .get(&nexthop)
                    .map(|direct_peer| (node_id.to_orchid(), direct_peer.itf.to_owned()))
            })
            .collect::<BTreeMap<Ipv6Addr, String>>();

        inner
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

            inner.routes_installed.insert(addr, itf);
        }
    }
}

pub struct DirectPeerGuard<'a> {
    dgp_task: &'a DgpTask,
    dgp_shutdown_tx: Option<oneshot::Sender<oneshot::Sender<()>>>,
    name: &'a str,
    peer_id: &'a NodeId,
    itf: &'a str,
    metric: u16,
    is_customer: bool,
    is_transit: bool,
}

impl<'a> DirectPeerGuard<'a> {
    pub fn update_metric(&mut self, metric: u16) -> u16 {
        let prev_metric = self.metric;

        if prev_metric != metric {
            let mut inner = self.dgp_task.dgp_task_state_handle.inner.lock().unwrap();

            inner.local_lsa.add_peer(
                self.peer_id,
                &PeerInfo {
                    metric,
                    is_customer: self.is_customer,
                    is_transit: self.is_transit,
                },
            );

            self.dgp_task.schedule_local_lsa_update();

            self.metric = metric;
        }

        prev_metric
    }

    pub async fn sync_stop_dgp(&mut self) {
        debug!(
            peer_id = ?self.peer_id,
            itf = self.itf,
            "shutting down DGP for peer"
        );

        let (dgp_shutdown_feedback_tx, dgp_shutdown_feedback_rx) = oneshot::channel();

        let _ = self
            .dgp_shutdown_tx
            .take()
            .unwrap()
            .send(dgp_shutdown_feedback_tx);

        // This channel is always dropped without .send() being called on the other end.
        dgp_shutdown_feedback_rx.await.unwrap_err();
    }
}

// don't have async Drop :(
impl<'a> Drop for DirectPeerGuard<'a> {
    fn drop(&mut self) {
        self.dgp_task
            .drop_direct_peer(self.name, self.peer_id, self.itf);
    }
}

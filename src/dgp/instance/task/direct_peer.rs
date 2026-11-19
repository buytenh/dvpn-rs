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

use tokio::sync::oneshot;
use tracing::{debug, info};

use crate::{
    NodeId,
    config::PeerType,
    dgp::instance::{DgpTask, task::DgpCommand},
    itf,
    lsa::PeerInfo,
};

pub struct DirectPeer {
    name: String,
    itf: String,
    tconn_shutdown_tx: oneshot::Sender<oneshot::Sender<()>>,
}

pub struct DirectPeerGuard<'a> {
    dgp_task: &'a DgpTask,
    dgp_shutdown_tx: Option<oneshot::Sender<oneshot::Sender<()>>>,
    name: &'a str,
    peer_id: &'a NodeId,
    itf: &'a str,
    metric: Option<u16>,
    is_customer: bool,
    is_transit: bool,
}

const METRIC_UNKNOWN: u16 = 10000;

impl DgpTask {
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

        let metric = None;
        let is_customer = peer_type.is_customer();
        let is_transit = peer_type.is_transit();

        // We have to do a weird control flow dance here, as rustc insists that the
        // following (cleaner) variant holds the MutexGuard across the await:
        //
        // loop {
        //     let mut task_state = self.dgp_task_state_handle.lock().unwrap();
        //
        //     if let Some(old_direct_peer) = task_state.peer_state.remove(peer_id) {
        //         drop(task_state);
        //         old_direct_peer.kill().await;
        //         continue;
        //     }
        //
        //     [...]
        // }

        let tconn_shutdown_rx = loop {
            let ret = {
                let mut task_state = self.dgp_task_state_handle.lock().unwrap();

                match task_state.peer_state.remove(peer_id) {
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

                        assert!(
                            task_state
                                .peer_state
                                .insert(*peer_id, direct_peer)
                                .is_none()
                        );

                        task_state.local_lsa.add_peer(
                            peer_id,
                            &PeerInfo {
                                #[allow(clippy::unnecessary_literal_unwrap)]
                                metric: metric.unwrap_or(METRIC_UNKNOWN),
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
        let mut task_state = self.dgp_task_state_handle.lock().unwrap();

        debug!(local_id = ?self.local_id, name, ?peer_id, itf, "dropping direct peer");

        // This will have already been removed by ::new_direct_peer() if there was a collision.
        task_state.peer_state.remove(peer_id);

        task_state.local_lsa.del_peer(peer_id);
        self.schedule_local_lsa_update();

        task_state.routes_installed.retain(|addr, itf_installed| {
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
}

impl DirectPeer {
    pub fn itf(&self) -> &str {
        &self.itf
    }
}

impl<'a> DirectPeerGuard<'a> {
    pub fn name(&self) -> &str {
        self.name
    }

    pub fn update_metric(&mut self, metric: Option<u16>) -> Option<u16> {
        let prev_metric = self.metric;

        if prev_metric != metric {
            let mut task_state = self.dgp_task.dgp_task_state_handle.lock().unwrap();

            task_state.local_lsa.add_peer(
                self.peer_id,
                &PeerInfo {
                    metric: metric.unwrap_or(METRIC_UNKNOWN),
                    is_customer: self.is_customer,
                    is_transit: self.is_transit,
                },
            );

            self.dgp_task.schedule_local_lsa_update();

            self.metric = metric;
        }

        prev_metric
    }

    pub async fn drop_async(mut self) {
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

        // The other end always drops the tx side of this channel without calling .send() on it.
        dgp_shutdown_feedback_rx.await.unwrap_err();
    }
}

// don't have async Drop :(
impl<'a> Drop for DirectPeerGuard<'a> {
    fn drop(&mut self) {
        // Initiate DGP shutdown for this peer in case the peer guard was dropped without
        // .drop_async() having been called on it.
        self.dgp_shutdown_tx = None;

        self.dgp_task
            .drop_direct_peer(self.name, self.peer_id, self.itf);
    }
}

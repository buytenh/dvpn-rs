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
    io::Error,
    sync::{Arc, Mutex},
};

use futures::pending;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::{mpsc, watch},
};
use tracing::{debug, info, instrument};

use crate::{
    NodeId, TaskSet, TaskSetHandle,
    dgp::instance::{
        DgpInstanceState, connect, dns_server, filter_builder, listen, local_addr_publisher,
        local_lsa_updater, monitor, route_builder,
    },
    rtnetlink_monitor,
};

pub enum DgpCommand {
    StartConnect {
        ifindex: u32,
        peer_id: NodeId,
        name: Arc<str>,
        metric_oracle: Box<dyn Fn() -> Result<u16, Error> + Send>,
    },
    StartListen {
        ifindex: u32,
        peer_id: NodeId,
        name: Arc<str>,
        metric_oracle: Box<dyn Fn() -> Result<u16, Error> + Send>,
    },
    Stop {
        ifindex: u32,
    },
}

#[instrument(level = "info", skip_all)]
pub async fn dgp_worker(
    local_id: NodeId,
    dgp_command_rx: mpsc::UnboundedReceiver<DgpCommand>,
    local_lsa_update_rx: watch::Receiver<()>,
    route_rebuild_rx: watch::Receiver<()>,
    dgp_instance_state_handle: Arc<Mutex<DgpInstanceState>>,
) -> ! {
    debug!("starting DGP worker");

    let dgp_sessions = TaskSet::new();

    let dgp_command_listener = dgp_command_listener(
        &local_id,
        dgp_command_rx,
        &dgp_instance_state_handle,
        dgp_sessions.spawn_handle(),
    );

    let (default_subnet_info_tx, default_subnet_info_rx) = watch::channel(None);

    let dns_server = dns_server(
        &local_id,
        &dgp_instance_state_handle,
        default_subnet_info_rx.clone(),
    );

    let filter_builder = filter_builder(&local_id, &dgp_instance_state_handle);

    let (ipv6_forwarding_tx, ipv6_forwarding_rx) = watch::channel(false);

    let ipv6_forwarding_monitor =
        ipv6_forwarding_monitor(&dgp_instance_state_handle, ipv6_forwarding_rx);

    let local_addr_publisher = local_addr_publisher(
        &local_id,
        &dgp_instance_state_handle,
        default_subnet_info_rx,
    );

    let local_lsa_updater = local_lsa_updater(local_lsa_update_rx, &dgp_instance_state_handle);

    let monitor = monitor(&local_id, &dgp_instance_state_handle);

    let rib_dump_handler = rib_dump_handler(&dgp_instance_state_handle);

    let route_builder = route_builder(&local_id, &dgp_instance_state_handle, route_rebuild_rx);

    let rtnetlink_monitor = rtnetlink_monitor(default_subnet_info_tx, ipv6_forwarding_tx);

    tokio::select! {
        _ = dgp_command_listener => unreachable!(),
        _ = dgp_sessions => unreachable!(),
        _ = dns_server => unreachable!(),
        _ = filter_builder => unreachable!(),
        _ = ipv6_forwarding_monitor => unreachable!(),
        _ = local_addr_publisher => unreachable!(),
        _ = local_lsa_updater => unreachable!(),
        _ = monitor => unreachable!(),
        _ = rib_dump_handler => unreachable!(),
        _ = route_builder => unreachable!(),
        ret = rtnetlink_monitor => panic!("{:?}", ret),
    };
}

#[instrument(level = "info", skip_all)]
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
                metric_oracle,
            } => {
                // TODO: wrangle TaskSet so that we can pass references
                let abort_handle = dgp_sessions_spawn_handle
                    .spawn(connect(
                        *local_id,
                        dgp_instance_state_handle.clone(),
                        ifindex,
                        peer_id,
                        name,
                        metric_oracle,
                    ))
                    .unwrap();

                assert!(abort_handles.insert(ifindex, abort_handle).is_none());
            }
            DgpCommand::StartListen {
                ifindex,
                peer_id,
                name,
                metric_oracle,
            } => {
                // TODO: wrangle TaskSet so that we can pass references
                let abort_handle = dgp_sessions_spawn_handle
                    .spawn(listen(
                        *local_id,
                        dgp_instance_state_handle.clone(),
                        ifindex,
                        peer_id,
                        name,
                        metric_oracle,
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

#[instrument(level = "info", skip_all)]
async fn ipv6_forwarding_monitor(
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    mut ipv6_forwarding_rx: watch::Receiver<bool>,
) -> ! {
    while ipv6_forwarding_rx.changed().await.is_ok() {
        let ipv6_forwarding = *ipv6_forwarding_rx.borrow_and_update();

        let mut dgp_instance_state_handle = dgp_instance_state_handle.lock().unwrap();

        if dgp_instance_state_handle.ipv6_forwarding != ipv6_forwarding {
            info!(ipv6_forwarding, "host IPv6 forwarding state changed");

            dgp_instance_state_handle.ipv6_forwarding = ipv6_forwarding;

            dgp_instance_state_handle.check_update_all_lsa_params();
        }
    }

    loop {
        pending!();
    }
}

#[instrument(level = "info", skip_all)]
async fn rib_dump_handler(dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>) -> ! {
    let mut stream = signal(SignalKind::user_defined1()).unwrap();

    loop {
        stream.recv().await;

        println!("{}", dgp_instance_state_handle.lock().unwrap().loc_rib);
    }
}

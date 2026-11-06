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
mod local_lsa_updater;
mod route_builder;
mod task_handler;

pub use direct_peer::DirectPeerGuard;
pub use route_builder::route_builder;
pub use task_handler::{DgpTask, DgpTaskStateHandle};

use crate::NodeId;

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

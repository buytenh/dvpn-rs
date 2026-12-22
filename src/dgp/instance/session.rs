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
    io::Error,
    mem::DropGuard,
    sync::{Arc, Mutex},
};

use tokio::net::TcpStream;
use tracing::instrument;

use crate::{
    NodeId, dgp,
    dgp::instance::{DgpInstanceState, writer},
    rib::Originator,
};

#[instrument(level = "info", skip_all)]
pub async fn session(
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    mut stream: TcpStream,
    ifindex: u32,
    peer_id: &NodeId,
    name: &Arc<str>,
) -> Result<(), Error> {
    dgp_instance_state_handle
        .lock()
        .unwrap()
        .set_dgp_session_state(ifindex, peer_id, true);

    let _set_dgp_session_down = DropGuard::new((), |_| {
        dgp_instance_state_handle
            .lock()
            .unwrap()
            .set_dgp_session_state(ifindex, peer_id, false);
    });

    let (read_half, write_half) = stream.split();

    let originator = Originator::new(ifindex, peer_id);

    let reader = dgp::reader(read_half, |updates| {
        dgp_instance_state_handle
            .lock()
            .unwrap()
            .loc_rib
            .update_remote(&originator, updates);
    });

    let writer = writer(dgp_instance_state_handle, write_half, name, Some(peer_id));

    tokio::select! {
        ret = reader => { ret },
        ret = writer => { ret },
    }
}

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

use std::io::Error;

use tokio::net::TcpStream;

use crate::{NodeId, dgp, rib::LocRibHandle};

pub async fn reader_writer(
    mut stream: TcpStream,
    local_id: &NodeId,
    name: &str,
    peer_id: &NodeId,
    loc_rib_handle: &LocRibHandle,
) -> Result<(), Error> {
    let (mut read_half, mut write_half) = stream.split();

    let reader = dgp::reader(
        &mut read_half,
        Some(local_id),
        Some(name),
        peer_id,
        |updates| {
            loc_rib_handle.update_remote(peer_id, updates);
        },
    );

    let writer = dgp::writer(&mut write_half, Some(name), Some(peer_id), loc_rib_handle);

    tokio::select! {
        ret = reader => { ret },
        ret = writer => { ret },
    }
}

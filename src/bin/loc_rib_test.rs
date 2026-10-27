/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024, 2026 Lennert Buytenhek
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

use dvpn::{
    Config, NodeId, dgp,
    rib::{CspfCollection, LocRibHandle},
};
use tokio::sync::watch;

#[tokio::main]
async fn main() {
    let config = Config::parse(None);

    let loc_rib_handle = LocRibHandle::new(NodeId::new(&[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ]));

    let rx = loc_rib_handle.subscribe_notifications();

    tokio::select! {
        _ = dgp::connect_monitor(&config.local_id, |updates| {
            loc_rib_handle.update_remote(&config.local_id, updates);
        }) => { },
        _ = loc_rib_reporter(config.local_id, rx, &loc_rib_handle) => { },
    }
}

async fn loc_rib_reporter(
    local_id: NodeId,
    mut rx: watch::Receiver<()>,
    loc_rib_handle: &LocRibHandle,
) -> Result<(), watch::error::RecvError> {
    loop {
        rx.changed().await?;

        let loc_rib = loc_rib_handle.inner.lock().unwrap();

        loc_rib
            .cspf_tree(&local_id)
            .print_successors(&*loc_rib, &local_id);
    }
}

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

use tokio_tun::Tun;

use crate::{NodeId, itf};

pub const ANCHOR_INTERFACE: &str = "dvpnaddr";

pub fn new_addr_anchor(local_id: &NodeId) -> Result<Tun, Error> {
    let tun = Tun::builder()
        .name(ANCHOR_INTERFACE)
        .build_one()
        .map_err(|err| {
            Error::other(format!(
                "Error building address anchor TUN interface: {}",
                err
            ))
        })?;

    itf::set_unmanaged(tun.name())?;
    itf::set_up(tun.name())?;
    itf::add_v6_addr(tun.name(), &local_id.to_orchid(), 128)?;

    Ok(tun)
}

pub fn new(template: &str, mtu: i32, local_id: &NodeId) -> Result<Tun, Error> {
    let tun = Tun::builder()
        .name(template)
        .packet_info()
        .build_one()
        .map_err(|err| Error::other(format!("Error building TUN interface: {}", err)))?;

    itf::set_unmanaged(tun.name())?;
    itf::set_mtu(tun.name(), mtu)?;
    itf::set_up(tun.name())?;
    itf::add_v6_addr(tun.name(), &local_id.to_orchid(), 128)?;
    itf::add_v6_addr(tun.name(), &local_id.to_link_local(), 10)?;

    Ok(tun)
}

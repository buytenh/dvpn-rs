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
    fs::File,
    io::{Error, Write},
    net::IpAddr,
};

use tokio_tun::Tun;

use crate::NodeId;

pub const ANCHOR_INTERFACE: &str = "dvpnaddr";

pub fn new_addr_anchor(local_id: &NodeId) -> Result<Tun, Error> {
    Tun::builder()
        .name(ANCHOR_INTERFACE)
        .address(IpAddr::V6(local_id.to_orchid()), 128)
        .up()
        .build_one()
        .map_err(|err| {
            Error::other(format!(
                "Error building address anchor TUN interface: {}",
                err
            ))
        })
}

pub fn new(template: &str, mtu: i32, local_id: &NodeId) -> Result<Tun, Error> {
    let tun = Tun::builder()
        .name(template)
        .address(IpAddr::V6(local_id.to_link_local()), 10)
        .address(IpAddr::V6(local_id.to_orchid()), 128)
        .mtu(mtu)
        .packet_info()
        .up()
        .build_one()
        .map_err(|err| Error::other(format!("Error building TUN interface: {}", err)))?;

    File::create(format!("/proc/sys/net/ipv6/conf/{}/forwarding", tun.name()))?.write_all(b"1")?;

    Ok(tun)
}

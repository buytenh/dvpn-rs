/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024 Lennert Buytenhek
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

pub fn new(template: &str, maxseg: usize, local_id: &NodeId) -> Result<Tun, Error> {
    let tun = Tun::builder()
        .name(template)
        .packet_info(true)
        .try_build()
        .map_err(|err| Error::other(format!("Error building TUN interface: {}", err)))?;

    // Encapsulated layout for TLSv1.3:
    //
    //    1 TLS content type (0x17)
    //    2 TLS legacy version (0x0303)
    //    2 TLS length
    //    3 tconn header
    // NNNN tconn packet
    //   16 TLS authentication tag / MAC
    //    1 TLS encrypted content type
    //
    // That is, total encapsulation overhead is 25 bytes.
    itf::set_mtu(tun.name(), (maxseg - 5 - 3 - 16 - 1).clamp(1280, 1500))?;

    itf::set_state(tun.name(), true)?;
    itf::add_v6_addr(tun.name(), &local_id.to_link_local(), 10)?;
    itf::add_v6_addr(tun.name(), &local_id.to_orchid(), 128)?;

    Ok(tun)
}

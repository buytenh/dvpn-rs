/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2026 Lennert Buytenhek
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

pub const ALPN_PROTOCOLS: &[u8] = b"\x07tconn/2";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TconnProtocol {
    V1,
    V2,
}

impl TconnProtocol {
    pub fn from_bytes(alpn_protocol: Option<&[u8]>) -> TconnProtocol {
        if alpn_protocol == Some(b"tconn/2") {
            TconnProtocol::V2
        } else {
            TconnProtocol::V1
        }
    }
}

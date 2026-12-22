/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024 Lennert Buytenhek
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

mod get;
mod local;
mod remote;
mod rib;
mod validate;

pub use local::Local;
pub use remote::Remote;
pub use rib::Rib;

use crate::{PeerType, lsa::Lsa};

const PEER_FLAGS_CUSTOMER: u8 = 1;
const PEER_FLAGS_TRANSIT: u8 = 2;

#[derive(Clone, Debug)]
pub struct Valid<T> {
    kind: T,
}

impl<T> Lsa<Valid<T>> {
    pub fn name_and_base32hex(&self) -> String {
        if let Some(node_name) = self.node_name() {
            format!("{}({})", node_name, self.id())
        } else {
            format!("{}", self.id())
        }
    }

    pub fn name_or_base32hex(&self) -> String {
        if let Some(node_name) = self.node_name() {
            node_name.to_owned()
        } else {
            format!("{}", self.id())
        }
    }

    pub fn name_or_hex(&self) -> String {
        if let Some(node_name) = self.node_name() {
            node_name.to_owned()
        } else {
            format!("{:#x}", self.id())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerInfo {
    pub metric: u16,
    pub peer_type: PeerType,
}

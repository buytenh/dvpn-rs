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

mod attr;
mod cmp;
mod deserialise;
mod invalid;
mod serialise;
mod unverified;
pub mod valid;
mod wire;

use std::{collections::BTreeMap, fmt::Debug};

pub use deserialise::{deserialise, serialised_lsa_length};
pub use invalid::Invalid;
pub use serialise::serialise_withdrawal_into;
pub use unverified::Unverified;
pub use valid::{PeerInfo, Valid};

use crate::NodeId;

#[derive(Clone, Debug)]
pub struct Lsa<STATE> {
    id: NodeId,
    root: AttrSet,
    state: STATE,
}

impl<STATE> Lsa<STATE> {
    pub fn id(&self) -> &NodeId {
        &self.id
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AttrSet {
    attr_set: BTreeMap<AttrKey, AttrValue>,
}

#[derive(Clone, Debug, Eq)]
pub struct AttrKey {
    attr_type: u64,
    key: Option<Box<[u8]>>,
}

#[derive(Clone, Debug)]
pub struct AttrValue {
    is_signed: bool,
    data: AttrData,
}

#[derive(Clone, Debug)]
enum AttrData {
    Value(Box<[u8]>),
    Set(AttrSet),
}

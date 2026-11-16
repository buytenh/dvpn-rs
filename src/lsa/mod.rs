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

pub mod attr;
mod cmp;
mod collection;
mod deserialise;
mod invalid;
mod serialise;
mod unverified;
pub mod valid;
mod wire;

use std::{
    collections::{BTreeMap, btree_map},
    fmt::Debug,
};

pub use collection::LsaCollection;
pub use deserialise::{deserialise, serialised_lsa_length};
pub use invalid::Invalid;
pub use serialise::serialise_withdrawal_into;
use smallvec::SmallVec;
pub use unverified::Unverified;
pub use valid::{PeerInfo, Valid};

use crate::NodeId;

#[derive(Clone, Debug)]
pub struct Lsa<STATE> {
    id: NodeId,
    root: AttrSet,
    state: STATE,
}

impl<'a, STATE> Lsa<STATE> {
    pub fn iter(&'a self) -> btree_map::Iter<'a, AttrKey, AttrValue> {
        self.root.attr_set.iter()
    }
}

impl<'a, STATE> IntoIterator for &'a Lsa<STATE> {
    type Item = (&'a AttrKey, &'a AttrValue);
    type IntoIter = btree_map::Iter<'a, AttrKey, AttrValue>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<STATE> Lsa<STATE> {
    pub fn id(&self) -> &NodeId {
        &self.id
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttrSet {
    attr_set: BTreeMap<AttrKey, AttrValue>,
}

impl AttrSet {
    pub fn new(attr_set: BTreeMap<AttrKey, AttrValue>) -> Self {
        AttrSet { attr_set }
    }
}

#[derive(Clone, Debug, Eq)]
pub struct AttrKey {
    attr_type: u64,
    key: Option<SmallVec<[u8; 32]>>,
}

impl AttrKey {
    pub fn new(attr_type: u64) -> Self {
        AttrKey {
            attr_type,
            key: None,
        }
    }

    pub fn new_with_key<T: Into<SmallVec<[u8; 32]>>>(attr_type: u64, key: T) -> Self {
        AttrKey {
            attr_type,
            key: Some(key.into()),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttrValue {
    is_signed: bool,
    data: AttrData,
}

impl AttrValue {
    pub fn new<T: Into<SmallVec<[u8; 8]>>>(is_signed: bool, value: T) -> Self {
        AttrValue {
            is_signed,
            data: AttrData::Value(value.into()),
        }
    }

    pub fn new_set(is_signed: bool, set: AttrSet) -> Self {
        AttrValue {
            is_signed,
            data: AttrData::Set(set),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AttrData {
    Value(SmallVec<[u8; 8]>),
    Set(AttrSet),
}

impl AttrData {
    pub fn is_value(&self) -> bool {
        match self {
            AttrData::Value(_) => true,
            AttrData::Set(_) => false,
        }
    }

    pub fn is_set(&self) -> bool {
        match self {
            AttrData::Value(_) => false,
            AttrData::Set(_) => true,
        }
    }

    pub fn value(&self) -> Option<&[u8]> {
        match self {
            AttrData::Value(value) => Some(value),
            AttrData::Set(_) => None,
        }
    }

    #[cfg(test)]
    pub fn value_mut(&mut self) -> Option<&mut SmallVec<[u8; 8]>> {
        match self {
            AttrData::Value(value) => Some(value),
            AttrData::Set(_) => None,
        }
    }

    pub fn set(&self) -> Option<&AttrSet> {
        match self {
            AttrData::Value(_) => None,
            AttrData::Set(set) => Some(set),
        }
    }

    #[cfg(test)]
    pub fn set_mut(&mut self) -> Option<&mut AttrSet> {
        match self {
            AttrData::Value(_) => None,
            AttrData::Set(set) => Some(set),
        }
    }
}

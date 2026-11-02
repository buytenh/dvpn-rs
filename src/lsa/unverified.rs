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

use crate::lsa::{AttrData, AttrKey, Lsa, attr::ATTR_TYPE_VERSION};

#[derive(Debug)]
pub struct Unverified;

impl Lsa<Unverified> {
    pub fn is_withdrawal(&self) -> bool {
        self.root.attr_set.is_empty()
    }

    // For debugging purposes.
    // This has to perform all the sanity checks, as the LSA is unverified.
    pub fn version(&self) -> Option<u64> {
        let key = AttrKey {
            attr_type: ATTR_TYPE_VERSION,
            key: None,
        };

        if let Some(val) = self.root.attr_set.get(&key)
            && val.is_signed
            && let AttrData::Value(val) = &val.data
            && val.len() == size_of::<u64>()
        {
            Some(u64::from_be_bytes(val[..].try_into().unwrap()))
        } else {
            None
        }
    }
}

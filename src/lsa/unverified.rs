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
pub struct Unverified {
    serialised_length: usize,
}

impl Unverified {
    pub fn new(serialised_length: usize) -> Self {
        Unverified { serialised_length }
    }
}

impl Lsa<Unverified> {
    pub fn is_withdrawal(&self) -> bool {
        self.root.attr_set.is_empty()
    }

    pub fn serialised_length(&self) -> usize {
        self.state.serialised_length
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

#[cfg(test)]
mod test {
    use crate::lsa::deserialise;

    #[test]
    fn test() {
        let lsa = deserialise(&[
            0x2b, // LSA length
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, // node ID
            0x04, // attr_type: ATTR_TYPE_VERSION
            0x04, // flags: LSA_ATTR_FLAG_SIGNED
            0x08, // value length
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // value
        ])
        .unwrap()
        .unwrap();

        assert_eq!(lsa.version(), Some(0x1122334455667788));
    }
}

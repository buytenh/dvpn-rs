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

use crate::{
    NodeId,
    lsa::{
        AttrData, AttrKey, AttrSet, AttrValue, Lsa,
        wire::{LSA_ATTR_FLAG_DATA_IS_TLV, LSA_ATTR_FLAG_HAS_KEY, LSA_ATTR_FLAG_SIGNED},
    },
};

impl<STATE> Lsa<STATE> {
    pub fn serialise_internal(&self, signed_only: bool) -> Box<[u8]> {
        let mut out: Vec<u8> = Vec::new();
        self.serialise_internal_into(&mut out, signed_only);
        out.into_boxed_slice()
    }

    pub fn serialise_internal_into(&self, out: &mut Vec<u8>, signed_only: bool) {
        let mut temp: Vec<u8> = Vec::new();
        temp.extend_from_slice(self.id.id());
        serialise_attr_set(&mut temp, signed_only, &self.root);

        serialise_byte_slice(out, &temp);
    }
}

fn serialise_attr_set(dst: &mut Vec<u8>, signed_only: bool, set: &AttrSet) {
    for (k, v) in &set.attr_set {
        if !signed_only || v.is_signed {
            serialise_attr(dst, signed_only, k, v);
        }
    }
}

fn serialise_attr(dst: &mut Vec<u8>, signed_only: bool, key: &AttrKey, value: &AttrValue) {
    serialise_integer(dst, key.attr_type);

    let mut flags: u64 = 0;
    if key.key.is_some() {
        flags |= LSA_ATTR_FLAG_HAS_KEY;
    }
    if value.is_signed {
        flags |= LSA_ATTR_FLAG_SIGNED;
    }
    if let AttrData::Set(_) = value.data {
        flags |= LSA_ATTR_FLAG_DATA_IS_TLV;
    }
    serialise_integer(dst, flags);

    if let Some(key) = &key.key {
        serialise_byte_slice(dst, key);
    }

    match &value.data {
        AttrData::Value(val) => serialise_byte_slice(dst, val),
        AttrData::Set(set) => {
            let mut temp: Vec<u8> = Vec::new();
            serialise_attr_set(&mut temp, signed_only, set);

            serialise_byte_slice(dst, &temp);
        }
    }
}

fn serialise_byte_slice(dst: &mut Vec<u8>, value: &[u8]) {
    serialise_integer(dst, value.len().try_into().unwrap());
    dst.extend_from_slice(value);
}

fn serialise_integer(dst: &mut Vec<u8>, value: u64) {
    let mut val: [u8; 10] = [0; 10];

    val[0] = (0x80 | ((value >> 63) & 0x1)) as u8;
    val[1] = (0x80 | ((value >> 56) & 0x7f)) as u8;
    val[2] = (0x80 | ((value >> 49) & 0x7f)) as u8;
    val[3] = (0x80 | ((value >> 42) & 0x7f)) as u8;
    val[4] = (0x80 | ((value >> 35) & 0x7f)) as u8;
    val[5] = (0x80 | ((value >> 28) & 0x7f)) as u8;
    val[6] = (0x80 | ((value >> 21) & 0x7f)) as u8;
    val[7] = (0x80 | ((value >> 14) & 0x7f)) as u8;
    val[8] = (0x80 | ((value >> 7) & 0x7f)) as u8;
    val[9] = (value & 0x7f) as u8;

    for i in 0..10 {
        if val[i] != 0x80 {
            dst.extend_from_slice(&val[i..10]);
            break;
        }
    }
}

pub fn serialise_withdrawal_into(out: &mut Vec<u8>, node_id: &NodeId) {
    let mut temp: Vec<u8> = Vec::new();
    temp.extend_from_slice(node_id.id());

    serialise_byte_slice(out, &temp);
}

#[cfg(test)]
mod test {
    use std::collections::BTreeMap;

    use crate::{
        NodeId,
        lsa::{AttrData, AttrKey, AttrSet, AttrValue, Lsa},
    };

    #[test]
    fn test_serialise() {
        let lsa = Lsa {
            id: NodeId::new(&[
                0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                0xaa, 0xaa, 0xaa, 0xaa,
            ]),
            root: AttrSet {
                attr_set: BTreeMap::from([(
                    AttrKey {
                        attr_type: 1,
                        key: None,
                    },
                    AttrValue {
                        is_signed: false,
                        data: AttrData::Value(Box::new([0xaa])),
                    },
                )]),
            },
            state: 0,
        };

        let bytes = lsa.serialise_internal(false);

        assert_eq!(
            *bytes,
            [
                0x24, // LSA length
                0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
                0xaa, 0xaa, 0xaa, 0xaa, // node ID
                0x01, // attr_type
                0x00, // flags
                0x01, // value length
                0xaa, // value
            ],
        );
    }
}

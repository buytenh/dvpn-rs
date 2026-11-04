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
    NODE_ID_LEN, NodeId,
    lsa::{
        AttrData, AttrKey, Lsa,
        attr::ATTR_TYPE_ADV_PATH,
        valid::{Rib, Valid},
    },
};

#[derive(Clone, Debug)]
pub struct Remote {
    serialised_length: usize,
}

impl Remote {
    pub fn new(serialised_length: usize) -> Self {
        Remote { serialised_length }
    }
}

impl Lsa<Valid<Remote>> {
    pub fn serialised_length(&self) -> usize {
        self.state.kind.serialised_length
    }

    pub fn rib(mut self, prepend_id: &NodeId) -> Lsa<Valid<Rib>> {
        let value = self
            .root
            .attr_set
            .get_mut(&AttrKey {
                attr_type: ATTR_TYPE_ADV_PATH,
                key: None,
            })
            .unwrap();

        match &value.data {
            AttrData::Value(adv_path) => {
                let mut new_path: Vec<u8> = Vec::with_capacity(NODE_ID_LEN + adv_path.len());

                new_path.extend_from_slice(&prepend_id.id()[..]);
                new_path.extend_from_slice(&adv_path[..]);

                value.data = AttrData::Value(new_path.into());
            }
            _ => {
                panic!()
            }
        }

        Lsa::<Valid<Rib>>::new(self.id, self.root)
    }
}

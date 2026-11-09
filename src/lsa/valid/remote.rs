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
            .get_mut(&AttrKey::new(ATTR_TYPE_ADV_PATH))
            .unwrap();

        let adv_path = value.data.value().unwrap();

        let mut new_path: Vec<u8> = Vec::with_capacity(NODE_ID_LEN + adv_path.len());

        new_path.extend_from_slice(&prepend_id.id()[..]);
        new_path.extend_from_slice(adv_path);

        value.data = AttrData::Value(new_path.into());

        Lsa::<Valid<Rib>>::new(self.id, self.root)
    }
}

#[cfg(test)]
mod test {
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
    };

    use crate::{
        NodeId, lsa,
        lsa::{Lsa, Valid, valid::Local},
    };

    #[test]
    fn test() {
        let pkey = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP192K1).unwrap()).unwrap(),
        )
        .unwrap();

        let local_id = NodeId::from_pkey(&pkey).unwrap();

        let lsa = lsa::deserialise(
            Lsa::<Valid<Local>>::new(pkey, Some("test_remote"))
                .sign()
                .serialise(),
        )
        .unwrap()
        .unwrap()
        .validate()
        .unwrap();

        let prepend_id = NodeId::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f,
        ]);

        let lsa = lsa.rib(&prepend_id);

        assert_eq!(lsa.adv_path_len(), 2);
        assert_eq!(*lsa.adv_path_element(0), prepend_id);
        assert_eq!(*lsa.adv_path_element(1), local_id);
    }
}

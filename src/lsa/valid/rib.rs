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

use openssl::hash::{MessageDigest, hash};

use crate::{
    NodeId,
    lsa::{AttrSet, Lsa, valid::Valid},
};

#[derive(Clone, Debug)]
pub struct Rib {
    serialised: Box<[u8]>,
    hash: [u8; 32],
}

impl Lsa<Valid<Rib>> {
    pub(crate) fn new(id: NodeId, root: AttrSet) -> Self {
        let lsa = Lsa {
            id,
            root,
            state: Valid { kind: () },
        };

        let serialised = lsa.serialise_internal(false);

        let hash = (*hash(MessageDigest::sha256(), &serialised).unwrap())
            .try_into()
            .unwrap();

        Lsa {
            id: lsa.id,
            root: lsa.root,
            state: Valid {
                kind: Rib { serialised, hash },
            },
        }
    }

    pub fn serialised_length(&self) -> usize {
        self.state.kind.serialised.len()
    }

    pub fn serialise(&self) -> &[u8] {
        &self.state.kind.serialised
    }

    pub fn serialise_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.state.kind.serialised);
    }

    pub fn is_same(&self, other: &Self) -> bool {
        self.state.kind.hash == other.state.kind.hash
    }
}

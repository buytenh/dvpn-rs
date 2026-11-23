/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024, 2026 Lennert Buytenhek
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

use std::{collections::BTreeMap, sync::Arc};

use crate::{
    NodeId,
    lsa::{Lsa, LsaCollection, Valid, valid::Remote},
    rib::LsaUpdate,
};

#[derive(Clone, Debug)]
pub struct LsaSet<T> {
    pub lsas: BTreeMap<NodeId, Arc<Lsa<Valid<T>>>>,
}

impl<T> LsaSet<T> {
    pub fn new() -> LsaSet<T> {
        LsaSet {
            lsas: BTreeMap::new(),
        }
    }
}

impl LsaSet<Remote> {
    pub fn update_adj_rib(&mut self, updates: &[LsaUpdate<Remote>]) {
        for update in updates {
            let id = *update.id();

            match update {
                LsaUpdate::Add { lsa } => {
                    assert!(self.lsas.insert(id, lsa.clone()).is_none());
                }
                LsaUpdate::Mod { new_lsa, .. } => {
                    *self.lsas.get_mut(&id).unwrap() = new_lsa.clone();
                }
                LsaUpdate::Del { .. } => {
                    assert!(self.lsas.remove(&id).is_some());
                }
            }
        }
    }
}

impl<T> Default for LsaSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> LsaCollection for LsaSet<T> {
    type T = T;

    fn best_lsa(&self, node_id: &NodeId) -> Option<&Arc<Lsa<Valid<T>>>> {
        self.lsas.get(node_id)
    }

    fn iter(&self) -> impl Iterator<Item = (&NodeId, &Arc<Lsa<Valid<Self::T>>>)> {
        self.lsas.iter()
    }
}

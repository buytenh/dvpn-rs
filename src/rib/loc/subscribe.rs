/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024, 2026 Lennert Buytenhek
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

use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::{
    NodeId,
    lsa::{Lsa, LsaCollection, Valid, valid::Rib},
    rib::{
        LocRib,
        loc::{IsLsaUpdate, LsaUpdateSet},
    },
};

impl LocRib {
    pub fn subscribe_notifications(&mut self) -> watch::Receiver<()> {
        let (tx, rx) = watch::channel(());

        for node_id in self.lsas.keys() {
            if self.best_lsa(node_id).is_some() {
                tx.send(()).unwrap();
                break;
            }
        }

        self.subscribers.push((tx, None));

        rx
    }

    pub fn subscribe_updates(
        &mut self,
    ) -> (watch::Receiver<()>, Arc<Mutex<LsaUpdateSet<LocRibUpdate>>>) {
        let (tx, rx) = watch::channel(());

        let mut update_set = LsaUpdateSet::new();

        for node_id in self.lsas.keys() {
            if let Some(best_lsa) = self.best_lsa(node_id) {
                update_set.insert(LocRibUpdate {
                    old_lsa: None,
                    new_lsa: Some(best_lsa.clone()),
                });
            }
        }

        if !update_set.is_empty() {
            tx.send(()).unwrap();
        }

        let update_set = Arc::new(Mutex::new(update_set));

        self.subscribers.push((tx, Some(update_set.clone())));

        (rx, update_set)
    }
}

#[derive(Clone, Debug)]
pub struct LocRibUpdate {
    pub old_lsa: Option<Arc<Lsa<Valid<Rib>>>>,
    pub new_lsa: Option<Arc<Lsa<Valid<Rib>>>>,
}

impl IsLsaUpdate for LocRibUpdate {
    fn node_id(&self) -> &NodeId {
        if let Some(old_lsa) = self.old_lsa.as_ref() {
            old_lsa.id()
        } else {
            self.new_lsa.as_ref().unwrap().id()
        }
    }

    fn combine(self, subsequent: Self) -> Option<Self> {
        if self.old_lsa.is_some() || subsequent.new_lsa.is_some() {
            Some(LocRibUpdate {
                old_lsa: self.old_lsa,
                new_lsa: subsequent.new_lsa,
            })
        } else {
            None
        }
    }
}

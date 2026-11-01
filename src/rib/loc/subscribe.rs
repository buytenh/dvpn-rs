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
    lsa::{LsaCollection, valid::Rib},
    rib::{LocRib, LsaUpdate, LsaUpdateSet},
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
        name: String,
    ) -> (watch::Receiver<()>, Arc<Mutex<LsaUpdateSet<Rib>>>) {
        let (tx, rx) = watch::channel(());

        let mut update_set = LsaUpdateSet::new(name);

        for node_id in self.lsas.keys() {
            if let Some(best_lsa) = self.best_lsa(node_id) {
                update_set.insert(LsaUpdate::new(None, Some(best_lsa.clone())).unwrap());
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

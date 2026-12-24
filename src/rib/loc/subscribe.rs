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
    rib::{LocRib, LsaUpdate, LsaUpdateSet, loc::LocRibSubscriber},
};

impl LocRib {
    pub fn subscribe_notifications(&mut self, name: impl Into<String>) -> watch::Receiver<()> {
        let (tx, rx) = watch::channel(());

        self.subscribe_notifications_tx(name, tx);

        rx
    }

    pub fn subscribe_notifications_tx(&mut self, name: impl Into<String>, tx: watch::Sender<()>) {
        let name = name.into();

        for node_id in self.lsa_sets.keys() {
            if self.best_lsa(node_id).is_some() {
                tx.send(()).unwrap();
                break;
            }
        }

        self.subscribers
            .push(LocRibSubscriber::Notification(name, tx));
    }

    pub fn subscribe_updates(
        &mut self,
        name: &str,
    ) -> (watch::Receiver<()>, Arc<Mutex<LsaUpdateSet<Rib>>>) {
        let (tx, rx) = watch::channel(());

        let mut update_set = LsaUpdateSet::new(name);

        for node_id in self.lsa_sets.keys() {
            if let Some(best_lsa) = self.best_lsa(node_id) {
                update_set.insert(LsaUpdate::new_add(best_lsa));
            }
        }

        if !update_set.is_empty() {
            tx.send(()).unwrap();
        }

        let update_set = Arc::new(Mutex::new(update_set));

        self.subscribers
            .push(LocRibSubscriber::UpdateSet(tx, update_set.clone()));

        (rx, update_set)
    }
}

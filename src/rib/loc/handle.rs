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

use std::sync::{Arc, Mutex};

use tokio::sync::watch::Receiver;

use crate::{
    NodeId,
    lsa::{
        Lsa, Valid,
        valid::{Remote, Rib},
    },
    rib::{LsaUpdate, LsaUpdateSet, loc::LocRib},
};

#[derive(Debug)]
pub struct LocRibHandle {
    // TODO: `inner` is only ever accessed from a single task, but we can't use
    // RefCell<> here because that makes the dgp_task() Future !Send.
    pub inner: Mutex<LocRib>,
}

impl LocRibHandle {
    pub fn new(local_id: NodeId) -> LocRibHandle {
        LocRibHandle {
            inner: Mutex::new(LocRib::new(local_id)),
        }
    }

    pub fn subscribe_notifications(&self, name: impl Into<String>) -> Receiver<()> {
        self.inner.lock().unwrap().subscribe_notifications(name)
    }

    pub fn subscribe_updates(
        &self,
        name: impl Into<String>,
    ) -> (Receiver<()>, Arc<Mutex<LsaUpdateSet<Rib>>>) {
        self.inner.lock().unwrap().subscribe_updates(name)
    }

    pub fn update_local_lsa(&self, lsa: Lsa<Valid<Rib>>) {
        self.inner.lock().unwrap().update_local_lsa(lsa);
    }

    pub fn update_remote(&self, peer_id: &NodeId, updates: Vec<LsaUpdate<Remote>>) {
        if !updates.is_empty() {
            self.inner.lock().unwrap().update_remote(peer_id, updates);
        }
    }
}

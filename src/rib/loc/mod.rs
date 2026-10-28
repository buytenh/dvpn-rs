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

mod handle;
mod lsa;
mod subscribe;
mod update_set;
mod version_filter;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

pub use handle::LocRibHandle;
pub use lsa::LocRibLsa;
pub use subscribe::LocRibUpdate;
pub use update_set::{IsLsaUpdate, LsaUpdateSet};
pub use version_filter::LsaVersionFilter;

use crate::{
    MinHeap, NodeId,
    lsa::{
        Lsa, Valid,
        valid::{Remote, Rib},
    },
    rib::{AdjRibInUpdate, LsaCollection},
};

#[derive(Debug)]
pub struct LocRib {
    local_id: NodeId,
    version_filter: LsaVersionFilter,
    pub lsas: BTreeMap<NodeId, MinHeap<NodeId, LocRibLsa>>,

    #[allow(clippy::type_complexity)]
    pub subscribers: Vec<(
        tokio::sync::watch::Sender<()>,
        Option<Arc<Mutex<LsaUpdateSet<LocRibUpdate>>>>,
    )>,
}

impl LocRib {
    pub fn new(local_id: NodeId) -> LocRib {
        LocRib {
            local_id,
            version_filter: LsaVersionFilter::new(),
            lsas: BTreeMap::new(),
            subscribers: Vec::new(),
        }
    }

    pub fn update_local_lsa(&mut self, lsa: Lsa<Valid<Rib>>) {
        assert_eq!(self.local_id, *lsa.id());

        let previous_best = self.best_lsa(&self.local_id).cloned();

        self.version_filter.update(&lsa);

        Self::lsa_insert(
            &mut self.lsas,
            &self.local_id,
            LocRibLsa::Valid(Arc::new(lsa)),
        );

        let mut updates_out = Vec::<LocRibUpdate>::new();

        self.check_if_best_lsa_changed(&mut updates_out, &self.local_id, previous_best);

        self.broadcast(updates_out);
    }

    fn lsa_insert(
        lsas: &mut BTreeMap<NodeId, MinHeap<NodeId, LocRibLsa>>,
        peer_id: &NodeId,
        lsa: LocRibLsa,
    ) {
        let node_id = match &lsa {
            LocRibLsa::Valid(lsa) => lsa.id(),
            LocRibLsa::Invalid(lsa, _) => lsa.id(),
        };

        lsas.entry(*node_id).or_default().insert(*peer_id, lsa);
    }

    fn check_if_best_lsa_changed(
        &self,
        updates_out: &mut Vec<LocRibUpdate>,
        node_id: &NodeId,
        previous_best: Option<Arc<Lsa<Valid<Rib>>>>,
    ) {
        let best = self.best_lsa(node_id);

        if let Some(previous_best) = previous_best {
            if let Some(best) = best {
                if !Arc::ptr_eq(&previous_best, best) {
                    updates_out.push(LocRibUpdate {
                        old_lsa: Some(previous_best),
                        new_lsa: Some(best.clone()),
                    });
                }
            } else {
                updates_out.push(LocRibUpdate {
                    old_lsa: Some(previous_best),
                    new_lsa: None,
                });
            }
        } else if let Some(best) = best {
            updates_out.push(LocRibUpdate {
                old_lsa: None,
                new_lsa: Some(best.clone()),
            });
        }
    }

    fn broadcast(&mut self, updates_out: Vec<LocRibUpdate>) {
        if !updates_out.is_empty() {
            self.subscribers.retain(|(tx, update_set)| {
                if let Some(update_set) = update_set {
                    let mut update_set = update_set.lock().unwrap();

                    for update in &updates_out {
                        update_set.insert(update.clone());
                    }
                }

                tx.send(()).is_ok()
            });
        }
    }

    pub fn update_remote(&mut self, peer_id: &NodeId, updates_in: Vec<AdjRibInUpdate>) {
        let mut updates_out = Vec::<LocRibUpdate>::new();

        for update in updates_in {
            let node_id = update.node_id();

            let previous_best = self.best_lsa(node_id).cloned();

            if let Some(lsa) = update.new_lsa {
                let node_id = lsa.id();

                self.version_filter.update(&lsa);

                if let Err(reject_reason) = self.check_remote_valid(peer_id, &lsa) {
                    let node_id = *node_id;

                    tracing::info!(
                        local_id = ?self.local_id,
                        ?peer_id,
                        ?node_id,
                        reject_reason,
                        "received invalid LSA from peer"
                    );

                    Self::lsa_insert(
                        &mut self.lsas,
                        peer_id,
                        LocRibLsa::Invalid(lsa, reject_reason),
                    );

                    self.check_if_best_lsa_changed(&mut updates_out, &node_id, previous_best);
                } else {
                    Self::lsa_insert(
                        &mut self.lsas,
                        peer_id,
                        LocRibLsa::Valid(Arc::new((*lsa).clone().rib(&self.local_id))),
                    );

                    self.check_if_best_lsa_changed(&mut updates_out, node_id, previous_best);
                }
            } else if update.old_lsa.is_some() {
                if self
                    .lsas
                    .get_mut(node_id)
                    .map(|heap| heap.remove(peer_id))
                    .is_none()
                {
                    panic!(
                        "LOC-RIB: Received spurious deletion from {} for {}",
                        peer_id, node_id
                    );
                }

                self.check_if_best_lsa_changed(&mut updates_out, node_id, previous_best);
            }
        }

        self.broadcast(updates_out);
    }

    fn check_remote_valid(&self, peer_id: &NodeId, lsa: &Lsa<Valid<Remote>>) -> Result<(), String> {
        if self.local_id == *lsa.id() {
            return Err("LSA is for local node".to_owned());
        }

        if lsa.adv_path_contains(&self.local_id) {
            return Err(format!(
                "LSA ADV_PATH contains local node ID {}",
                self.local_id
            ));
        }

        let first_adv_path_node = lsa.adv_path_element(0);

        if peer_id != first_adv_path_node {
            return Err(format!(
                "LSA received from {} but ADV_PATH starts with {}",
                peer_id, first_adv_path_node
            ));
        }

        Ok(())
    }
}

impl LsaCollection for LocRib {
    type T = Rib;

    fn best_lsa(&self, node_id: &NodeId) -> Option<&Arc<Lsa<Valid<Rib>>>> {
        let mut best: Option<&Arc<Lsa<Valid<Rib>>>> = None;

        if let Some(node_heap) = self.lsas.get(node_id)
            && let Some((_peer_id, LocRibLsa::Valid(lsa))) = node_heap.peek_first()
            && self.version_filter.check(lsa).is_ok()
        {
            best = Some(lsa);
        }

        best
    }
}

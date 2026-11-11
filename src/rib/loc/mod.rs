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

mod cmp;
mod handle;
mod subscribe;

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Instant,
};

pub use handle::LocRibHandle;
use tracing::{debug, warn};

use crate::{
    MinHeap, NodeId,
    lsa::{
        Lsa, LsaCollection, Valid,
        valid::{Remote, Rib},
    },
    rib::{LsaUpdate, LsaUpdateSet},
};

#[derive(Debug)]
pub struct LocRib {
    local_id: NodeId,
    lsa_sets: BTreeMap<NodeId, LocRibLsaSet>,

    #[allow(clippy::type_complexity)]
    pub subscribers: Vec<(
        tokio::sync::watch::Sender<()>,
        Option<Arc<Mutex<LsaUpdateSet<Rib>>>>,
    )>,
}

#[derive(Debug, Default)]
struct LocRibLsaSet {
    highest_version_seen: u64,
    lsas: MinHeap<NodeId, LocRibLsa>,
}

#[derive(Debug)]
pub enum LocRibLsa {
    Valid(Arc<Lsa<Valid<Rib>>>, Instant),
    Invalid(Arc<Lsa<Valid<Remote>>>, String),
}

impl LocRib {
    pub fn new(local_id: NodeId) -> LocRib {
        LocRib {
            local_id,
            lsa_sets: BTreeMap::new(),
            subscribers: Vec::new(),
        }
    }

    pub fn update_local_lsa(&mut self, lsa: Lsa<Valid<Rib>>) {
        let local_id = self.local_id;

        assert_eq!(*lsa.id(), local_id);

        let mut updates_out = Vec::new();

        self.lsa_insert(
            &mut updates_out,
            &local_id,
            LocRibLsa::Valid(Arc::new(lsa), Instant::now()),
        );

        self.broadcast(updates_out);
    }

    pub fn update_remote(&mut self, peer_id: &NodeId, updates_in: Vec<LsaUpdate<Remote>>) {
        let mut updates_out = Vec::new();

        for update in updates_in {
            let (old_lsa, new_lsa) = update.split();

            if let Some(lsa) = new_lsa {
                match self.check_remote_valid(peer_id, &lsa) {
                    Ok(()) => {
                        self.lsa_insert(
                            &mut updates_out,
                            peer_id,
                            LocRibLsa::Valid(
                                Arc::new((*lsa).clone().rib(&self.local_id)),
                                Instant::now(),
                            ),
                        );
                    }
                    Err(reject_reason) => {
                        tracing::info!(
                            local_id = ?self.local_id,
                            ?peer_id,
                            node_id = ?lsa.id(),
                            reject_reason,
                            "received invalid LSA from peer"
                        );

                        self.lsa_insert(
                            &mut updates_out,
                            peer_id,
                            LocRibLsa::Invalid(lsa, reject_reason),
                        );
                    }
                }
            } else if let Some(lsa) = old_lsa {
                self.lsa_delete(&mut updates_out, peer_id, lsa.id());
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

    fn lsa_insert(
        &mut self,
        updates_out: &mut Vec<LsaUpdate<Rib>>,
        peer_id: &NodeId,
        lsa: LocRibLsa,
    ) {
        let node_id = *lsa.id();

        self.lsa_op(updates_out, &node_id, |lsa_set| {
            if lsa_set.highest_version_seen < lsa.version() {
                if lsa_set.highest_version_seen != 0 {
                    debug!(
                        node_id = ?lsa.id(),
                        old_version = format_args!("{:#012x}", lsa_set.highest_version_seen),
                        version = format_args!("{:#012x}", lsa.version()),
                        "updating highest LSA version seen"
                    );
                } else {
                    debug!(
                        node_id = ?lsa.id(),
                        version = format_args!("{:#012x}", lsa.version()),
                        "updating highest LSA version seen"
                    );
                }

                lsa_set.highest_version_seen = lsa.version();
            }

            lsa_set.lsas.insert(*peer_id, lsa);
        });
    }

    fn lsa_delete(
        &mut self,
        updates_out: &mut Vec<LsaUpdate<Rib>>,
        peer_id: &NodeId,
        node_id: &NodeId,
    ) {
        self.lsa_op(updates_out, node_id, |lsa_set| {
            if lsa_set.lsas.remove(peer_id).is_none() {
                panic!(
                    "LOC-RIB: Received spurious deletion from {} for {}",
                    peer_id, node_id
                );
            }
        });
    }

    fn lsa_op<F>(&mut self, updates_out: &mut Vec<LsaUpdate<Rib>>, node_id: &NodeId, op: F)
    where
        F: FnOnce(&mut LocRibLsaSet),
    {
        let node_id = *node_id;

        let previous_best = self.best_lsa(&node_id).cloned();

        op(self.lsa_sets.entry(node_id).or_default());

        let best = self.best_lsa(&node_id);

        if let Some(previous_best) = previous_best {
            if let Some(best) = best {
                if !Arc::ptr_eq(&previous_best, best) {
                    updates_out.push(LsaUpdate::new_mod(previous_best, best).unwrap());
                }
            } else {
                updates_out.push(LsaUpdate::new_del(previous_best));
            }
        } else if let Some(best) = best {
            updates_out.push(LsaUpdate::new_add(best));
        }
    }

    fn broadcast(&mut self, updates_out: Vec<LsaUpdate<Rib>>) {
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
}

impl LsaCollection for LocRib {
    type T = Rib;

    fn best_lsa(&self, node_id: &NodeId) -> Option<&Arc<Lsa<Valid<Rib>>>> {
        if let Some(lsa_set) = self.lsa_sets.get(node_id)
            && let Some((_peer_id, LocRibLsa::Valid(lsa, _insertion_time))) =
                lsa_set.lsas.peek_first()
        {
            debug_assert!(lsa.version() <= lsa_set.highest_version_seen);

            if lsa.version() == lsa_set.highest_version_seen {
                return Some(lsa);
            }

            warn!(
                seen_version = format_args!("{:#012x}", lsa_set.highest_version_seen),
                lsa_version = format_args!("{:#012x}", lsa.version()),
                "rejecting older LSA"
            );
        }

        None
    }
}

impl LocRibLsa {
    fn id(&self) -> &NodeId {
        match self {
            LocRibLsa::Valid(lsa, _) => lsa.id(),
            LocRibLsa::Invalid(lsa, _) => lsa.id(),
        }
    }

    fn version(&self) -> u64 {
        match self {
            LocRibLsa::Valid(lsa, _) => lsa.version(),
            LocRibLsa::Invalid(lsa, _) => lsa.version(),
        }
    }
}

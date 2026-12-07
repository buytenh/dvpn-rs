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
mod display;
mod subscribe;
mod update;

use std::{
    borrow::Cow,
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Instant,
};

use tracing::warn;

use crate::{
    MinHeap, NodeId,
    lsa::{
        Lsa, LsaCollection, Valid,
        valid::{Remote, Rib},
    },
    rib::LsaUpdateSet,
};

#[derive(Debug)]
pub struct LocRib {
    local_id: NodeId,
    lsa_sets: BTreeMap<NodeId, LocRibLsaSet>,
    subscribers: Vec<LocRibSubscriber>,
}

#[derive(Debug, Default)]
struct LocRibLsaSet {
    highest_version_seen: u64,
    lsas: MinHeap<NodeId, LocRibLsa>,
}

#[derive(Clone, Debug)]
pub enum LocRibLsa {
    Valid(Arc<Lsa<Valid<Rib>>>, Instant),
    Invalid(Arc<Lsa<Valid<Remote>>>, Cow<'static, str>),
}

#[derive(Debug)]
pub enum LocRibSubscriber {
    Notification(String, tokio::sync::watch::Sender<()>),
    UpdateSet(
        tokio::sync::watch::Sender<()>,
        Arc<Mutex<LsaUpdateSet<Rib>>>,
    ),
}

impl LocRib {
    pub fn new(local_id: NodeId) -> LocRib {
        LocRib {
            local_id,
            lsa_sets: BTreeMap::new(),
            subscribers: Vec::new(),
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

    fn iter(&self) -> impl Iterator<Item = (&NodeId, &Arc<Lsa<Valid<Self::T>>>)> {
        self.lsa_sets.iter().filter_map(|(node_id, lsa_set)| {
            if let Some((_peer_id, LocRibLsa::Valid(lsa, _insertion_time))) =
                lsa_set.lsas.peek_first()
            {
                debug_assert!(lsa.version() <= lsa_set.highest_version_seen);

                if lsa.version() == lsa_set.highest_version_seen {
                    return Some((node_id, lsa));
                }
            }

            None
        })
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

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

use std::collections::{BTreeMap, HashMap};

use crate::NodeId;

pub trait IsLsaUpdate {
    fn node_id(&self) -> &NodeId;

    fn combine(self, subsequent: Self) -> Option<Self>
    where
        Self: Sized;
}

#[derive(Debug)]
pub struct LsaUpdateSet<T>
where
    T: IsLsaUpdate,
{
    next_seq: u64,
    nodeid_to_update_seq: HashMap<NodeId, u64>,
    seq_to_update: BTreeMap<u64, T>,
}

impl<T> Default for LsaUpdateSet<T>
where
    T: IsLsaUpdate,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<T> LsaUpdateSet<T>
where
    T: IsLsaUpdate,
{
    pub fn new() -> LsaUpdateSet<T> {
        LsaUpdateSet {
            next_seq: 0,
            nodeid_to_update_seq: HashMap::new(),
            seq_to_update: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, update: T) {
        let seq = self.next_seq;
        self.next_seq += 1;

        let combined_update =
            if let Some(prev_seq) = self.nodeid_to_update_seq.remove(update.node_id()) {
                self.seq_to_update
                    .remove(&prev_seq)
                    .unwrap()
                    .combine(update)
            } else {
                Some(update)
            };

        if let Some(update) = combined_update {
            assert!(
                self.nodeid_to_update_seq
                    .insert(*update.node_id(), seq)
                    .is_none()
            );

            assert!(self.seq_to_update.insert(seq, update).is_none());
        }
    }

    pub fn is_empty(&self) -> bool {
        self.seq_to_update.is_empty()
    }

    pub fn pop_first(&mut self) -> Option<T> {
        self.seq_to_update.pop_first().map(|(seq, update)| {
            let seq2 = self.nodeid_to_update_seq.remove(update.node_id()).unwrap();

            if seq != seq2 {
                panic!(
                    "LsaUpdateSet: sequence number mismatch: {} vs {}",
                    seq, seq2
                );
            }

            update
        })
    }
}

#[cfg(test)]
mod test {
    use std::sync::Arc;

    use openssl::{pkey::PKey, rsa::Rsa};

    use super::{IsLsaUpdate, LsaUpdateSet};
    use crate::{
        NodeId, lsa,
        lsa::{
            Lsa, Valid,
            valid::{Local, Rib},
        },
    };

    #[derive(Debug)]
    pub enum Update {
        UpdateLocal(Arc<Lsa<Valid<Rib>>>),
        UpdateRemote(Arc<Lsa<Valid<Rib>>>, u32),
        WithdrawRemote(NodeId),
    }

    impl IsLsaUpdate for Update {
        fn node_id(&self) -> &NodeId {
            match self {
                Update::UpdateLocal(lsa) => lsa.id(),
                Update::UpdateRemote(lsa, _) => lsa.id(),
                Update::WithdrawRemote(id) => id,
            }
        }

        fn combine(self, subsequent: Self) -> Option<Self> {
            Some(subsequent)
        }
    }

    #[test]
    fn test_empty() {
        let q = LsaUpdateSet::<Update>::new();

        assert!(q.is_empty());
    }

    #[test]
    fn test_local() {
        let mut q = LsaUpdateSet::new();

        let lsa = Arc::new(
            Lsa::<Valid<Local>>::new(
                PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap(),
                Some("mynode"),
            )
            .sign(),
        );

        q.insert(Update::UpdateLocal(lsa.clone()));

        match q.pop_first().unwrap() {
            Update::UpdateLocal(update) => {
                assert!(Arc::ptr_eq(&update, &lsa));
            }
            _ => panic!(),
        }

        assert!(q.is_empty());
    }

    fn new_remote_prepended() -> Lsa<Valid<Rib>> {
        let id00 = NodeId::new(&[
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ]);

        let pkey = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
        let mut lsa = Lsa::<Valid<Local>>::new(pkey, Some("mynode"));
        let lsa_signed = lsa.sign();
        let lsa_serialised = lsa_signed.serialise();
        let lsa_deserialised = lsa::deserialise(&lsa_serialised).unwrap().unwrap();
        let lsa_verified = lsa_deserialised.validate().unwrap();

        lsa_verified.rib(&id00)
    }

    #[test]
    fn test_remote() {
        let mut q = LsaUpdateSet::new();

        let lsa = Arc::new(new_remote_prepended());

        q.insert(Update::UpdateRemote(lsa.clone(), 42));

        match q.pop_first().unwrap() {
            Update::UpdateRemote(update, metric) => {
                assert!(Arc::ptr_eq(&update, &lsa));
                assert_eq!(metric, 42);
            }
            _ => panic!(),
        }

        assert!(q.is_empty());
    }

    #[test]
    fn test_remote_withdraw() {
        let mut q = LsaUpdateSet::new();

        let lsa = Arc::new(new_remote_prepended());

        q.insert(Update::UpdateRemote(lsa.clone(), 42));
        q.insert(Update::WithdrawRemote(*lsa.id()));

        match q.pop_first().unwrap() {
            Update::WithdrawRemote(id) => {
                assert_eq!(id, *lsa.id());
            }
            _ => panic!(),
        }

        assert!(q.is_empty());
    }

    #[test]
    fn test_remote2() {
        let mut q = LsaUpdateSet::new();

        let lsa1 = Arc::new(new_remote_prepended());
        let lsa2 = Arc::new(new_remote_prepended());

        q.insert(Update::UpdateRemote(lsa1.clone(), 42));
        q.insert(Update::UpdateRemote(lsa2.clone(), 37));

        match q.pop_first().unwrap() {
            Update::UpdateRemote(update, metric) => {
                assert!(Arc::ptr_eq(&update, &lsa1));
                assert_eq!(metric, 42);
            }
            _ => panic!(),
        }

        match q.pop_first().unwrap() {
            Update::UpdateRemote(update, metric) => {
                assert!(Arc::ptr_eq(&update, &lsa2));
                assert_eq!(metric, 37);
            }
            _ => panic!(),
        }

        assert!(q.is_empty());
    }

    #[test]
    fn test_remote2_cancel() {
        let mut q = LsaUpdateSet::new();

        let lsa1 = Arc::new(new_remote_prepended());
        let lsa2 = Arc::new(new_remote_prepended());

        q.insert(Update::UpdateRemote(lsa1.clone(), 42));
        q.insert(Update::UpdateRemote(lsa2.clone(), 37));
        q.insert(Update::WithdrawRemote(*lsa1.id()));

        match q.pop_first().unwrap() {
            Update::UpdateRemote(update, metric) => {
                assert!(Arc::ptr_eq(&update, &lsa2));
                assert_eq!(metric, 37);
            }
            _ => panic!(),
        }

        match q.pop_first().unwrap() {
            Update::WithdrawRemote(id) => {
                assert_eq!(id, *lsa1.id());
            }
            _ => panic!(),
        }

        assert!(q.is_empty());
    }
}

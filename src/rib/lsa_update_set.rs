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

use std::{
    collections::{BTreeMap, HashMap},
    fmt::Debug,
};

use tracing::debug;

use crate::{NodeId, rib::LsaUpdate};

#[derive(Debug)]
pub struct LsaUpdateSet<T> {
    // For debugging purposes.
    name: String,

    next_seq: u64,
    nodeid_to_update_seq: HashMap<NodeId, u64>,
    seq_to_update: BTreeMap<u64, LsaUpdate<T>>,
}

impl<T: Debug> LsaUpdateSet<T> {
    pub fn new(name: String) -> LsaUpdateSet<T> {
        LsaUpdateSet {
            name,
            next_seq: 0,
            nodeid_to_update_seq: HashMap::new(),
            seq_to_update: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, update: LsaUpdate<T>) {
        let node_id = *update.node_id();

        let old_version = update.old_lsa.as_ref().map(|lsa| lsa.version());
        let new_version = update.new_lsa.as_ref().map(|lsa| lsa.version());

        let seq = self.next_seq;
        self.next_seq += 1;

        if let Some(prev_seq) = self.nodeid_to_update_seq.remove(&node_id) {
            let prev_update = self.seq_to_update.remove(&prev_seq).unwrap();

            let intermediate_version = old_version;
            let old_version = prev_update.old_lsa.as_ref().map(|lsa| lsa.version());

            if let Some(combined_update) = prev_update.combine(update).unwrap() {
                debug!(
                    self.name,
                    prev_seq,
                    seq,
                    ?node_id,
                    old_version = format_args!("{:016x?}", old_version),
                    intermediate_version = format_args!("{:016x?}", intermediate_version),
                    new_version = format_args!("{:016x?}", new_version),
                    "merging new update with previous update"
                );

                assert!(self.nodeid_to_update_seq.insert(node_id, seq).is_none());

                assert!(self.seq_to_update.insert(seq, combined_update).is_none());
            } else {
                debug!(
                    self.name,
                    seq,
                    ?node_id,
                    old_version = format_args!("{:016x?}", old_version),
                    intermediate_version = format_args!("{:016x?}", intermediate_version),
                    new_version = format_args!("{:016x?}", new_version),
                    "new update obsoletes previous update"
                );
            }
        } else {
            debug!(
                self.name,
                seq,
                ?node_id,
                old_version = format_args!("{:016x?}", old_version),
                new_version = format_args!("{:016x?}", new_version),
                "inserting update"
            );

            assert!(self.nodeid_to_update_seq.insert(node_id, seq).is_none());

            assert!(self.seq_to_update.insert(seq, update).is_none());
        }
    }

    pub fn is_empty(&self) -> bool {
        self.seq_to_update.is_empty()
    }

    pub fn pop_first(&mut self) -> Option<LsaUpdate<T>> {
        self.seq_to_update.pop_first().map(|(seq, update)| {
            let seq2 = self.nodeid_to_update_seq.remove(update.node_id()).unwrap();

            if seq != seq2 {
                panic!(
                    "LsaUpdateSet: sequence number mismatch: {} vs {}",
                    seq, seq2
                );
            }

            let old_version = update.old_lsa.as_ref().map(|lsa| lsa.version());
            let new_version = update.new_lsa.as_ref().map(|lsa| lsa.version());

            debug!(
                self.name,
                seq,
                node_id = ?update.node_id(),
                old_version = format_args!("{:016x?}", old_version),
                new_version = format_args!("{:016x?}", new_version),
                "dequeuing update"
            );

            update
        })
    }
}

#[cfg(test)]
mod test {
    use std::sync::Arc;

    use openssl::{pkey::PKey, rsa::Rsa};

    use super::{LsaUpdate, LsaUpdateSet};
    use crate::lsa::{Lsa, Valid, valid::Local};

    #[test]
    fn test_add() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());

        let mut q = LsaUpdateSet::new("test_add".to_owned());

        assert!(q.is_empty());

        q.insert(LsaUpdate::new(None, Some(lsa_rib.clone())).unwrap());

        assert!(!q.is_empty());

        let update = q.pop_first().unwrap();

        assert!(update.old_lsa.is_none());
        assert!(Arc::ptr_eq(&update.new_lsa.as_ref().unwrap(), &lsa_rib));

        assert!(q.is_empty());
    }

    #[test]
    fn test_add_del() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());

        let mut q = LsaUpdateSet::new("test_add_del".to_owned());

        assert!(q.is_empty());

        q.insert(LsaUpdate::new(None, Some(lsa_rib.clone())).unwrap());

        assert!(!q.is_empty());

        q.insert(LsaUpdate::new(Some(lsa_rib.clone()), None).unwrap());

        assert!(q.is_empty());
    }

    #[test]
    fn test_combine_add() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());
        let lsa_rib2 = Arc::new(lsa_local.sign());

        assert!(!Arc::ptr_eq(&lsa_rib, &lsa_rib2));

        let mut q = LsaUpdateSet::new("test_combine_add".to_owned());

        assert!(q.is_empty());

        q.insert(LsaUpdate::new(None, Some(lsa_rib.clone())).unwrap());

        assert!(!q.is_empty());

        q.insert(LsaUpdate::new(Some(lsa_rib.clone()), Some(lsa_rib2.clone())).unwrap());

        assert!(!q.is_empty());

        let update = q.pop_first().unwrap();

        assert!(update.old_lsa.is_none());
        assert!(Arc::ptr_eq(&update.new_lsa.as_ref().unwrap(), &lsa_rib2));

        assert!(q.is_empty());
    }

    #[test]
    fn test_combine_mod() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());
        let lsa_rib2 = Arc::new(lsa_local.sign());
        let lsa_rib3 = Arc::new(lsa_local.sign());

        assert!(!Arc::ptr_eq(&lsa_rib, &lsa_rib2));
        assert!(!Arc::ptr_eq(&lsa_rib, &lsa_rib3));
        assert!(!Arc::ptr_eq(&lsa_rib2, &lsa_rib3));

        let mut q = LsaUpdateSet::new("test_combine_mod".to_owned());

        assert!(q.is_empty());

        q.insert(LsaUpdate::new(Some(lsa_rib.clone()), Some(lsa_rib2.clone())).unwrap());

        assert!(!q.is_empty());

        q.insert(LsaUpdate::new(Some(lsa_rib2.clone()), Some(lsa_rib3.clone())).unwrap());

        assert!(!q.is_empty());

        let update = q.pop_first().unwrap();

        assert!(Arc::ptr_eq(&update.old_lsa.as_ref().unwrap(), &lsa_rib));
        assert!(Arc::ptr_eq(&update.new_lsa.as_ref().unwrap(), &lsa_rib3));

        assert!(q.is_empty());
    }

    #[test]
    fn test_order() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());
        let lsa_rib2 = Arc::new(lsa_local.sign());
        let lsa_rib3 = Arc::new(lsa_local.sign());

        let mut lsa2_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa2_rib = Arc::new(lsa2_local.sign());

        let mut q = LsaUpdateSet::new("test_order".to_owned());

        q.insert(LsaUpdate::new(Some(lsa_rib.clone()), Some(lsa_rib2.clone())).unwrap());

        q.insert(LsaUpdate::new(None, Some(lsa2_rib.clone())).unwrap());

        q.insert(LsaUpdate::new(Some(lsa_rib2.clone()), Some(lsa_rib3.clone())).unwrap());

        let update = q.pop_first().unwrap();

        assert!(update.old_lsa.is_none());
        assert!(Arc::ptr_eq(&update.new_lsa.as_ref().unwrap(), &lsa2_rib));

        let update = q.pop_first().unwrap();

        assert!(Arc::ptr_eq(&update.old_lsa.as_ref().unwrap(), &lsa_rib));
        assert!(Arc::ptr_eq(&update.new_lsa.as_ref().unwrap(), &lsa_rib3));

        assert!(q.is_empty());
    }
}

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
    fmt::Debug,
    io::{Error, ErrorKind},
    sync::Arc,
};

use crate::{
    NodeId,
    lsa::{Lsa, Valid},
};

#[derive(Clone, Debug)]
pub struct LsaUpdate<T> {
    pub old_lsa: Option<Arc<Lsa<Valid<T>>>>,
    pub new_lsa: Option<Arc<Lsa<Valid<T>>>>,
}

impl<T: Debug> LsaUpdate<T> {
    pub fn new(
        old_lsa: Option<Arc<Lsa<Valid<T>>>>,
        new_lsa: Option<Arc<Lsa<Valid<T>>>>,
    ) -> Result<Self, Error> {
        if old_lsa.is_none() && new_lsa.is_none() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "LsaUpdate::new() called with old_lsa == None && new_lsa == None",
            ));
        }

        if let Some(old_lsa) = old_lsa.as_ref()
            && let Some(new_lsa) = new_lsa.as_ref()
            && old_lsa.id() != new_lsa.id()
        {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "LsaUpdate::new() called with old_lsa {} and new_lsa {}",
                    old_lsa.id(),
                    new_lsa.id()
                ),
            ));
        }

        Ok(LsaUpdate { old_lsa, new_lsa })
    }

    pub fn new_add(lsa: Arc<Lsa<Valid<T>>>) -> Self {
        LsaUpdate {
            old_lsa: None,
            new_lsa: Some(lsa),
        }
    }

    pub fn new_mod(
        old_lsa: Arc<Lsa<Valid<T>>>,
        new_lsa: Arc<Lsa<Valid<T>>>,
    ) -> Result<Self, Error> {
        if old_lsa.id() != new_lsa.id() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "LsaUpdate::new_mod() called with old_lsa {} and new_lsa {}",
                    old_lsa.id(),
                    new_lsa.id()
                ),
            ));
        }

        Ok(LsaUpdate {
            old_lsa: Some(old_lsa),
            new_lsa: Some(new_lsa),
        })
    }

    pub fn new_del(lsa: Arc<Lsa<Valid<T>>>) -> Self {
        LsaUpdate {
            old_lsa: Some(lsa),
            new_lsa: None,
        }
    }

    pub fn node_id(&self) -> &NodeId {
        if let Some(old_lsa) = self.old_lsa.as_ref() {
            old_lsa.id()
        } else {
            self.new_lsa.as_ref().unwrap().id()
        }
    }

    pub fn combine(self, subsequent: Self) -> Result<Option<Self>, Error> {
        if self.node_id() != subsequent.node_id() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "LsaUpdate::combine() called with self {} and subsequent {}",
                    self.node_id(),
                    subsequent.node_id(),
                ),
            ));
        }

        // rustc won't let us chain these conditions :(
        let mismatch = if self.new_lsa.is_some() != subsequent.old_lsa.is_some() {
            true
        } else if let Some(new_lsa) = self.new_lsa.as_ref()
            && let Some(old_lsa) = subsequent.old_lsa.as_ref()
            && !Arc::ptr_eq(new_lsa, old_lsa)
        {
            true
        } else {
            false
        };

        if mismatch {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "LsaUpdate::combine() called with self.new_lsa {:?} != subsequent.old_lsa {:?}",
                    self.new_lsa, subsequent.old_lsa,
                ),
            ));
        }

        if self.old_lsa.is_some() || subsequent.new_lsa.is_some() {
            Ok(Some(LsaUpdate::new(self.old_lsa, subsequent.new_lsa)?))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod test {
    use std::sync::Arc;

    use openssl::{pkey::PKey, rsa::Rsa};

    use super::LsaUpdate;
    use crate::lsa::{Lsa, Valid, valid::Local};

    #[test]
    fn test_node_id() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());

        assert_eq!(
            LsaUpdate::new_add(lsa_rib.clone()).node_id(),
            lsa_local.id()
        );

        assert_eq!(
            LsaUpdate::new_del(lsa_rib.clone()).node_id(),
            lsa_local.id()
        );
    }

    #[test]
    fn test_combine() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());
        let lsa_rib2 = Arc::new(lsa_local.sign());

        let a = LsaUpdate::new_add(lsa_rib.clone());

        let b = LsaUpdate::new_mod(lsa_rib.clone(), lsa_rib2.clone());

        let c = a.combine(b).unwrap().unwrap();

        assert!(c.old_lsa.is_none());
        assert!(Arc::ptr_eq(&c.new_lsa.as_ref().unwrap(), &lsa_rib2));
    }

    #[test]
    fn test_combine_vanish() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());

        let a = LsaUpdate::new_add(lsa_rib.clone());

        let b = LsaUpdate::new_del(lsa_rib.clone());

        assert!(a.combine(b).unwrap().is_none());
    }

    #[test]
    fn test_combine_wrong_id() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());

        let mut lsa2_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa2_rib = Arc::new(lsa2_local.sign());

        let a = LsaUpdate::new_add(lsa_rib.clone());

        let b = LsaUpdate::new_add(lsa2_rib.clone());

        assert!(a.combine(b).is_err());
    }

    #[test]
    fn test_combine_wrong_intermediate() {
        let mut lsa_local =
            Lsa::<Valid<Local>>::new(PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap(), None);

        let lsa_rib = Arc::new(lsa_local.sign());

        let a = LsaUpdate::new_add(lsa_rib.clone());

        let b = LsaUpdate::new_add(lsa_rib.clone());

        assert!(a.combine(b).is_err());
    }
}

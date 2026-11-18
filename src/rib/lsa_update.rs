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

pub trait ToMine<T> {
    fn to_mine(self) -> T;
}

impl<T> ToMine<Arc<Lsa<Valid<T>>>> for Arc<Lsa<Valid<T>>> {
    fn to_mine(self) -> Arc<Lsa<Valid<T>>> {
        self
    }
}

impl<T> ToMine<Arc<Lsa<Valid<T>>>> for &Arc<Lsa<Valid<T>>> {
    fn to_mine(self) -> Arc<Lsa<Valid<T>>> {
        self.clone()
    }
}

#[derive(Clone, Debug)]
pub enum LsaUpdate<T> {
    Add {
        lsa: Arc<Lsa<Valid<T>>>,
    },
    Mod {
        old_lsa: Arc<Lsa<Valid<T>>>,
        new_lsa: Arc<Lsa<Valid<T>>>,
    },
    Del {
        lsa: Arc<Lsa<Valid<T>>>,
    },
}

impl<T: Debug> LsaUpdate<T> {
    pub fn new_add(lsa: impl ToMine<Arc<Lsa<Valid<T>>>>) -> Self {
        let lsa = lsa.to_mine();

        LsaUpdate::Add { lsa }
    }

    pub fn new_mod(
        old_lsa: impl ToMine<Arc<Lsa<Valid<T>>>>,
        new_lsa: impl ToMine<Arc<Lsa<Valid<T>>>>,
    ) -> Result<Self, Error> {
        let old_lsa = old_lsa.to_mine();
        let new_lsa = new_lsa.to_mine();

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

        Ok(LsaUpdate::Mod { old_lsa, new_lsa })
    }

    pub fn new_del(lsa: impl ToMine<Arc<Lsa<Valid<T>>>>) -> Self {
        let lsa = lsa.to_mine();

        LsaUpdate::Del { lsa }
    }

    pub fn id(&self) -> &NodeId {
        match &self {
            LsaUpdate::Add { lsa } => lsa.id(),
            LsaUpdate::Mod { old_lsa, .. } => old_lsa.id(),
            LsaUpdate::Del { lsa } => lsa.id(),
        }
    }

    pub fn old_lsa(&self) -> Option<&Arc<Lsa<Valid<T>>>> {
        match &self {
            LsaUpdate::Add { .. } => None,
            LsaUpdate::Mod { old_lsa, .. } => Some(old_lsa),
            LsaUpdate::Del { lsa } => Some(lsa),
        }
    }

    pub fn new_lsa(&self) -> Option<&Arc<Lsa<Valid<T>>>> {
        match &self {
            LsaUpdate::Add { lsa } => Some(lsa),
            LsaUpdate::Mod { new_lsa, .. } => Some(new_lsa),
            LsaUpdate::Del { .. } => None,
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn split(self) -> (Option<Arc<Lsa<Valid<T>>>>, Option<Arc<Lsa<Valid<T>>>>) {
        match self {
            LsaUpdate::Add { lsa } => (None, Some(lsa)),
            LsaUpdate::Mod { old_lsa, new_lsa } => (Some(old_lsa), Some(new_lsa)),
            LsaUpdate::Del { lsa } => (Some(lsa), None),
        }
    }

    pub fn combine(self, subsequent: Self) -> Result<Option<Self>, Error> {
        if self.id() != subsequent.id() {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "LsaUpdate::combine() called with self {} and subsequent {}",
                    self.id(),
                    subsequent.id(),
                ),
            ));
        }

        // rustc won't let us chain these conditions :(
        let mismatch = if self.new_lsa().is_some() != subsequent.old_lsa().is_some() {
            true
        } else if let Some(new_lsa) = self.new_lsa()
            && let Some(old_lsa) = subsequent.old_lsa()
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
                    self.new_lsa(),
                    subsequent.old_lsa(),
                ),
            ));
        }

        let (old_lsa, _) = self.split();
        let (_, new_lsa) = subsequent.split();

        if let Some(new_lsa) = new_lsa {
            if let Some(old_lsa) = old_lsa {
                Ok(Some(LsaUpdate::new_mod(old_lsa, new_lsa).unwrap()))
            } else {
                Ok(Some(LsaUpdate::new_add(new_lsa)))
            }
        } else {
            if let Some(old_lsa) = old_lsa {
                Ok(Some(LsaUpdate::new_del(old_lsa)))
            } else {
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod test {
    use std::sync::Arc;

    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
    };

    use super::LsaUpdate;
    use crate::lsa::{Lsa, Valid, valid::Local};

    #[test]
    fn test_id() {
        let mut lsa_local = Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            None,
        );

        let lsa_rib = Arc::new(lsa_local.sign());

        assert_eq!(LsaUpdate::new_add(&lsa_rib).id(), lsa_local.id());

        assert_eq!(LsaUpdate::new_del(lsa_rib).id(), lsa_local.id());
    }

    #[test]
    fn test_combine() {
        let mut lsa_local = Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            None,
        );

        let lsa_rib = Arc::new(lsa_local.sign());
        let lsa_rib2 = Arc::new(lsa_local.sign());

        let a = LsaUpdate::new_add(&lsa_rib);

        let b = LsaUpdate::new_mod(lsa_rib, &lsa_rib2).unwrap();

        let c = a.combine(b).unwrap().unwrap();

        assert!(c.old_lsa().is_none());
        assert!(Arc::ptr_eq(&c.new_lsa().unwrap(), &lsa_rib2));
    }

    #[test]
    fn test_combine_vanish() {
        let mut lsa_local = Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            None,
        );

        let lsa_rib = Arc::new(lsa_local.sign());

        let a = LsaUpdate::new_add(&lsa_rib);

        let b = LsaUpdate::new_del(lsa_rib);

        assert!(a.combine(b).unwrap().is_none());
    }

    #[test]
    fn test_combine_wrong_id() {
        let mut lsa_local = Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            None,
        );

        let lsa_rib = Arc::new(lsa_local.sign());

        let mut lsa2_local = Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            None,
        );

        let lsa2_rib = Arc::new(lsa2_local.sign());

        let a = LsaUpdate::new_add(lsa_rib);

        let b = LsaUpdate::new_add(lsa2_rib);

        assert!(a.combine(b).is_err());
    }

    #[test]
    fn test_combine_wrong_intermediate() {
        let mut lsa_local = Lsa::<Valid<Local>>::new(
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            None,
        );

        let lsa_rib = Arc::new(lsa_local.sign());

        let a = LsaUpdate::new_add(&lsa_rib);

        let b = LsaUpdate::new_add(lsa_rib);

        assert!(a.combine(b).is_err());
    }
}

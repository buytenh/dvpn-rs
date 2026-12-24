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

use crate::ConfigPeerType;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PeerType {
    Epeer,
    Customer,
    Transit,
    Ipeer,
}

impl PeerType {
    pub fn is_customer(&self) -> bool {
        match self {
            PeerType::Epeer => false,
            PeerType::Customer => true,
            PeerType::Transit => false,
            PeerType::Ipeer => true,
        }
    }

    pub fn is_transit(&self) -> bool {
        match self {
            PeerType::Epeer => false,
            PeerType::Customer => false,
            PeerType::Transit => true,
            PeerType::Ipeer => true,
        }
    }

    pub fn reverse(&self) -> Self {
        match self {
            PeerType::Epeer => PeerType::Epeer,
            PeerType::Customer => PeerType::Transit,
            PeerType::Transit => PeerType::Customer,
            PeerType::Ipeer => PeerType::Ipeer,
        }
    }

    pub fn to_config_peer_type(&self) -> ConfigPeerType {
        match self {
            PeerType::Epeer => ConfigPeerType::Epeer,
            PeerType::Customer => ConfigPeerType::Customer,
            PeerType::Transit => ConfigPeerType::Transit,
            PeerType::Ipeer => ConfigPeerType::Ipeer,
        }
    }

    pub fn common(&self, other: Self) -> Self {
        match (self, other) {
            (PeerType::Epeer, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Epeer, PeerType::Customer) => PeerType::Epeer,
            (PeerType::Epeer, PeerType::Transit) => PeerType::Epeer,
            (PeerType::Epeer, PeerType::Ipeer) => PeerType::Epeer,
            (PeerType::Customer, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Customer, PeerType::Customer) => PeerType::Customer,
            (PeerType::Customer, PeerType::Transit) => PeerType::Epeer,
            (PeerType::Customer, PeerType::Ipeer) => PeerType::Customer,
            (PeerType::Transit, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Transit, PeerType::Customer) => PeerType::Epeer,
            (PeerType::Transit, PeerType::Transit) => PeerType::Transit,
            (PeerType::Transit, PeerType::Ipeer) => PeerType::Transit,
            (PeerType::Ipeer, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Ipeer, PeerType::Customer) => PeerType::Customer,
            (PeerType::Ipeer, PeerType::Transit) => PeerType::Transit,
            (PeerType::Ipeer, PeerType::Ipeer) => PeerType::Ipeer,
        }
    }

    pub fn agree_reverse(&self, reverse: Self) -> Self {
        self.common(reverse.reverse())
    }

    pub fn remove_local_transit(&self) -> Self {
        match self {
            PeerType::Epeer => PeerType::Epeer,
            PeerType::Customer => PeerType::Epeer,
            PeerType::Transit => PeerType::Transit,
            PeerType::Ipeer => PeerType::Transit,
        }
    }
}

#[cfg(test)]
mod test {
    use super::PeerType;

    const ALL: [PeerType; 4] = [
        PeerType::Epeer,
        PeerType::Customer,
        PeerType::Transit,
        PeerType::Ipeer,
    ];

    #[test]
    fn test_common() {
        for a in &ALL {
            let a_is_customer = a.is_customer();
            let a_is_transit = a.is_transit();

            for b in &ALL {
                let common = a.common(*b);

                assert_eq!(common.is_customer(), a_is_customer && b.is_customer());
                assert_eq!(common.is_transit(), a_is_transit && b.is_transit());
            }
        }
    }
}

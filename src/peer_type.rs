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

    pub fn agree(&self, reverse: Self) -> Self {
        match (self, reverse) {
            (PeerType::Epeer, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Epeer, PeerType::Customer) => PeerType::Epeer,
            (PeerType::Epeer, PeerType::Transit) => PeerType::Epeer,
            (PeerType::Epeer, PeerType::Ipeer) => PeerType::Epeer,
            (PeerType::Customer, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Customer, PeerType::Customer) => PeerType::Epeer,
            (PeerType::Customer, PeerType::Transit) => PeerType::Customer,
            (PeerType::Customer, PeerType::Ipeer) => PeerType::Customer,
            (PeerType::Transit, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Transit, PeerType::Customer) => PeerType::Transit,
            (PeerType::Transit, PeerType::Transit) => PeerType::Epeer,
            (PeerType::Transit, PeerType::Ipeer) => PeerType::Transit,
            (PeerType::Ipeer, PeerType::Epeer) => PeerType::Epeer,
            (PeerType::Ipeer, PeerType::Customer) => PeerType::Transit,
            (PeerType::Ipeer, PeerType::Transit) => PeerType::Customer,
            (PeerType::Ipeer, PeerType::Ipeer) => PeerType::Ipeer,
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
    fn test_agree() {
        for forward in &ALL {
            let forward_is_customer = forward.is_customer();
            let forward_is_transit = forward.is_transit();

            for backward in &ALL {
                let agreed = forward.agree(*backward);

                assert_eq!(
                    agreed.is_customer(),
                    forward_is_customer && backward.is_transit()
                );

                assert_eq!(
                    agreed.is_transit(),
                    forward_is_transit && backward.is_customer()
                );
            }
        }
    }
}

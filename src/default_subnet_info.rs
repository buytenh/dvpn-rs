/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2026 Lennert Buytenhek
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

use std::{collections::BTreeMap, net::Ipv4Addr};

use futures::stream::{StreamExt, TryStreamExt};
use netlink_packet_core::NetlinkPayload;
use netlink_packet_route::{
    AddressFamily, RouteNetlinkMessage,
    neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage},
    route::{RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteType},
};
use rtnetlink::{
    Error, MulticastGroup, new_connection_with_strict_check, new_multicast_connection,
};
use tokio::sync::watch;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct DefaultSubnetInfo {
    pub gateway_ip: Ipv4Addr,
    pub gateway_lladdr: [u8; 6],
    pub local_ip: Ipv4Addr,
}

pub async fn default_subnet_info_monitor(
    tx: watch::Sender<Option<DefaultSubnetInfo>>,
) -> Result<(), Error> {
    let (connection, _handle, mut messages) =
        new_multicast_connection(&[MulticastGroup::Neigh, MulticastGroup::Ipv4Route]).unwrap();

    let mut state = RtnetlinkState::default();

    {
        let (connection, handle, _receiver) = new_connection_with_strict_check().unwrap();

        let extract = async {
            let mut msgs = handle
                .route()
                .dump()
                .match_protocol(RouteProtocol::Unspec)
                .execute();

            while let Some(msg) = msgs.try_next().await? {
                state.new_route(&msg);
            }

            let mut msgs = handle
                .neighbour()
                .dump()
                .match_family(AddressFamily::Inet)
                .execute();

            while let Some(msg) = msgs.try_next().await? {
                state.new_neighbour(&msg);
            }

            Ok(())
        };

        tokio::select! {
            _ = connection => panic!("Netlink connection terminated"),
            ret = extract => ret?,
        }
    }

    let mut default_subnet_info = state.default_subnet_info();

    if tx.send(default_subnet_info).is_err() {
        return Ok(());
    }

    let updater = async {
        while let Some(item) = messages.next().await {
            match item {
                Ok((message, _addr)) => {
                    if let NetlinkPayload::InnerMessage(inner) = message.payload {
                        match inner {
                            RouteNetlinkMessage::NewRoute(msg) => {
                                state.new_route(&msg);
                            }
                            RouteNetlinkMessage::DelRoute(msg) => {
                                state.del_route(&msg);
                            }
                            RouteNetlinkMessage::NewNeighbour(msg) => {
                                state.new_neighbour(&msg);
                            }
                            RouteNetlinkMessage::DelNeighbour(msg) => {
                                state.del_neighbour(&msg);
                            }
                            _ => {}
                        }
                    }
                }
                Err(err) => {
                    panic!("Multicast stream error: {}", err);
                }
            }

            let default_subnet_info_new = state.default_subnet_info();

            if default_subnet_info != default_subnet_info_new {
                default_subnet_info = default_subnet_info_new;

                if tx.send(default_subnet_info).is_err() {
                    break;
                }
            }
        }
    };

    tokio::select! {
        _ = connection => panic!("Netlink connection terminated"),
        _ = updater => unreachable!(),
    }
}

#[derive(Default)]
struct RtnetlinkState {
    // priority -> (oif, gateway, prefsrc)
    default_routes: BTreeMap<u32, (u32, Ipv4Addr, Ipv4Addr)>,

    // (ifindex, addr) -> lladdr
    neighbours: BTreeMap<(u32, Ipv4Addr), [u8; 6]>,
}

impl RtnetlinkState {
    fn default_subnet_info(&self) -> Option<DefaultSubnetInfo> {
        if let Some((_priority, (oif, gateway_ip, prefsrc))) = self.default_routes.first_key_value()
            && let Some(lladdr) = self.neighbours.get(&(*oif, *gateway_ip))
        {
            Some(DefaultSubnetInfo {
                gateway_ip: *gateway_ip,
                gateway_lladdr: *lladdr,
                local_ip: *prefsrc,
            })
        } else {
            None
        }
    }

    fn new_route(&mut self, msg: &RouteMessage) {
        if msg.header.address_family == AddressFamily::Inet
            && msg.header.destination_prefix_length == 0
            && msg.header.table == RouteHeader::RT_TABLE_MAIN
        {
            let mut gateway = None;
            let mut prefsrc = None;
            let mut oif = None;
            let mut priority = 0;

            for attr in &msg.attributes {
                match attr {
                    RouteAttribute::Gateway(RouteAddress::Inet(ip)) => {
                        gateway = Some(ip);
                    }
                    RouteAttribute::PrefSource(RouteAddress::Inet(ip)) => {
                        prefsrc = Some(ip);
                    }
                    RouteAttribute::Oif(ifindex) => {
                        oif = Some(ifindex);
                    }
                    RouteAttribute::Priority(value) => {
                        priority = *value;
                    }
                    _ => {}
                }
            }

            if let Some(gateway) = gateway
                && let Some(prefsrc) = prefsrc
                && let Some(oif) = oif
            {
                self.default_routes
                    .insert(priority, (*oif, *gateway, *prefsrc));
            } else {
                self.default_routes.remove(&priority);
            }
        }
    }

    fn del_route(&mut self, msg: &RouteMessage) {
        if msg.header.address_family == AddressFamily::Inet
            && msg.header.destination_prefix_length == 0
            && msg.header.table == RouteHeader::RT_TABLE_MAIN
        {
            let mut priority = 0;

            for attr in &msg.attributes {
                if let RouteAttribute::Priority(value) = attr {
                    priority = *value;
                }
            }

            self.default_routes.remove(&priority);
        }
    }

    fn new_neighbour(&mut self, msg: &NeighbourMessage) {
        if msg.header.family == AddressFamily::Inet && msg.header.kind == RouteType::Unicast {
            let mut destination = None;
            let mut lladdr = None;

            for attr in &msg.attributes {
                match attr {
                    NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)) => {
                        destination = Some(*ip);
                    }
                    NeighbourAttribute::LinkLayerAddress(addr) => {
                        lladdr = Some(addr.clone());
                    }
                    _ => {}
                }
            }

            if let Some(destination) = destination {
                if let Some(lladdr) = lladdr
                    && let Ok(lladdr) = lladdr.try_into()
                {
                    self.neighbours
                        .insert((msg.header.ifindex, destination), lladdr);
                } else {
                    self.neighbours.remove(&(msg.header.ifindex, destination));
                }
            }
        }
    }

    fn del_neighbour(&mut self, msg: &NeighbourMessage) {
        if msg.header.family == AddressFamily::Inet && msg.header.kind == RouteType::Unicast {
            let mut destination = None;

            for attr in &msg.attributes {
                if let NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)) = attr {
                    destination = Some(*ip);
                }
            }

            if let Some(destination) = destination {
                self.neighbours.remove(&(msg.header.ifindex, destination));
            }
        }
    }
}

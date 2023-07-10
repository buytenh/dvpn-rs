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

use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{Debug, Display, Formatter},
    mem::take,
};

use light_ini::{IniHandler, IniParser};

use crate::NodeId;

// TODO: Remove all allow(unused) directives sometime in the future

#[derive(Debug)]
pub struct Config {
    node_name: Option<String>,
    private_key: String,
    public_key: String,
    role_key: String,
    #[allow(unused)]
    connect_entries: BTreeMap<String, ConfigConnectEntry>,
}

#[derive(Debug)]
pub struct ConfigConnectEntry {
    #[allow(unused)]
    hostname: String,
    #[allow(unused)]
    port: u16,
    #[allow(unused)]
    fingerprint: ConfigFingerprint,
    #[allow(unused)]
    peer_type: ConfigPeerType,
    #[allow(unused)]
    tun_interface: String,
    #[allow(unused)]
    cost: ConfigCost,
}

#[derive(Debug)]
pub enum ConfigCost {
    #[allow(unused)]
    Cost(u32),
    #[allow(unused)]
    CostAddRTT(u32),
}

#[derive(Debug)]
pub enum ConfigFingerprint {
    #[allow(unused)]
    Any,
    #[allow(unused)]
    Cname,
    #[allow(unused)]
    Match(NodeId),
}

#[derive(Debug)]
pub enum ConfigPeerType {
    #[allow(unused)]
    DbOnly,
    #[allow(unused)]
    Epeer,
    #[allow(unused)]
    Customer,
    #[allow(unused)]
    Transit,
    #[allow(unused)]
    Ipeer,
}

impl Config {
    pub fn parse(file: &str) -> Option<Config> {
        let mut config = Config {
            node_name: None,
            private_key: "/etc/pki/tls/dvpn/dvpn.key".to_owned(),
            public_key: "/etc/pki/tls/dvpn/dvpn.pub".to_owned(),
            role_key: "/etc/pki/tls/dvpn/role.key".to_owned(),
            connect_entries: BTreeMap::new(),
        };

        let mut handler = ConfigParseState {
            config: &mut config,
            default_port: 19275,
            peer: None,
            connect: None,
            listen: None,
            peer_fingerprint: None,
            peer_type: None,
            tun_interface: None,
            cost: None,
            connection_limit: None,
        };

        let mut parser = IniParser::new(&mut handler);

        let res = parser.parse_file(file);
        if res.is_err() {
            eprintln!("{}", res.err().unwrap());
            return None;
        }

        handler.check_flush_section();

        Some(config)
    }
}

#[derive(Debug)]
struct ConfigParseError {
    error: String,
}

impl Error for ConfigParseError {}

impl Display for ConfigParseError {
    fn fmt(&self, f: &mut Formatter) -> Result<(), std::fmt::Error> {
        write!(f, "{}", self.error)
    }
}

#[derive(Debug)]
struct ConfigParseState<'a> {
    config: &'a mut Config,
    default_port: u16,

    peer: Option<String>,
    connect: Option<(String, u16)>,
    listen: Option<(String, u16)>,
    peer_fingerprint: Option<ConfigFingerprint>,
    peer_type: Option<ConfigPeerType>,
    tun_interface: Option<String>,
    cost: Option<String>,
    connection_limit: Option<String>,
}

impl<'a> ConfigParseState<'a> {
    fn check_flush_section(&mut self) {
        if self.peer.is_some() {
            let _peer = take(&mut self.peer).unwrap();
            let _connect = take(&mut self.connect);
            let _listen = take(&mut self.listen);
            let _peer_fingerprint = take(&mut self.peer_fingerprint);
            let _peer_type = take(&mut self.peer_type);
            let _tun_interface = take(&mut self.tun_interface);
            let _cost = take(&mut self.cost);
            let _connection_limit = take(&mut self.connection_limit);
        }
    }
}

impl<'a> IniHandler for ConfigParseState<'a> {
    type Error = ConfigParseError;

    fn section(&mut self, name: &str) -> Result<(), Self::Error> {
        self.check_flush_section();
        self.peer = Some(name.to_owned());
        Ok(())
    }

    fn option(&mut self, key: &str, value: &str) -> Result<(), Self::Error> {
        if self.peer.is_none() {
            if key.eq_ignore_ascii_case("DefaultPort") {
                let port: Result<u16, _> = value.parse::<u16>();
                if port.is_err() {
                    return Err(ConfigParseError {
                        error: format!("error parsing {}={}: {}", key, value, port.err().unwrap()),
                    });
                }
                self.default_port = port.unwrap();
            } else if key.eq_ignore_ascii_case("NodeName") {
                self.config.node_name = Some(value.to_owned());
            } else if key.eq_ignore_ascii_case("PrivateKey") {
                self.config.private_key = value.to_owned();
            } else if key.eq_ignore_ascii_case("PublicKey") {
                self.config.public_key = value.to_owned();
            } else if key.eq_ignore_ascii_case("RoleKey") {
                self.config.role_key = value.to_owned();
            }
        } else {
            todo!()
        }
        Ok(())
    }
}

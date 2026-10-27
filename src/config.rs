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
    collections::BTreeMap, env, fmt::Debug, fs::read, io::Error, net::hostname, str::FromStr,
};

use getopts::Options;
use light_ini::{IniHandler, IniParser};
use openssl::pkey::{PKey, Private};

use crate::NodeId;

#[derive(Debug)]
pub struct Config {
    pub node_name: Option<String>,
    pub local_id: NodeId,
    pub private_key: Option<PKey<Private>>,
    pub connect_entries: BTreeMap<String, (String, NodeId)>,
}

impl Config {
    pub fn parse() -> Config {
        let mut opts = Options::new();
        opts.optopt("c", "", "set configuration file name", "NAME");

        let args: Vec<String> = env::args().collect();

        match opts.parse(&args[1..]).unwrap().opt_str("c") {
            None => Self::parse_file_internal("/etc/dvpn.ini"),
            Some(file) => Self::parse_file_internal(&file),
        }
        .unwrap()
    }

    fn parse_file_internal(file: &str) -> Result<Config, Error> {
        let mut state = ConfigParseState::new();

        IniParser::new(&mut state)
            .parse_file(file)
            .map_err(|err| Error::other(format!("{}", err)))?;

        state.check_flush_section()?;

        let node_name = state.node_name.or_else(|| {
            hostname()
                .as_deref()
                .ok()
                .and_then(|os_str| os_str.try_into().ok())
                .map(|hostname: &str| match hostname.split_once(".") {
                    None => hostname.to_owned(),
                    Some((first, _rest)) => first.to_owned(),
                })
        });

        let private_key = read(state.private_key_file)
            .ok()
            .and_then(|key| PKey::private_key_from_pem(&key).ok());

        let local_id = match &private_key {
            None => NodeId::from_pkey(&PKey::public_key_from_pem(&read(state.public_key_file)?)?)?,
            Some(key) => NodeId::from_pkey(key)?,
        };

        Ok(Config {
            node_name,
            local_id,
            private_key,
            connect_entries: state.connect_entries,
        })
    }
}

#[derive(Debug)]
struct ConfigParseState {
    node_name: Option<String>,
    private_key_file: String,
    public_key_file: String,

    peer_section: Option<String>,
    peer_connect: Option<String>,
    peer_fingerprint: Option<NodeId>,

    connect_entries: BTreeMap<String, (String, NodeId)>,
}

impl ConfigParseState {
    fn new() -> Self {
        ConfigParseState {
            node_name: None,
            private_key_file: "/etc/pki/tls/dvpn/dvpn.key".to_owned(),
            public_key_file: "/etc/pki/tls/dvpn/dvpn.pub".to_owned(),

            peer_section: None,
            peer_connect: None,
            peer_fingerprint: None,

            connect_entries: BTreeMap::new(),
        }
    }

    fn check_flush_section(&mut self) -> Result<(), Error> {
        if let Some(peer_section) = self.peer_section.take() {
            let Some(peer_connect) = self.peer_connect.take() else {
                return Err(Error::other(format!(
                    "Peer section {} has no Connect= clause",
                    peer_section,
                )));
            };

            let Some(peer_fingerprint) = self.peer_fingerprint.take() else {
                return Err(Error::other(format!(
                    "Peer section {} has no PeerFingerprint= clause",
                    peer_section,
                )));
            };

            self.connect_entries
                .insert(peer_section, (peer_connect, peer_fingerprint));
        }

        Ok(())
    }
}

impl IniHandler for ConfigParseState {
    type Error = Error;

    fn section(&mut self, name: &str) -> Result<(), Error> {
        self.check_flush_section()?;

        self.peer_section = Some(name.to_owned());

        Ok(())
    }

    fn option(&mut self, key: &str, value: &str) -> Result<(), Error> {
        if key.starts_with('#') {
            // Ignore comments.
            return Ok(());
        }

        match &self.peer_section {
            None => {
                if key.eq_ignore_ascii_case("NodeName") {
                    self.node_name = Some(value.to_owned());
                } else if key.eq_ignore_ascii_case("PrivateKey") {
                    self.private_key_file = value.to_owned();
                } else if key.eq_ignore_ascii_case("PublicKey") {
                    self.public_key_file = value.to_owned();
                } else {
                    return Err(Error::other(format!("Unknown option {}={}", key, value)));
                }
            }
            Some(peer_section) => {
                if key.eq_ignore_ascii_case("Connect") {
                    self.peer_connect = Some(value.to_owned());
                } else if key.eq_ignore_ascii_case("PeerFingerprint") {
                    self.peer_fingerprint = Some(NodeId::from_str(value)?)
                } else {
                    return Err(Error::other(format!(
                        "Unknown option [{}] {}={}",
                        peer_section, key, value
                    )));
                }
            }
        }

        Ok(())
    }
}

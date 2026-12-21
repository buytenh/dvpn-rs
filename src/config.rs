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
    collections::{BTreeMap, btree_map::Entry},
    fmt::Debug,
    fs::read,
    io::Error,
    net::{IpAddr, SocketAddr, hostname},
    str::FromStr,
    sync::Arc,
};

use light_ini::{IniHandler, IniParser};
use openssl::pkey::{PKey, Private};
use tracing::error;

use crate::{NodeId, PeerType};

const DEFAULT_PORT: u16 = 19275;

#[derive(Debug)]
pub struct Config {
    pub node_name: Option<Box<str>>,
    pub local_id: NodeId,
    pub private_key: Option<PKey<Private>>,
    pub ca_keys: Box<[PKey<Private>]>,
    pub connect_entries: BTreeMap<Arc<str>, (Arc<str>, NodeId, ConfigPeerType)>,
    pub listen_entries: BTreeMap<SocketAddr, ConfigListenEntries>,
}

#[derive(Clone, Copy, Debug)]
pub enum ConfigPeerType {
    DbOnly,
    Epeer,
    Customer,
    Transit,
    Ipeer,
}

impl ConfigPeerType {
    pub fn peer_type(&self) -> Option<PeerType> {
        match self {
            ConfigPeerType::DbOnly => None,
            ConfigPeerType::Epeer => Some(PeerType::Epeer),
            ConfigPeerType::Customer => Some(PeerType::Customer),
            ConfigPeerType::Transit => Some(PeerType::Transit),
            ConfigPeerType::Ipeer => Some(PeerType::Ipeer),
        }
    }
}

pub type ConfigListenEntries = BTreeMap<NodeId, (Arc<str>, ConfigPeerType)>;

const DEFAULT_CA_KEY_FILE: &str = "/etc/pki/tls/dvpn/ca.key";

impl Config {
    pub fn parse(file: Option<&str>) -> Result<Config, Error> {
        Self::parse_file_internal(file.unwrap_or("/etc/dvpn.ini"))
    }

    fn parse_file_internal(file: &str) -> Result<Config, Error> {
        let mut state = ConfigParseState::new();

        IniParser::new(&mut state)
            .parse_file(file)
            .map_err(|err| Error::other(format!("{}", err)))?;

        state.check_flush_section()?;

        let node_name = state.node_name;

        let private_key = read(&*state.private_key_file)
            .ok()
            .and_then(|key| PKey::private_key_from_pem(&key).ok());

        let local_id = match &private_key {
            None => {
                NodeId::from_pkey(&PKey::public_key_from_pem(&read(&*state.public_key_file)?)?)?
            }
            Some(key) => NodeId::from_pkey(key)?,
        };

        let ca_keys = if state.ca_key_files.is_empty() {
            Box::from(
                read(DEFAULT_CA_KEY_FILE)
                    .ok()
                    .map(|key| PKey::private_key_from_pem(&key).unwrap())
                    .as_slice(),
            )
        } else {
            state
                .ca_key_files
                .iter()
                .map(|ca_key_file| {
                    PKey::private_key_from_pem(&read(&**ca_key_file).unwrap()).unwrap()
                })
                .collect()
        };

        let mut connect_entries = BTreeMap::new();

        let mut listen_entries: BTreeMap<SocketAddr, ConfigListenEntries> = BTreeMap::new();

        for (fingerprint, entries) in state.fingerprints {
            if fingerprint == local_id {
                error!(
                    ?entries,
                    "ignoring configured peer entries for local node ID"
                );
            } else {
                for entry in entries {
                    match entry {
                        Fingerprint::Connect {
                            name,
                            hostname,
                            peer_type,
                        } => {
                            connect_entries.insert(name, (hostname, fingerprint, peer_type));
                        }
                        Fingerprint::Listen {
                            name,
                            listen_addr,
                            peer_type,
                        } => {
                            let entry = listen_entries
                                .entry(listen_addr)
                                .or_default()
                                .entry(fingerprint);

                            match entry {
                                Entry::Vacant(vacant) => {
                                    vacant.insert((name, peer_type));
                                }
                                Entry::Occupied(occupied) => {
                                    error!(
                                        ?listen_addr,
                                        ?fingerprint,
                                        previous = ?occupied.get(),
                                        next = ?(name, peer_type),
                                        "duplicate listen peer entry"
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(Config {
            node_name,
            local_id,
            private_key,
            ca_keys,
            connect_entries,
            listen_entries,
        })
    }

    pub fn node_name(&self) -> Option<Box<str>> {
        self.node_name
            .clone()
            .or_else(|| {
                hostname()
                    .as_deref()
                    .ok()
                    .and_then(|os_str| os_str.try_into().ok())
                    .map(|hostname: &str| match hostname.split_once(".") {
                        None => hostname.into(),
                        Some((first, _rest)) => first.into(),
                    })
            })
            .filter(|hostname| !hostname.is_empty())
    }
}

#[derive(Debug)]
struct ConfigParseState {
    node_name: Option<Box<str>>,
    private_key_file: Box<str>,
    public_key_file: Box<str>,
    ca_key_files: Vec<Box<str>>,
    fingerprints: BTreeMap<NodeId, Vec<Fingerprint>>,

    peer_section: Option<Arc<str>>,
    peer_connect: Option<Arc<str>>,
    peer_listen: Option<SocketAddr>,
    peer_fingerprint: Option<NodeId>,
    peer_type: Option<ConfigPeerType>,
}

#[allow(dead_code)]
#[derive(Debug)]
enum Fingerprint {
    Connect {
        name: Arc<str>,
        hostname: Arc<str>,
        peer_type: ConfigPeerType,
    },
    Listen {
        name: Arc<str>,
        listen_addr: SocketAddr,
        peer_type: ConfigPeerType,
    },
}

impl ConfigParseState {
    fn new() -> Self {
        ConfigParseState {
            node_name: None,
            private_key_file: "/etc/pki/tls/dvpn/dvpn.key".into(),
            public_key_file: "/etc/pki/tls/dvpn/dvpn.pub".into(),
            ca_key_files: Vec::new(),
            fingerprints: BTreeMap::new(),

            peer_section: None,
            peer_connect: None,
            peer_listen: None,
            peer_fingerprint: None,
            peer_type: None,
        }
    }

    fn check_flush_section(&mut self) -> Result<(), Error> {
        if let Some(peer_section) = self.peer_section.take() {
            let peer_connect = self.peer_connect.take();
            let peer_listen = self.peer_listen.take();

            if peer_connect.is_none() && peer_listen.is_none() {
                return Err(Error::other(format!(
                    "Peer section {} has no Connect= clause and no Listen= clause",
                    peer_section,
                )));
            };

            if peer_connect.is_some() && peer_listen.is_some() {
                return Err(Error::other(format!(
                    "Peer section {} has both a Connect= clause and a Listen= clause",
                    peer_section,
                )));
            };

            let peer_connect_fingerprint = peer_connect
                .as_ref()
                .and_then(|hostname| NodeId::from_hostname(hostname));

            let peer_fingerprint = match self.peer_fingerprint.take() {
                None => match peer_connect_fingerprint {
                    None => {
                        return Err(Error::other(format!(
                            "Peer section {} has no PeerFingerprint= clause",
                            peer_section,
                        )));
                    }
                    Some(peer_connect_fingerprint) => peer_connect_fingerprint,
                },
                Some(peer_fingerprint) => {
                    if let Some(peer_connect_fingerprint) = peer_connect_fingerprint
                        && peer_fingerprint != peer_connect_fingerprint
                    {
                        return Err(Error::other(format!(
                            "Peer section {} has PeerFingerprint={} but implicit fingerprint {}",
                            peer_section, peer_fingerprint, peer_connect_fingerprint,
                        )));
                    }

                    peer_fingerprint
                }
            };

            let entry = self.fingerprints.entry(peer_fingerprint).or_default();

            let peer_type = self.peer_type.take();

            if let Some(peer_connect) = peer_connect {
                entry.push(Fingerprint::Connect {
                    name: peer_section,
                    hostname: peer_connect,
                    peer_type: peer_type.unwrap_or(ConfigPeerType::Transit),
                });
            } else if let Some(peer_listen) = peer_listen {
                entry.push(Fingerprint::Listen {
                    name: peer_section,
                    listen_addr: peer_listen,
                    peer_type: peer_type.unwrap_or(ConfigPeerType::Customer),
                });
            }
        }

        Ok(())
    }
}

impl IniHandler for ConfigParseState {
    type Error = Error;

    fn section(&mut self, name: &str) -> Result<(), Error> {
        self.check_flush_section()?;

        self.peer_section = Some(name.into());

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
                    self.node_name = Some(value.into());
                } else if key.eq_ignore_ascii_case("PrivateKey") {
                    self.private_key_file = value.into();
                } else if key.eq_ignore_ascii_case("PublicKey") {
                    self.public_key_file = value.into();
                } else if key.eq_ignore_ascii_case("CAKey") {
                    self.ca_key_files.push(value.into());
                } else if key.eq_ignore_ascii_case("RoleKey") {
                    // For compatibility with dvpn-c
                    self.ca_key_files.push(value.into());
                } else {
                    return Err(Error::other(format!("Unknown option {}={}", key, value)));
                }
            }
            Some(peer_section) => {
                if key.eq_ignore_ascii_case("Connect") {
                    self.peer_connect = Some(value.into());
                } else if key.eq_ignore_ascii_case("Listen") {
                    if let Ok(listen_addr) = SocketAddr::from_str(value) {
                        self.peer_listen = Some(listen_addr);
                    } else if let Ok(listen_addr) = IpAddr::from_str(value) {
                        self.peer_listen = Some(SocketAddr::new(listen_addr, DEFAULT_PORT));
                    } else {
                        return Err(Error::other(format!("Unable to parse Listen={}", value)));
                    }
                } else if key.eq_ignore_ascii_case("PeerFingerprint") {
                    self.peer_fingerprint = Some(NodeId::from_str(value)?)
                } else if key.eq_ignore_ascii_case("PeerType") {
                    self.peer_type = Some(if value.eq_ignore_ascii_case("dbonly") {
                        ConfigPeerType::DbOnly
                    } else if value.eq_ignore_ascii_case("epeer") {
                        ConfigPeerType::Epeer
                    } else if value.eq_ignore_ascii_case("customer") {
                        ConfigPeerType::Customer
                    } else if value.eq_ignore_ascii_case("transit") {
                        ConfigPeerType::Transit
                    } else if value.eq_ignore_ascii_case("ipeer") {
                        ConfigPeerType::Ipeer
                    } else {
                        return Err(Error::other(format!("Unable to parse PeerType={}", value)));
                    });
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

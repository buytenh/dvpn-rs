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

use std::{
    borrow::Cow,
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io::Error,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    pin::pin,
    process::Command,
    str::FromStr,
    sync::{Arc, Mutex},
    time::SystemTime,
};

use futures::{StreamExt, pending};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
};
use tracing::warn;

use crate::{
    FuturePool,
    dgp::instance::DgpInstanceState,
    dns::{
        consts::{
            CLASS_IN, QTYPE_ANY, QTYPE_AXFR, QTYPE_IXFR, TYPE_A, TYPE_AAAA, TYPE_NS, TYPE_OPT,
            TYPE_PTR, TYPE_SOA,
        },
        message::Message,
        name::{Name, NameOffsets},
        rr::Rr,
    },
    tun::ANCHOR_INTERFACE,
};

const LISTENING_ADDR: &str = "127.0.68.86:53";

const TOP_LEVEL_DOMAIN: &str = "dvpn";

const TTL: u32 = 10;

const REFRESH: u32 = 10800;
const RETRY: u32 = 900;
const EXPIRE: u32 = 604800;
const MINIMUM: u32 = 180;

pub async fn dns_server(
    node_name: &str,
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
) -> ! {
    let listening_addr = SocketAddrV4::from_str(LISTENING_ADDR).unwrap();

    let _ = Command::new("resolvectl")
        .arg("dns")
        .arg(ANCHOR_INTERFACE)
        .arg(format!("{}", listening_addr))
        .status();

    let _ = Command::new("resolvectl")
        .arg("domain")
        .arg(ANCHOR_INTERFACE)
        .arg(format!("~{}", TOP_LEVEL_DOMAIN))
        .arg("~f.2.0.0.1.0.0.2.ip6.arpa")
        .status();

    let dns_info = RefCell::new(DnsInfo::new(node_name, *listening_addr.ip()));

    tokio::select! {
        _ = dns_info_updater(dgp_instance_state_handle, &dns_info) => unreachable!(),
        _ = query_handler(listening_addr, &dns_info) => unreachable!(),
    }
}

#[derive(Debug)]
struct DnsInfo {
    local_name: Name<'static>,
    responsible_person: Name<'static>,
    local_addr: Ipv4Addr,
    forward: BTreeMap<String, BTreeSet<Ipv6Addr>>,
    reverse: BTreeMap<Ipv6Addr, BTreeSet<Name<'static>>>,
    serial: u64,
}

impl DnsInfo {
    fn new(local_node: &str, local_addr: Ipv4Addr) -> Self {
        let mut local_name = Name::new();
        local_name
            .append_component_cow(local_node.to_string().into())
            .unwrap();
        local_name
            .append_component_cow(TOP_LEVEL_DOMAIN.into())
            .unwrap();

        let mut responsible_person = Name::new();
        responsible_person
            .append_component_cow("hostmaster".into())
            .unwrap();
        responsible_person
            .append_component_cow(local_node.to_string().into())
            .unwrap();
        responsible_person
            .append_component_cow(TOP_LEVEL_DOMAIN.into())
            .unwrap();

        let mut dns_info = DnsInfo {
            local_name,
            responsible_person,
            local_addr,
            forward: BTreeMap::new(),
            reverse: BTreeMap::new(),
            serial: 0,
        };

        dns_info.update_serial();

        dns_info
    }

    fn add_host(&mut self, host: &str, addr: Ipv6Addr) -> Result<(), Error> {
        // TODO: encode `host` using IDNA

        Name::is_valid_component(host.as_bytes())?;

        self.forward
            .entry(host.to_ascii_lowercase())
            .or_default()
            .insert(addr);

        {
            let mut name = Name::new();

            name.append_component_cow(host.to_string().into()).unwrap();
            name.append_component_cow(TOP_LEVEL_DOMAIN.into()).unwrap();

            self.reverse.entry(addr).or_default().insert(name);
        }

        Ok(())
    }

    fn del_host(&mut self, host: &str, addr: Ipv6Addr) -> Result<(), Error> {
        // TODO: encode `host` using IDNA

        Name::is_valid_component(host.as_bytes())?;

        {
            let addr_set = self.forward.get_mut(&host.to_ascii_lowercase()).unwrap();

            assert!(addr_set.remove(&addr));

            if addr_set.is_empty() {
                assert!(self.forward.remove(&host.to_ascii_lowercase()).is_some());
            }
        }

        {
            let name_set = self.reverse.get_mut(&addr).unwrap();

            let mut name = Name::new();

            name.append_component_cow(host.to_string().into()).unwrap();
            name.append_component_cow(TOP_LEVEL_DOMAIN.into()).unwrap();

            assert!(name_set.remove(&name));

            if name_set.is_empty() {
                assert!(self.reverse.remove(&addr).is_some());
            }
        }

        Ok(())
    }

    fn update_serial(&mut self) {
        self.serial = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .max(self.serial + 1);
    }
}

async fn dns_info_updater(
    dgp_instance_state_handle: &Arc<Mutex<DgpInstanceState>>,
    dns_info: &RefCell<DnsInfo>,
) -> ! {
    let (mut rx, update_set) = dgp_instance_state_handle
        .lock()
        .unwrap()
        .loc_rib
        .subscribe_updates("dns server");

    while rx.changed().await.is_ok() {
        let mut update_set = update_set.lock().unwrap();

        if !update_set.is_empty() {
            let mut dns_info = dns_info.borrow_mut();

            let mut changes = false;

            while let Some(update) = update_set.pop_first() {
                let addr = update.id().to_orchid();
                let old_name = update.old_lsa().and_then(|lsa| lsa.node_name());
                let new_name = update.new_lsa().and_then(|lsa| lsa.node_name());

                if let Some(old_name) = old_name {
                    if let Some(new_name) = new_name {
                        if old_name != new_name {
                            let _ = dns_info.del_host(old_name, addr);
                            let _ = dns_info.add_host(new_name, addr);

                            changes = true;
                        }
                    } else {
                        let _ = dns_info.del_host(old_name, addr);

                        changes = true;
                    }
                } else if let Some(new_name) = new_name {
                    let _ = dns_info.add_host(new_name, addr);

                    changes = true;
                }
            }

            if changes {
                dns_info.update_serial();
            }
        }
    }

    loop {
        pending!();
    }
}

async fn query_handler(listening_addr: SocketAddrV4, dns_info: &RefCell<DnsInfo>) -> ! {
    let tcp_socket = TcpSocket::new_v4().unwrap();
    tcp_socket.set_reuseaddr(true).unwrap();
    tcp_socket.set_reuseport(true).unwrap();
    tcp_socket.bind(SocketAddr::V4(listening_addr)).unwrap();
    let tcp_listener = tcp_socket.listen(1024).unwrap();

    let udp_socket = UdpSocket::bind(&listening_addr).await.unwrap();

    println!("listening on {}", listening_addr);

    let mut tcp_connections = FuturePool::new();

    let mut udp_handler = pin!(udp_handler(dns_info, udp_socket));

    loop {
        tokio::select! {
            ret = tcp_listener.accept() => match ret {
                Ok((stream, remote_addr)) => {
                    tcp_connections.push(tcp_connection_handler_wrap(
                        dns_info,
                        stream,
                        remote_addr,
                    ));
                }
                Err(err) => {
                    println!("error accepting TCP connection: {}", err);
                }
            },
            _ = tcp_connections.next() => {},
            _ = &mut udp_handler => {},
        }
    }
}

async fn tcp_connection_handler_wrap(
    dns_info: &RefCell<DnsInfo>,
    stream: TcpStream,
    remote_addr: SocketAddr,
) {
    if let Err(err) = tcp_connection_handler(dns_info, stream).await {
        warn!(?remote_addr, ?err, "DNS TCP connection terminated");
    }
}

async fn tcp_connection_handler(
    dns_info: &RefCell<DnsInfo>,
    mut stream: TcpStream,
) -> Result<(), Error> {
    loop {
        let mut len = [0, 0];

        stream.read_exact(&mut len).await?;

        let len = usize::from(u16::from_be_bytes(len));

        let mut pkt = vec![0; len];

        stream.read_exact(&mut pkt).await?;

        let Some(msg) = Message::parse(&pkt) else {
            return Err(Error::other("Can't parse DNS query"));
        };

        let Some(reply) = make_reply(dns_info, &msg) else {
            return Err(Error::other("No reply for DNS query"));
        };

        let mut reply_serialised = Vec::new();

        // Reserve space for length bytes
        reply_serialised.push(0);
        reply_serialised.push(0);

        reply.serialise_into(&mut reply_serialised, &mut NameOffsets::new());

        if cfg!(debug_assertions) {
            assert_eq!(reply, Message::parse(&reply_serialised[2..]).unwrap());
        }

        let Ok(len): Result<u16, _> = (reply_serialised.len() - 2).try_into() else {
            return Err(Error::other("DNS reply too large"));
        };

        reply_serialised[0..2].copy_from_slice(&len.to_be_bytes());

        stream.write_all(&reply_serialised).await?;
    }
}

async fn udp_handler(dns_info: &RefCell<DnsInfo>, udp_socket: UdpSocket) -> ! {
    let mut udp_pkt = [0; 1472];

    loop {
        match udp_socket.recv_from(&mut udp_pkt).await {
            Ok((len, addr)) => {
                if let Some(msg) = Message::parse(&udp_pkt[..len])
                    && let Some(reply) = make_reply(dns_info, &msg)
                {
                    let reply_serialised = reply.serialise();

                    if cfg!(debug_assertions) {
                        assert_eq!(reply, Message::parse(&reply_serialised).unwrap());
                    }

                    let _ = udp_socket.send_to(&reply_serialised, addr).await;
                }
            }
            Err(err) => {
                println!("error receiving UDP packet: {:?}", err);
            }
        }
    }
}

fn make_reply<'a>(dns_info: &'a RefCell<DnsInfo>, query: &Message<'a>) -> Option<Message<'a>> {
    // Don't reply to replies
    if (query.flags() & 0x8000) == 0x8000 {
        return None;
    }

    // Various request validity checks
    if (query.flags() & 0xfedf) != 0x0000
        || query.questions().len() != 1
        || !query.answers().is_empty()
        || !query.authorities().is_empty()
        || query.additionals().len() > 1
    {
        return Some(query.reply_formerr());
    }

    let q = &query.questions()[0];

    if q.qclass() != CLASS_IN {
        return Some(query.reply_refused());
    }

    if q.qtype() == TYPE_OPT {
        return Some(query.reply_formerr());
    }

    // TODO: implement zone transfers
    if q.qtype() == QTYPE_IXFR || q.qtype() == QTYPE_AXFR {
        return Some(query.reply_refused());
    }

    let dns_info = dns_info.borrow();

    let soa = || {
        Rr::soa(
            q.qname().clone(),
            TTL,
            dns_info.local_name.clone(),
            dns_info.responsible_person.clone(),
            dns_info.serial as u32,
            REFRESH,
            RETRY,
            EXPIRE,
            MINIMUM,
        )
    };

    let mut answers = Vec::new();
    let mut authorities = Vec::new();
    let mut additionals = Vec::new();

    if q.qname().ends_with(&[TOP_LEVEL_DOMAIN]) {
        if q.qname().components().len() == 1 {
            if q.qtype() == TYPE_NS || q.qtype() == QTYPE_ANY {
                answers.push(Rr::ns(q.qname().clone(), TTL, dns_info.local_name.clone()));

                additionals.push(Rr::a(dns_info.local_name.clone(), TTL, dns_info.local_addr));
            }

            if q.qtype() == TYPE_SOA || q.qtype() == QTYPE_ANY {
                answers.push(soa());
            }
        } else if q.qname().components().len() == 2 {
            let Some(addrs) = dns_info
                .forward
                .get(&*to_ascii_lowercase(&q.qname().components()[0]))
            else {
                return Some(query.reply_nxdomain(soa()));
            };

            if (q.qtype() == TYPE_A || q.qtype() == QTYPE_ANY)
                && q.qname().components()[0]
                    .eq_ignore_ascii_case(&dns_info.local_name.components()[0])
            {
                answers.push(Rr::a(q.qname().clone(), TTL, dns_info.local_addr));
            }

            if q.qtype() == TYPE_AAAA || q.qtype() == QTYPE_ANY {
                for addr in addrs {
                    answers.push(Rr::aaaa(q.qname().clone(), TTL, *addr));
                }
            }
        }

        if answers.is_empty() {
            authorities.push(soa());
        }

        Some(query.reply_noerror(answers, authorities, additionals))
    } else if q
        .qname()
        .ends_with(&["f", "2", "0", "0", "1", "0", "0", "2", "ip6", "arpa"])
    {
        if q.qname().components().len() == 10 {
            if q.qtype() == TYPE_NS || q.qtype() == QTYPE_ANY {
                answers.push(Rr::ns(q.qname().clone(), TTL, dns_info.local_name.clone()));

                additionals.push(Rr::a(dns_info.local_name.clone(), TTL, dns_info.local_addr));
            }

            if q.qtype() == TYPE_SOA || q.qtype() == QTYPE_ANY {
                answers.push(soa());
            }
        } else if q.qname().components().len() == 34 {
            let Some(addr) = ipv6addr_from_components(&q.qname().components()[..32]) else {
                return Some(query.reply_nxdomain(soa()));
            };

            let Some(names) = dns_info.reverse.get(&addr) else {
                return Some(query.reply_nxdomain(soa()));
            };

            if q.qtype() == TYPE_PTR || q.qtype() == QTYPE_ANY {
                for name in names {
                    answers.push(Rr::ptr(q.qname().clone(), TTL, name.clone()));
                }
            }
        }

        if answers.is_empty() {
            authorities.push(soa());
        }

        Some(query.reply_noerror(answers, authorities, additionals))
    } else {
        Some(query.reply_refused())
    }
}

fn to_ascii_lowercase<'a>(s: &'a str) -> Cow<'a, str> {
    if !s.as_bytes().iter().any(|b| b.is_ascii_uppercase()) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.to_ascii_lowercase())
    }
}

fn ipv6addr_from_components(components: &[Cow<'_, str>]) -> Option<Ipv6Addr> {
    if components.len() == 32 {
        let mut octets = [0; 16];

        for i in 0..32 {
            let c = components[31 - i].as_bytes();

            let val = if c.len() == 1 && c[0].is_ascii_digit() {
                c[0] - b'0'
            } else if c.len() == 1 && (b'A'..=b'F').contains(&c[0]) {
                10 + (c[0] - b'A')
            } else if c.len() == 1 && (b'a'..=b'f').contains(&c[0]) {
                10 + (c[0] - b'a')
            } else {
                return None;
            };

            if (i & 1) == 0 {
                octets[i / 2] |= val << 4;
            } else {
                octets[i / 2] |= val;
            }
        }

        Some(Ipv6Addr::from_octets(octets))
    } else {
        None
    }
}

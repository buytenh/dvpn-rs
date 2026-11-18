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
    fmt::{Debug, Display, Formatter},
    io::Error,
    net::Ipv6Addr,
    str::FromStr,
};

use bytemuck::TransparentWrapper;
use openssl::{
    hash::{MessageDigest, hash},
    pkey::{HasPublic, PKey},
};

use crate::base32hex;

pub const NODE_ID_LEN: usize = 32;

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd, TransparentWrapper)]
#[repr(transparent)]
#[transparent(NodeIdBytes)]
pub struct NodeId {
    id: NodeIdBytes,
}

pub type NodeIdBytes = [u8; NODE_ID_LEN];

impl NodeId {
    pub fn new(id: &NodeIdBytes) -> NodeId {
        NodeId { id: *id }
    }

    pub fn id(&self) -> &NodeIdBytes {
        &self.id
    }

    pub fn from_der(der: &[u8]) -> NodeId {
        Self::new(&NodeIdBytes::try_from(&*hash(MessageDigest::sha256(), der).unwrap()).unwrap())
    }

    pub fn from_pkey<T: HasPublic>(pkey: &PKey<T>) -> Result<NodeId, Error> {
        Ok(Self::new(
            &NodeIdBytes::try_from(
                &*hash(MessageDigest::sha256(), &pkey.public_key_to_der()?).unwrap(),
            )
            .unwrap(),
        ))
    }

    pub fn to_orchid(&self) -> Ipv6Addr {
        let mut addr: [u8; 16] = [0; 16];
        addr[0] = 0x20;
        addr[1] = 0x01;
        addr[2] = 0x00;
        addr[3] = 0x2f;
        addr[4..16].copy_from_slice(&self.id[10..22]);

        Ipv6Addr::from(addr)
    }

    pub fn to_link_local(&self) -> Ipv6Addr {
        let mut addr: [u8; 16] = [0; 16];
        addr[0] = 0xfe;
        addr[1] = 0x80;
        addr[2..16].copy_from_slice(&self.id[9..23]);

        Ipv6Addr::from(addr)
    }

    pub fn slice_from_bytes(from: &[u8]) -> Option<&[NodeId]> {
        bytemuck::try_cast_slice::<u8, NodeIdBytes>(from)
            .ok()
            .map(NodeId::wrap_slice)
    }

    fn fmt_base32hex(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        f.write_str(&base32hex::encode(&self.id))
    }

    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        for (i, byte) in self.id.iter().enumerate() {
            if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{:02x}", byte)?;
        }

        Ok(())
    }

    pub fn from_hostname(hostname: &str) -> Option<NodeId> {
        const FINGERPRINT_HOSTNAME_PREFIX: &str = "z2bq";

        let mut host = hostname;

        if let Some((host_part, _domain_part)) = hostname.split_once('.') {
            host = host_part;
        }

        if let Some((prefix, nodeid)) = host.split_at_checked(FINGERPRINT_HOSTNAME_PREFIX.len())
            && prefix.eq_ignore_ascii_case(FINGERPRINT_HOSTNAME_PREFIX)
        {
            NodeId::from_str(nodeid).ok()
        } else {
            None
        }
    }
}

#[macro_export]
macro_rules! nodeid {
    ($s:expr) => {{
        const NODEID_BYTES: $crate::nodeid::NodeIdBytes =
            $crate::base32hex::decode_nodeid(($s).as_bytes());

        NodeId::new(&NODEID_BYTES)
    }};
}

impl Debug for NodeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(f, "nodeid!(\"{}\")", self)
    }
}

impl Display for NodeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        match f.alternate() {
            false => self.fmt_base32hex(f),
            true => self.fmt(f),
        }
    }
}

impl<'a> From<&'a NodeIdBytes> for &'a NodeId {
    fn from(value: &'a NodeIdBytes) -> &'a NodeId {
        NodeId::wrap_ref(value)
    }
}

impl FromStr for NodeId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        if s.len() == 52
            && let Ok(bytes) = base32hex::decode_as_vec(s)
            && let Ok(bytes) = TryInto::<&[u8; NODE_ID_LEN]>::try_into(&*bytes)
        {
            return Ok(NodeId::new(bytes));
        }

        if s.len() >= 63 && s.len() <= 95 {
            let res: Result<Vec<u8>, std::num::ParseIntError> = s
                .split(':')
                .map(|byte| u8::from_str_radix(byte, 16))
                .collect();

            if let Ok(bytes) = res
                && let Ok(bytes) = TryInto::<&[u8; NODE_ID_LEN]>::try_into(&*bytes)
            {
                return Ok(NodeId::new(bytes));
            }
        }

        Err(Error::other(format!("Error parsing '{}' as NodeId", s)))
    }
}

#[test]
fn test_macro() {
    let node_id = NodeId::new(&[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ]);

    assert_eq!(
        nodeid!("000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg"),
        node_id
    );
}

#[test]
fn test_base32hex() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg");

    let fmt = format!("{}", node_id);

    assert_eq!(fmt, "000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg");

    assert_eq!(NodeId::from_str(&fmt).unwrap(), node_id);

    assert_eq!(
        NodeId::from_str("000G40O40K30E209185GO38E1S8124GJ2GAHC5OO34D1M70T3OFG").unwrap(),
        node_id
    );
}

#[test]
fn test_hex() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg");

    let fmt = format!("{:#}", node_id);

    assert_eq!(
        fmt,
        "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f"
    );

    assert_eq!(NodeId::from_str(&fmt).unwrap(), node_id);
}

#[test]
fn test_hex_narrow() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g");

    let fmt = format!("{:#}", node_id);

    assert_eq!(
        fmt,
        "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f"
    );

    assert_eq!(NodeId::from_str(&fmt).unwrap(), node_id);

    assert_eq!(
        NodeId::from_str(&"0:1:2:3:4:5:6:7:8:9:a:b:c:d:e:f:0:1:2:3:4:5:6:7:8:9:a:b:c:d:e:f")
            .unwrap(),
        node_id
    );
}

#[test]
fn test_hostname() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg");

    assert_eq!(
        NodeId::from_hostname("z2bq000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg"),
        Some(node_id),
    );

    assert_eq!(
        NodeId::from_hostname(
            "z2bq000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg.example.com"
        ),
        Some(node_id),
    );

    assert_eq!(
        NodeId::from_hostname(
            "Z2BQ000G40O40K30E209185GO38E1S8124GJ2GAHC5OO34D1M70T3OFG.EXAMPLE.COM"
        ),
        Some(node_id),
    );

    assert_eq!(
        NodeId::from_hostname("z3bq000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg"),
        None,
    );
}

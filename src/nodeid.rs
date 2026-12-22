/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024, 2025, 2026 Lennert Buytenhek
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
    fmt::{Debug, Display, Formatter, LowerHex, UpperHex},
    io::{Error, ErrorKind},
    net::Ipv6Addr,
    str::FromStr,
};

use bytemuck::TransparentWrapper;
use openssl::{
    hash::{MessageDigest, hash},
    pkey::{HasPublic, PKey},
};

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
            $crate::nodeid::decode_base32hex_const(($s).as_bytes());

        $crate::NodeId::new(&NODEID_BYTES)
    }};
}

impl Debug for NodeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        f.write_str(&format!("{}", self)[..12])
    }
}

impl Display for NodeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        let mut dst = [0; _];

        f.write_str(encode_base32hex(&mut dst, &self.id))
    }
}

impl LowerHex for NodeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        for (i, byte) in self.id.iter().enumerate() {
            if i > 0 && !f.alternate() {
                f.write_str(":")?;
            }
            write!(f, "{:02x}", byte)?;
        }

        Ok(())
    }
}

impl UpperHex for NodeId {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), std::fmt::Error> {
        for (i, byte) in self.id.iter().enumerate() {
            if i > 0 && !f.alternate() {
                f.write_str(":")?;
            }
            write!(f, "{:02X}", byte)?;
        }

        Ok(())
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
        if let Ok(bytes) = s.as_bytes().try_into() {
            decode_base32hex(bytes).map(|node_id| NodeId::new(&node_id))
        } else if s.len() >= 32 + 31 && s.len() <= 32 + 32 + 31 {
            if s.len() == 64
                && let Ok(hex_bytes) = s
                    .as_bytes()
                    .chunks(2)
                    .map(|two_byte_slice| str::from_utf8(two_byte_slice))
                    .collect::<Result<Vec<&str>, std::str::Utf8Error>>()
                && let Ok(byte_vector) = hex_bytes
                    .into_iter()
                    .map(|two_byte_str| u8::from_str_radix(two_byte_str, 16))
                    .collect::<Result<Vec<u8>, std::num::ParseIntError>>()
                && let Ok(byte_array) = byte_vector.try_into()
            {
                return Ok(NodeId::new(&byte_array));
            }

            Ok(NodeId::new(
                &s.split(':')
                    .map(|byte| u8::from_str_radix(byte, 16))
                    .collect::<Result<Vec<u8>, std::num::ParseIntError>>()
                    .map_err(|_| {
                        Error::new(
                            ErrorKind::InvalidData,
                            format!("Error parsing '{}' as NodeId: byte parse error", s),
                        )
                    })?
                    .try_into()
                    .map_err(|_| {
                        Error::new(
                            ErrorKind::InvalidData,
                            format!("Error parsing '{}' as NodeId: incorrect number of bytes", s),
                        )
                    })?,
            ))
        } else {
            Err(Error::other(format!(
                "Error parsing '{}' as NodeId: invalid length",
                s
            )))
        }
    }
}

// base32hex alphabet from RFC 4648
const BASE32HEX: [u8; 32] = *b"0123456789abcdefghijklmnopqrstuv";
const _: () = assert!(BASE32HEX.is_ascii());

const BASE32HEX_ENCODED_LEN: usize = (8 * NODE_ID_LEN).div_ceil(5);
const _: () = assert!((BASE32HEX_ENCODED_LEN % 5) == 2);

fn encode_base32hex<'a>(
    dst: &'a mut [u8; BASE32HEX_ENCODED_LEN],
    src: &[u8; NODE_ID_LEN],
) -> &'a str {
    {
        let mut dst = &mut dst[..];
        let mut src = &src[..];

        while src.len() >= 5 {
            let (l, r) = src.split_at(5);

            // aaaaa | aaabb | bbbbb | bcccc | ccccd | ddddd | ddeee | eeeee
            let val = (u64::from(l[0]) << 32)
                | (u64::from(l[1]) << 24)
                | (u64::from(l[2]) << 16)
                | (u64::from(l[3]) << 8)
                | u64::from(l[4]);

            src = r;

            let (l, r) = dst.split_at_mut(8);

            l[0] = BASE32HEX[((val >> 35) & 0x1f) as usize];
            l[1] = BASE32HEX[((val >> 30) & 0x1f) as usize];
            l[2] = BASE32HEX[((val >> 25) & 0x1f) as usize];
            l[3] = BASE32HEX[((val >> 20) & 0x1f) as usize];
            l[4] = BASE32HEX[((val >> 15) & 0x1f) as usize];
            l[5] = BASE32HEX[((val >> 10) & 0x1f) as usize];
            l[6] = BASE32HEX[((val >> 5) & 0x1f) as usize];
            l[7] = BASE32HEX[(val & 0x1f) as usize];

            dst = r;
        }

        debug_assert_eq!(src.len(), 2);
        debug_assert_eq!(dst.len(), 4);

        // aaaaa | aaabb | bbbbb | b0000
        let val = (u32::from(src[0]) << 12) | (u32::from(src[1]) << 4);

        dst[0] = BASE32HEX[((val >> 15) & 0x1f) as usize];
        dst[1] = BASE32HEX[((val >> 10) & 0x1f) as usize];
        dst[2] = BASE32HEX[((val >> 5) & 0x1f) as usize];
        dst[3] = BASE32HEX[(val & 0x1f) as usize];
    }

    // SAFETY: `dst` is valid UTF-8, as all bytes in BASE32HEX are ASCII
    // bytes (<= 127), which is checked by the compile-time assert higher up.
    unsafe { str::from_utf8_unchecked(dst) }
}

fn decode_base32hex(src: &[u8; BASE32HEX_ENCODED_LEN]) -> Result<[u8; NODE_ID_LEN], Error> {
    let mut dst = [0; NODE_ID_LEN];

    {
        let mut dst = &mut dst[..];
        let mut src = &src[..];

        while src.len() >= 8 {
            let (l, r) = src.split_at(8);

            // aaaaa | aaabb | bbbbb | bcccc | ccccd | ddddd | ddeee | eeeee
            let val = (decode_one(l[0])? << 35)
                | (decode_one(l[1])? << 30)
                | (decode_one(l[2])? << 25)
                | (decode_one(l[3])? << 20)
                | (decode_one(l[4])? << 15)
                | (decode_one(l[5])? << 10)
                | (decode_one(l[6])? << 5)
                | decode_one(l[7])?;

            src = r;

            let (l, r) = dst.split_at_mut(5);

            l[0] = ((val >> 32) & 0xff) as u8;
            l[1] = ((val >> 24) & 0xff) as u8;
            l[2] = ((val >> 16) & 0xff) as u8;
            l[3] = ((val >> 8) & 0xff) as u8;
            l[4] = (val & 0xff) as u8;

            dst = r;
        }

        debug_assert_eq!(src.len(), 4);
        debug_assert_eq!(dst.len(), 2);

        // aaaaa | aaabb | bbbbb | b0000
        let val = (decode_one(src[0])? << 15)
            | (decode_one(src[1])? << 10)
            | (decode_one(src[2])? << 5)
            | decode_one(src[3])?;

        if (val & 0xf) != 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "lower 4 bits in last encoded character are non-zero",
            ));
        }

        dst[0] = ((val >> 12) & 0xff) as u8;
        dst[1] = ((val >> 4) & 0xff) as u8;
    }

    Ok(dst)
}

fn decode_one(byte: u8) -> Result<u64, Error> {
    if byte.is_ascii_digit() {
        return Ok(u64::from(byte - b'0'));
    }

    if (b'a'..=b'v').contains(&byte) {
        return Ok(10 + u64::from(byte - b'a'));
    }

    if (b'A'..=b'V').contains(&byte) {
        return Ok(10 + u64::from(byte - b'A'));
    }

    Err(Error::new(
        ErrorKind::InvalidData,
        format!("byte 0x{:02x} is not a valid base32hex character", byte),
    ))
}

#[allow(dead_code)]
pub const fn decode_base32hex_const(src: &[u8]) -> [u8; NODE_ID_LEN] {
    if src.len() != BASE32HEX_ENCODED_LEN {
        panic!("Argument has incorrect length or format");
    }

    let mut dst: [u8; NODE_ID_LEN] = [0; NODE_ID_LEN];

    let mut in_offset = 0;
    let mut out_offset = 0;

    while in_offset < src.len() {
        let mut val = 0;

        let mut j = 0;

        while j < 8 && in_offset + j < src.len() {
            let byte = src[in_offset + j];

            match decode_one_const(byte) {
                Ok(v) => {
                    val = (val << 5) | v;
                }
                Err(_) => {
                    panic!("Argument has incorrect length or format");
                }
            }

            j += 1;
        }

        in_offset += j;

        if j == 8 {
            dst[out_offset] = ((val >> 32) & 0xff) as u8;
            dst[out_offset + 1] = ((val >> 24) & 0xff) as u8;
            dst[out_offset + 2] = ((val >> 16) & 0xff) as u8;
            dst[out_offset + 3] = ((val >> 8) & 0xff) as u8;
            dst[out_offset + 4] = (val & 0xff) as u8;

            out_offset += 5;
        } else if j == 4 {
            if (val & 0xf) != 0 {
                panic!("Lower 4 bits in last encoded character are non-zero");
            }

            dst[out_offset] = ((val >> 12) & 0xff) as u8;
            dst[out_offset + 1] = ((val >> 4) & 0xff) as u8;

            out_offset += 2;
        } else {
            panic!();
        }
    }

    dst
}

const fn decode_one_const(byte: u8) -> Result<u64, ()> {
    if byte.is_ascii_digit() {
        return Ok((byte - b'0') as u64);
    }

    if byte >= b'a' && byte <= b'v' {
        return Ok(10 + ((byte - b'a') as u64));
    }

    if byte >= b'A' && byte <= b'V' {
        return Ok(10 + ((byte - b'A') as u64));
    }

    Err(())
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

    let fmt = format!("{:x}", node_id);

    assert_eq!(
        fmt,
        "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f"
    );

    assert_eq!(NodeId::from_str(&fmt).unwrap(), node_id);
}

#[test]
fn test_hex_narrow() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s0020g30g2gc1o81450m30d1o7g");

    assert_eq!(
        NodeId::from_str(&"0:1:2:3:4:5:6:7:8:9:a:b:c:d:e:f:0:1:2:3:4:5:6:7:8:9:a:b:c:d:e:f")
            .unwrap(),
        node_id
    );
}

#[test]
fn test_hex_alternate() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg");

    let fmt = format!("{:#x}", node_id);

    assert_eq!(
        fmt,
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    );

    assert_eq!(NodeId::from_str(&fmt).unwrap(), node_id);
}

#[test]
fn test_hex_upper() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg");

    let fmt = format!("{:X}", node_id);

    assert_eq!(
        fmt,
        "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
    );

    assert_eq!(NodeId::from_str(&fmt).unwrap(), node_id);
}

#[test]
fn test_hex_upper_alternate() {
    let node_id = nodeid!("000g40o40k30e209185go38e1s8124gj2gahc5oo34d1m70t3ofg");

    let fmt = format!("{:#X}", node_id);

    assert_eq!(
        fmt,
        "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"
    );

    assert_eq!(NodeId::from_str(&fmt).unwrap(), node_id);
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

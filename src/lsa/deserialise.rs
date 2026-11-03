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
    collections::BTreeMap,
    io::{Error, ErrorKind},
};

use crate::{
    NodeId,
    lsa::{
        AttrData, AttrKey, AttrSet, AttrValue, Lsa, Unverified,
        wire::{LSA_ATTR_FLAG_DATA_IS_TLV, LSA_ATTR_FLAG_HAS_KEY, LSA_ATTR_FLAG_SIGNED},
    },
};

pub fn deserialise(buf: &[u8]) -> Result<Option<Lsa<Unverified>>, Error> {
    let mut parsebuf = LsaDeserialiseBuf { buf };

    parsebuf.deserialise()
}

pub fn serialised_lsa_length(buf: &[u8]) -> Result<usize, Error> {
    let mut parsebuf = LsaDeserialiseBuf { buf };

    let len = parsebuf.deserialise_integer()?;

    let Ok(len) = usize::try_from(len) else {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("LSA length parsing error: LSA oversized ({} bytes)", len),
        ));
    };

    let Some(length) = (buf.len() - parsebuf.buf.len()).checked_add(len) else {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("LSA length parsing error: LSA oversized ({} bytes)", len),
        ));
    };

    Ok(length)
}

struct LsaDeserialiseBuf<'a> {
    buf: &'a [u8],
}

impl<'a> LsaDeserialiseBuf<'a> {
    fn deserialise(&mut self) -> Result<Option<Lsa<Unverified>>, Error> {
        let lsa_length = self.deserialise_integer()?;

        if lsa_length == 0 {
            return Ok(None);
        }

        let Ok(lsa_length) = usize::try_from(lsa_length) else {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("LSA parsing error: oversized LSA of {} bytes", lsa_length),
            ));
        };

        let lsa_bytes = self.take_bytes(lsa_length).ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "LSA parsing error: incomplete packet",
            )
        })?;

        let mut lsa_buf = LsaDeserialiseBuf { buf: lsa_bytes };

        let id = lsa_buf.take_bytes_const().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidData,
                "LSA parsing error: truncated NodeId",
            )
        })?;

        let attr_set = lsa_buf.deserialise_attr_set()?;

        Ok(Some(Lsa {
            id: NodeId::new(id),
            root: attr_set,
            state: Unverified,
        }))
    }

    fn deserialise_integer(&mut self) -> Result<u64, Error> {
        let mut value: u64 = 0;

        for i in 0..10 {
            let byte = self.take_bytes(1).ok_or_else(|| {
                Error::new(
                    ErrorKind::UnexpectedEof,
                    "Integer parsing error: EOF reached",
                )
            })?[0];

            if i == 0 && byte == 0x80 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "Integer parsing error: initial byte is 0x80",
                ));
            }

            if (value & 0xfe00_0000_0000_0000) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "Integer parsing error: encoded value is larger than u64::MAX",
                ));
            }

            value = (value << 7) | u64::from(byte & 0x7f);

            if (byte & 0x80) == 0 {
                return Ok(value);
            }
        }

        Err(Error::new(
            ErrorKind::InvalidData,
            "Integer parsing error: integer is oversized",
        ))
    }

    fn take_bytes<'b>(&mut self, num: usize) -> Option<&'b [u8]>
    where
        'a: 'b,
    {
        if num <= self.buf.len() {
            let (prefix, left) = self.buf.split_at(num);
            self.buf = left;

            Some(prefix)
        } else {
            None
        }
    }

    fn take_bytes_const<'b, const N: usize>(&mut self) -> Option<&'b [u8; N]>
    where
        'a: 'b,
    {
        if N <= self.buf.len() {
            let (prefix, left) = self.buf.split_at(N);
            self.buf = left;

            Some(prefix.try_into().unwrap())
        } else {
            None
        }
    }

    fn deserialise_attr_set(&mut self) -> Result<AttrSet, Error> {
        let mut attr_set = BTreeMap::new();

        while !self.buf.is_empty() {
            let attr_type = self.deserialise_integer()?;

            let flags = self.deserialise_integer()?;

            let key = AttrKey {
                attr_type,
                key: if (flags & LSA_ATTR_FLAG_HAS_KEY) != 0 {
                    let keylen = self.deserialise_integer()?;

                    let keylen = usize::try_from(keylen).map_err(|err| {
                        Error::new(
                            ErrorKind::InvalidData,
                            format!("LSA AttrSet parsing error: {}", err),
                        )
                    })?;

                    let keybytes = self.take_bytes(keylen).ok_or_else(|| {
                        Error::new(
                            ErrorKind::InvalidData,
                            "LSA parsing error: truncated key in AttrSet",
                        )
                    })?;

                    Some((*keybytes).into())
                } else {
                    None
                },
            };

            if attr_set.contains_key(&key) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "LSA parsing error: attribute set contains duplicate key {:?}",
                        key
                    ),
                ));
            }

            let valuelen = self.deserialise_integer()?;

            let valuelen = usize::try_from(valuelen).map_err(|err| {
                Error::new(
                    ErrorKind::InvalidData,
                    format!("LSA AttrSet parsing error: {}", err),
                )
            })?;

            let valuebytes = self.take_bytes(valuelen).ok_or_else(|| {
                Error::new(
                    ErrorKind::InvalidData,
                    "LSA parsing error: truncated value in AttrSet",
                )
            })?;

            let data = if (flags & LSA_ATTR_FLAG_DATA_IS_TLV) != 0 {
                let mut value_parse_buf = LsaDeserialiseBuf { buf: valuebytes };
                let value_attr_set = value_parse_buf.deserialise_attr_set()?;

                AttrData::Set(value_attr_set)
            } else {
                AttrData::Value((*valuebytes).into())
            };

            let value = AttrValue {
                is_signed: (flags & LSA_ATTR_FLAG_SIGNED) != 0,
                data,
            };

            attr_set.insert(key, value);
        }

        Ok(AttrSet { attr_set })
    }
}

#[test]
fn test_integer() {
    assert_eq!(
        LsaDeserialiseBuf { buf: &[0x00] }
            .deserialise_integer()
            .unwrap(),
        0,
    );

    assert_eq!(
        LsaDeserialiseBuf { buf: &[0x40] }
            .deserialise_integer()
            .unwrap(),
        0x40,
    );

    assert_eq!(
        LsaDeserialiseBuf { buf: &[0x81, 0x00] }
            .deserialise_integer()
            .unwrap(),
        0x80,
    );

    assert_eq!(
        LsaDeserialiseBuf {
            buf: &[0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
        }
        .deserialise_integer()
        .unwrap(),
        0x8000_0000_0000_0000,
    );

    assert!(
        LsaDeserialiseBuf {
            buf: &[0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00],
        }
        .deserialise_integer()
        .is_err()
    );
}

#[test]
fn test_empty() {
    LsaDeserialiseBuf { buf: &[] }.deserialise().unwrap_err();
}

#[test]
fn test_keepalive() {
    assert!(
        LsaDeserialiseBuf { buf: &[0x00] }
            .deserialise()
            .unwrap()
            .is_none(),
    );
}

#[test]
fn test_truncated() {
    LsaDeserialiseBuf { buf: &[0x20] }
        .deserialise()
        .unwrap_err();
}

#[test]
fn test_withdraw() {
    let lsa: Lsa<Unverified> = LsaDeserialiseBuf {
        buf: &[
            0x20, // LSA length
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, // node ID
        ],
    }
    .deserialise()
    .unwrap()
    .unwrap();

    assert_eq!(
        lsa.id(),
        &NodeId::new(&[
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa
        ])
    );

    assert!(lsa.root.attr_set.is_empty());
}

#[test]
fn test_simple() {
    let mut lsa: Lsa<Unverified> = LsaDeserialiseBuf {
        buf: &[
            0x24, // LSA length
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, // node ID
            0x01, // attr_type
            0x00, // flags
            0x01, // value length
            0xaa, // value
        ],
    }
    .deserialise()
    .unwrap()
    .unwrap();

    assert_eq!(
        lsa.id(),
        &NodeId::new(&[
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa
        ])
    );

    let (key, value) = lsa.root.attr_set.pop_first().unwrap();

    assert_eq!(key.attr_type, 1);
    assert!(key.key.is_none());

    assert_eq!(value.is_signed, false);
    assert_eq!(value.data, AttrData::Value(Box::new([0xaa])));

    assert!(lsa.root.attr_set.is_empty());
}

#[test]
fn test_duplicate_key() {
    LsaDeserialiseBuf {
        buf: &[
            0x28, // LSA length
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, // node ID
            0x01, // attr_type
            0x00, // flags
            0x01, // value length
            0xaa, // value
            0x01, // attr_type
            0x00, // flags
            0x01, // value length
            0xaa, // value
        ],
    }
    .deserialise()
    .unwrap_err();
}

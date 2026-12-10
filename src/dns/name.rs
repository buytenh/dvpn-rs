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
    collections::BTreeMap,
    io::{Error, ErrorKind},
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Name<'a> {
    components: Vec<Cow<'a, str>>,
    // Doesn't include 0 for the trailing NUL byte
    domain_name_length: usize,
}

impl<'a> Name<'a> {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Name {
            components: Vec::new(),
            domain_name_length: 0,
        }
    }

    pub fn components(&self) -> &[Cow<'a, str>] {
        &self.components
    }

    pub fn from_pkt_offset(pkt: &'a [u8], starting_offset: usize) -> Option<(Self, usize)> {
        let mut name = Name::new();

        name.parse_into(pkt, starting_offset)
            .map(|offset| (name, offset))
    }

    fn parse_into(&mut self, pkt: &'a [u8], starting_offset: usize) -> Option<usize> {
        let mut offset = starting_offset;

        while offset < pkt.len() {
            let len = usize::from(pkt[offset]);
            offset += 1;

            match len {
                0 => {
                    return Some(offset);
                }
                1..=63 => {
                    if offset + len <= pkt.len()
                        && Self::is_valid_component(&pkt[offset..][..len]).is_ok()
                    {
                        self.append_component_bytes(&pkt[offset..][..len])?;

                        offset += len;
                    } else {
                        return None;
                    }
                }
                64..192 => {
                    return None;
                }
                192..=255 => {
                    if offset < pkt.len() {
                        let len2 = usize::from(pkt[offset]);
                        offset += 1;

                        let compressed_offset = ((len << 8) | len2) & 0x3fff;

                        if compressed_offset < starting_offset {
                            self.parse_into(&pkt[..starting_offset], compressed_offset)?;

                            return Some(offset);
                        }
                    }

                    return None;
                }
                256.. => unreachable!(),
            }
        }

        None
    }

    pub fn append_component_bytes(&mut self, component: &'a [u8]) -> Option<()> {
        if component.len() <= 63
            && let Ok(str) = str::from_utf8(component)
        {
            self.append_component_cow(Cow::Borrowed(str))
        } else {
            None
        }
    }

    pub fn append_component_cow(&mut self, component: Cow<'a, str>) -> Option<()> {
        Name::is_valid_component(component.as_bytes()).ok()?;

        let new_length = self.domain_name_length + 1 + component.len();

        if new_length < 255 {
            self.components.push(component);
            self.domain_name_length = new_length;

            Some(())
        } else {
            None
        }
    }

    pub fn is_valid_component(component: &[u8]) -> Result<(), Error> {
        if component.is_empty() {
            return Err(Error::new(ErrorKind::InvalidData, "component is empty"));
        }

        if component.len() > 63 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "component is longer than 63 characters",
            ));
        }

        if component.iter().any(|b| !Self::is_valid_component_byte(*b)) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "component contains invalid byte",
            ));
        }

        if component[0] == b'-' {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "component starts with a hyphen",
            ));
        }

        if component[component.len() - 1] == b'-' {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "component ends with a hyphen",
            ));
        }

        Ok(())
    }

    fn is_valid_component_byte(b: u8) -> bool {
        b == b'-' || b.is_ascii_digit() || b.is_ascii_uppercase() || b.is_ascii_lowercase()
    }

    pub fn ends_with(&self, suffix: &[&str]) -> bool {
        if self.components.len() >= suffix.len() {
            let offset = self.components.len() - suffix.len();

            for i in 0..suffix.len() {
                if !self.components[offset + i].eq_ignore_ascii_case(suffix[i]) {
                    return false;
                }
            }

            return true;
        }

        false
    }

    pub fn serialise(
        &self,
        pkt: &mut Vec<u8>,
        pkt_header_len: usize,
        name_offsets: &mut NameOffsets<'a>,
    ) {
        let pkt_offset = pkt.len() - pkt_header_len;

        self.serialise_internal(pkt, name_offsets);

        name_offsets.insert(self, pkt_offset);
    }

    fn serialise_internal(&self, dst: &mut Vec<u8>, name_offsets: &NameOffsets<'a>) {
        for i in 0..self.components.len() {
            if let Some(offset) = name_offsets.cache.get(&self.components[i..]) {
                dst.extend_from_slice(&(0xc000 | offset).to_be_bytes());
                return;
            }

            dst.push(self.components[i].len().try_into().unwrap());
            dst.extend_from_slice(self.components[i].as_bytes());
        }

        dst.push(0);
    }
}

#[derive(Debug)]
pub struct NameOffsets<'a> {
    cache: BTreeMap<Box<[Cow<'a, str>]>, u16>,
}

impl<'a> NameOffsets<'a> {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        NameOffsets {
            cache: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, name: &Name<'a>, mut starting_offset: usize) {
        for i in 0..name.components.len() {
            if starting_offset > 0x3fff || self.cache.contains_key(&name.components[i..]) {
                break;
            }

            self.cache.insert(
                Box::from(&name.components[i..]),
                starting_offset.try_into().unwrap(),
            );

            starting_offset += 1 + name.components[i].len();
        }
    }
}

#[test]
fn test_name_length() {
    let mut name = Name::new();

    assert!(name.append_component_bytes(&[b'a'; 64]).is_none());

    name.append_component_bytes(&[b'a'; 63]).unwrap();
    name.append_component_bytes(&[b'a'; 63]).unwrap();
    name.append_component_bytes(&[b'a'; 63]).unwrap();

    assert!(name.append_component_bytes(&[b'a'; 62]).is_none());

    name.append_component_bytes(&[b'a'; 61]).unwrap();

    let mut pkt = Vec::new();
    let pkt_header_len = pkt.len();
    name.serialise(&mut pkt, pkt_header_len, &mut NameOffsets::new());
    assert_eq!(pkt.len(), 255);
}

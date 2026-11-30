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

use std::mem::size_of_val;

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, byteorder::big_endian::U16};

use crate::dns::name::{Name, NameOffsets};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Question<'a> {
    qname: Name<'a>,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C)]
struct QTrailer {
    qtype: U16,
    qclass: U16,
}

impl<'a> Question<'a> {
    pub fn parse(pkt: &'a [u8], starting_offset: usize) -> Option<(Self, usize)> {
        let (qname, mut offset) = Name::from_pkt_offset(pkt, starting_offset)?;

        let (trailer, _) = QTrailer::ref_from_prefix(&pkt[offset..]).ok()?;

        offset += size_of_val(trailer);

        Some((
            Question {
                qname,
                qtype: trailer.qtype.get(),
                qclass: trailer.qclass.get(),
            },
            offset,
        ))
    }

    pub fn qname(&self) -> &Name<'a> {
        &self.qname
    }

    pub fn qtype(&self) -> u16 {
        self.qtype
    }

    pub fn qclass(&self) -> u16 {
        self.qclass
    }

    pub fn serialise_into(
        &self,
        pkt: &mut Vec<u8>,
        pkt_header_len: usize,
        name_offsets: &mut NameOffsets<'a>,
    ) {
        self.qname.serialise(pkt, pkt_header_len, name_offsets);

        pkt.extend_from_slice(
            QTrailer {
                qtype: U16::new(self.qtype),
                qclass: U16::new(self.qclass),
            }
            .as_bytes(),
        );
    }
}

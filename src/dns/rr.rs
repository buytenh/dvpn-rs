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
    mem::{offset_of, size_of_val},
    net::{Ipv4Addr, Ipv6Addr},
};

use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout,
    byteorder::big_endian::{U16, U32},
};

use crate::dns::{
    consts::{CLASS_IN, TYPE_A, TYPE_AAAA, TYPE_NS, TYPE_PTR, TYPE_SOA},
    name::{Name, NameOffsets},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Rr<'a> {
    A {
        name: Name<'a>,
        ttl: u32,
        address: Ipv4Addr,
    },
    Ns {
        name: Name<'a>,
        ttl: u32,
        nsdname: Name<'a>,
    },
    Soa {
        name: Name<'a>,
        ttl: u32,
        mname: Name<'a>,
        rname: Name<'a>,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Ptr {
        name: Name<'a>,
        ttl: u32,
        ptrdname: Name<'a>,
    },
    Aaaa {
        name: Name<'a>,
        ttl: u32,
        address: Ipv6Addr,
    },
    Other {
        name: Name<'a>,
        type_: u16,
        class: u16,
        ttl: u32,
        rdata: &'a [u8],
    },
}

#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C)]
struct RrFields {
    type_: U16,
    class: U16,
    ttl: U32,
    rdlength: U16,
}

#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C)]
struct SoaTrailer {
    serial: U32,
    refresh: U32,
    retry: U32,
    expire: U32,
    minimum: U32,
}

impl<'a> Rr<'a> {
    pub fn a(name: Name<'a>, ttl: u32, address: Ipv4Addr) -> Self {
        Rr::A { name, ttl, address }
    }

    pub fn ns(name: Name<'a>, ttl: u32, nsdname: Name<'a>) -> Self {
        Rr::Ns { name, ttl, nsdname }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn soa(
        name: Name<'a>,
        ttl: u32,
        mname: Name<'a>,
        rname: Name<'a>,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    ) -> Self {
        Rr::Soa {
            name,
            ttl,
            mname,
            rname,
            serial,
            refresh,
            retry,
            expire,
            minimum,
        }
    }

    pub fn ptr(name: Name<'a>, ttl: u32, ptrdname: Name<'a>) -> Self {
        Rr::Ptr {
            name,
            ttl,
            ptrdname,
        }
    }

    pub fn aaaa(name: Name<'a>, ttl: u32, address: Ipv6Addr) -> Self {
        Rr::Aaaa { name, ttl, address }
    }

    pub fn other(
        name: Name<'a>,
        type_: u16,
        class: u16,
        ttl: u32,
        rdata: &'a [u8],
    ) -> Option<Self> {
        if rdata.len() <= usize::from(u16::MAX) {
            Some(Rr::Other {
                name,
                type_,
                class,
                ttl,
                rdata,
            })
        } else {
            None
        }
    }

    pub fn parse(pkt: &'a [u8], starting_offset: usize) -> Option<(Self, usize)> {
        let (name, mut offset) = Name::from_pkt_offset(pkt, starting_offset)?;

        let (fields, _) = RrFields::ref_from_prefix(&pkt[offset..]).ok()?;

        offset += size_of_val(fields);

        let type_ = fields.type_.get();
        let class = fields.class.get();
        let ttl = fields.ttl.get();
        let rdlength = usize::from(fields.rdlength.get());

        if offset + rdlength <= pkt.len() {
            if type_ == TYPE_A && class == CLASS_IN && rdlength == size_of::<Ipv4Addr>() {
                let rdata = &pkt[offset..][..rdlength];
                offset += rdlength;

                Some((
                    Rr::a(name, ttl, Ipv4Addr::from_octets(rdata.try_into().unwrap())),
                    offset,
                ))
            } else if type_ == TYPE_NS
                && class == CLASS_IN
                && let Some((nsdname, offset)) = Name::from_pkt_offset(pkt, offset)
            {
                Some((Rr::ns(name, ttl, nsdname), offset))
            } else if type_ == TYPE_SOA
                && class == CLASS_IN
                && let Some((mname, offset)) = Name::from_pkt_offset(pkt, offset)
                && let Some((rname, mut offset)) = Name::from_pkt_offset(pkt, offset)
                && offset + size_of::<SoaTrailer>() <= pkt.len()
            {
                let (trailer, _) = SoaTrailer::ref_from_prefix(&pkt[offset..]).unwrap();
                offset += size_of::<SoaTrailer>();

                Some((
                    Rr::soa(
                        name,
                        ttl,
                        mname,
                        rname,
                        trailer.serial.get(),
                        trailer.refresh.get(),
                        trailer.retry.get(),
                        trailer.expire.get(),
                        trailer.minimum.get(),
                    ),
                    offset,
                ))
            } else if type_ == TYPE_PTR
                && class == CLASS_IN
                && let Some((ptrdname, offset)) = Name::from_pkt_offset(pkt, offset)
            {
                Some((Rr::ptr(name, ttl, ptrdname), offset))
            } else if type_ == TYPE_AAAA && class == CLASS_IN && rdlength == size_of::<Ipv6Addr>() {
                let rdata = &pkt[offset..][..rdlength];
                offset += rdlength;

                Some((
                    Rr::aaaa(name, ttl, Ipv6Addr::from_octets(rdata.try_into().unwrap())),
                    offset,
                ))
            } else {
                let rdata = &pkt[offset..][..rdlength];
                offset += rdlength;

                Rr::other(name, type_, class, ttl, rdata).map(|rr| (rr, offset))
            }
        } else {
            None
        }
    }

    pub fn serialise_into(
        &self,
        pkt: &mut Vec<u8>,
        pkt_header_len: usize,
        name_offsets: &mut NameOffsets<'a>,
    ) {
        match self {
            Rr::A { name, ttl, address } => {
                name.serialise(pkt, pkt_header_len, name_offsets);

                let rdata = address.as_octets();

                pkt.extend_from_slice(
                    RrFields {
                        type_: U16::new(TYPE_A),
                        class: U16::new(CLASS_IN),
                        ttl: U32::new(*ttl),
                        rdlength: U16::new(rdata.len().try_into().unwrap()),
                    }
                    .as_bytes(),
                );

                pkt.extend_from_slice(rdata);
            }
            Rr::Ns { name, ttl, nsdname } => {
                name.serialise(pkt, pkt_header_len, name_offsets);

                let rdlength_offset = pkt.len() + offset_of!(RrFields, rdlength);

                pkt.extend_from_slice(
                    RrFields {
                        type_: U16::new(TYPE_NS),
                        class: U16::new(CLASS_IN),
                        ttl: U32::new(*ttl),
                        rdlength: U16::new(0),
                    }
                    .as_bytes(),
                );

                let rdata_start_offset = pkt.len();

                nsdname.serialise(pkt, pkt_header_len, name_offsets);

                let rdlength: u16 = (pkt.len() - rdata_start_offset).try_into().unwrap();

                pkt[rdlength_offset..][..2].copy_from_slice(&rdlength.to_be_bytes());
            }
            Rr::Soa {
                name,
                ttl,
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                name.serialise(pkt, pkt_header_len, name_offsets);

                let rdlength_offset = pkt.len() + offset_of!(RrFields, rdlength);

                pkt.extend_from_slice(
                    RrFields {
                        type_: U16::new(TYPE_SOA),
                        class: U16::new(CLASS_IN),
                        ttl: U32::new(*ttl),
                        rdlength: U16::new(0),
                    }
                    .as_bytes(),
                );

                let rdata_start_offset = pkt.len();

                mname.serialise(pkt, pkt_header_len, name_offsets);

                rname.serialise(pkt, pkt_header_len, name_offsets);

                pkt.extend_from_slice(
                    SoaTrailer {
                        serial: U32::new(*serial),
                        refresh: U32::new(*refresh),
                        retry: U32::new(*retry),
                        minimum: U32::new(*minimum),
                        expire: U32::new(*expire),
                    }
                    .as_bytes(),
                );

                let rdlength: u16 = (pkt.len() - rdata_start_offset).try_into().unwrap();

                pkt[rdlength_offset..][..2].copy_from_slice(&rdlength.to_be_bytes());
            }
            Rr::Ptr {
                name,
                ttl,
                ptrdname,
            } => {
                name.serialise(pkt, pkt_header_len, name_offsets);

                let rdlength_offset = pkt.len() + offset_of!(RrFields, rdlength);

                pkt.extend_from_slice(
                    RrFields {
                        type_: U16::new(TYPE_PTR),
                        class: U16::new(CLASS_IN),
                        ttl: U32::new(*ttl),
                        rdlength: U16::new(0),
                    }
                    .as_bytes(),
                );

                let rdata_start_offset = pkt.len();

                ptrdname.serialise(pkt, pkt_header_len, name_offsets);

                let rdlength: u16 = (pkt.len() - rdata_start_offset).try_into().unwrap();

                pkt[rdlength_offset..][..2].copy_from_slice(&rdlength.to_be_bytes());
            }
            Rr::Aaaa { name, ttl, address } => {
                name.serialise(pkt, pkt_header_len, name_offsets);

                let rdata = address.as_octets();

                pkt.extend_from_slice(
                    RrFields {
                        type_: U16::new(TYPE_AAAA),
                        class: U16::new(CLASS_IN),
                        ttl: U32::new(*ttl),
                        rdlength: U16::new(rdata.len().try_into().unwrap()),
                    }
                    .as_bytes(),
                );

                pkt.extend_from_slice(rdata);
            }
            Rr::Other {
                name,
                type_,
                class,
                ttl,
                rdata,
            } => {
                name.serialise(pkt, pkt_header_len, name_offsets);

                pkt.extend_from_slice(
                    RrFields {
                        type_: U16::new(*type_),
                        class: U16::new(*class),
                        ttl: U32::new(*ttl),
                        rdlength: U16::new(rdata.len().try_into().unwrap()),
                    }
                    .as_bytes(),
                );

                pkt.extend_from_slice(rdata);
            }
        }
    }
}

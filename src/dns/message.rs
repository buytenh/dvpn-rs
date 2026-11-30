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

use crate::dns::{name::NameOffsets, question::Question, rr::Rr};

#[derive(Debug, Eq, PartialEq)]
pub struct Message<'a> {
    id: u16,
    flags: u16,
    questions: Vec<Question<'a>>,
    answers: Vec<Rr<'a>>,
    authorities: Vec<Rr<'a>>,
    additionals: Vec<Rr<'a>>,
}

#[derive(Debug, FromBytes, Immutable, IntoBytes, KnownLayout)]
#[repr(C)]
struct MsgHeader {
    id: U16,
    flags: U16,
    qdcount: U16,
    ancount: U16,
    nscount: U16,
    arcount: U16,
}

impl<'a> Message<'a> {
    pub fn flags(&self) -> u16 {
        self.flags
    }

    pub fn questions(&self) -> &[Question<'a>] {
        &self.questions
    }

    pub fn answers(&self) -> &[Rr<'a>] {
        &self.answers
    }

    pub fn authorities(&self) -> &[Rr<'a>] {
        &self.authorities
    }

    pub fn additionals(&self) -> &[Rr<'a>] {
        &self.additionals
    }

    pub fn parse(pkt: &'a [u8]) -> Option<Self> {
        let mut offset = 0;

        let (header, _) = MsgHeader::ref_from_prefix(&pkt[offset..]).ok()?;

        offset += size_of_val(header);

        let mut questions = Vec::new();

        for _ in 0..header.qdcount.get() {
            let (question, new_offset) = Question::parse(pkt, offset)?;
            offset = new_offset;

            questions.push(question);
        }

        let mut answers = Vec::new();

        for _ in 0..header.ancount.get() {
            let (rr, new_offset) = Rr::parse(pkt, offset)?;
            offset = new_offset;

            answers.push(rr);
        }

        let mut authorities = Vec::new();

        for _ in 0..header.nscount.get() {
            let (rr, new_offset) = Rr::parse(pkt, offset)?;
            offset = new_offset;

            authorities.push(rr);
        }

        let mut additionals = Vec::new();

        for _ in 0..header.arcount.get() {
            let (rr, new_offset) = Rr::parse(pkt, offset)?;
            offset = new_offset;

            additionals.push(rr);
        }

        if offset == pkt.len() {
            Some(Message {
                id: header.id.get(),
                flags: header.flags.get(),
                questions,
                answers,
                authorities,
                additionals,
            })
        } else {
            None
        }
    }

    pub fn reply_noerror(
        &self,
        answers: Vec<Rr<'a>>,
        authorities: Vec<Rr<'a>>,
        additionals: Vec<Rr<'a>>,
    ) -> Message<'a> {
        Message {
            id: self.id,
            flags: 0x8400 | (self.flags & 0x0100),
            questions: self.questions.clone(),
            answers,
            authorities,
            additionals,
        }
    }

    pub fn reply_formerr(&self) -> Message<'a> {
        Message {
            id: self.id,
            flags: 0x8401 | (self.flags & 0x0100),
            questions: self.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    pub fn reply_nxdomain(&self, soa: Rr<'a>) -> Message<'a> {
        Message {
            id: self.id,
            flags: 0x8403 | (self.flags & 0x0100),
            questions: self.questions.clone(),
            answers: Vec::new(),
            authorities: vec![soa],
            additionals: Vec::new(),
        }
    }

    pub fn reply_refused(&self) -> Message<'a> {
        Message {
            id: self.id,
            flags: 0x8405 | (self.flags & 0x0100),
            questions: self.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    pub fn serialise(&self) -> Vec<u8> {
        let mut pkt = Vec::new();

        self.serialise_into(&mut pkt, &mut NameOffsets::new());

        pkt
    }

    pub fn serialise_into(&self, pkt: &mut Vec<u8>, name_offsets: &mut NameOffsets<'a>) {
        let pkt_header_len = pkt.len();

        pkt.extend_from_slice(
            MsgHeader {
                id: U16::new(self.id),
                flags: U16::new(self.flags),
                qdcount: U16::new(self.questions.len().try_into().unwrap()),
                ancount: U16::new(self.answers.len().try_into().unwrap()),
                nscount: U16::new(self.authorities.len().try_into().unwrap()),
                arcount: U16::new(self.additionals.len().try_into().unwrap()),
            }
            .as_bytes(),
        );

        for question in &self.questions {
            question.serialise_into(pkt, pkt_header_len, name_offsets);
        }

        for answer in &self.answers {
            answer.serialise_into(pkt, pkt_header_len, name_offsets);
        }

        for authority in &self.authorities {
            authority.serialise_into(pkt, pkt_header_len, name_offsets);
        }

        for additional in &self.additionals {
            additional.serialise_into(pkt, pkt_header_len, name_offsets);
        }
    }
}

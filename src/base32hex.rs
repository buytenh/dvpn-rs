/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2025, 2026 Lennert Buytenhek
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

use std::io::{Error, ErrorKind};

use crate::NODE_ID_LEN;

// base32hex alphabet from RFC 4648
const BASE32HEX: [u8; 32] = *b"0123456789abcdefghijklmnopqrstuv";

const _: () = {
    assert!(BASE32HEX.is_ascii());
};

pub fn encode(data: &[u8]) -> String {
    let encoded_len = data.len().strict_add((3 * data.len()).div_ceil(5));

    let mut encoded = Vec::with_capacity(encoded_len);

    let mut data = data;

    while data.len() >= 5 {
        let (l, r) = data.split_at(5);

        // aaaaa | aaabb | bbbbb | bcccc | ccccd | ddddd | ddeee | eeeee
        let val = (u64::from(l[0]) << 32)
            | (u64::from(l[1]) << 24)
            | (u64::from(l[2]) << 16)
            | (u64::from(l[3]) << 8)
            | u64::from(l[4]);

        encoded.push(BASE32HEX[((val >> 35) & 0x1f) as usize]);
        encoded.push(BASE32HEX[((val >> 30) & 0x1f) as usize]);
        encoded.push(BASE32HEX[((val >> 25) & 0x1f) as usize]);
        encoded.push(BASE32HEX[((val >> 20) & 0x1f) as usize]);
        encoded.push(BASE32HEX[((val >> 15) & 0x1f) as usize]);
        encoded.push(BASE32HEX[((val >> 10) & 0x1f) as usize]);
        encoded.push(BASE32HEX[((val >> 5) & 0x1f) as usize]);
        encoded.push(BASE32HEX[(val & 0x1f) as usize]);

        data = r;
    }

    match data.len() {
        0 => {}
        1 => {
            // aaaaa | aaa00
            let val = u16::from(data[0]) << 2;

            encoded.push(BASE32HEX[((val >> 5) & 0x1f) as usize]);
            encoded.push(BASE32HEX[(val & 0x1f) as usize]);
        }
        2 => {
            // aaaaa | aaabb | bbbbb | b0000
            let val = (u32::from(data[0]) << 12) | (u32::from(data[1]) << 4);

            encoded.push(BASE32HEX[((val >> 15) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 10) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 5) & 0x1f) as usize]);
            encoded.push(BASE32HEX[(val & 0x1f) as usize]);
        }
        3 => {
            // aaaaa | aaabb | bbbbb | bcccc | cccc0
            let val =
                (u64::from(data[0]) << 17) | (u64::from(data[1]) << 9) | (u64::from(data[2]) << 1);

            encoded.push(BASE32HEX[((val >> 20) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 15) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 10) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 5) & 0x1f) as usize]);
            encoded.push(BASE32HEX[(val & 0x1f) as usize]);
        }
        4 => {
            // aaaaa | aaabb | bbbbb | bcccc | ccccd | ddddd | dd000
            let val = (u64::from(data[0]) << 27)
                | (u64::from(data[1]) << 19)
                | (u64::from(data[2]) << 11)
                | (u64::from(data[3]) << 3);

            encoded.push(BASE32HEX[((val >> 30) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 25) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 20) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 15) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 10) & 0x1f) as usize]);
            encoded.push(BASE32HEX[((val >> 5) & 0x1f) as usize]);
            encoded.push(BASE32HEX[(val & 0x1f) as usize]);
        }
        _ => unreachable!(),
    }

    debug_assert_eq!(encoded.len(), encoded_len);

    debug_assert!(str::from_utf8(&encoded).is_ok());

    // SAFETY: `encoded` is valid UTF-8, as all bytes in BASE32HEX are ASCII
    // bytes (<= 127), which is checked by the compile-time assert up top.
    unsafe { String::from_utf8_unchecked(encoded) }
}

pub fn decode<T: AsRef<[u8]>>(dst: &mut Vec<u8>, encoded: T) -> Result<(), Error> {
    let mut encoded = encoded.as_ref();
    let encoded_len = encoded.len();

    let dst_len = dst.len();

    let decoded_len = encoded_len - (3 * encoded_len).div_ceil(8);
    dst.reserve(decoded_len);

    while encoded.len() >= 8 {
        let (l, r) = encoded.split_at(8);

        // aaaaa | aaabb | bbbbb | bcccc | ccccd | ddddd | ddeee | eeeee
        let val = (decode_one(l[0])? << 35)
            | (decode_one(l[1])? << 30)
            | (decode_one(l[2])? << 25)
            | (decode_one(l[3])? << 20)
            | (decode_one(l[4])? << 15)
            | (decode_one(l[5])? << 10)
            | (decode_one(l[6])? << 5)
            | decode_one(l[7])?;

        dst.push(((val >> 32) & 0xff) as u8);
        dst.push(((val >> 24) & 0xff) as u8);
        dst.push(((val >> 16) & 0xff) as u8);
        dst.push(((val >> 8) & 0xff) as u8);
        dst.push((val & 0xff) as u8);

        encoded = r;
    }

    match encoded.len() {
        0 => {}
        1 => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "last base32hex encoded data group contains only one character",
            ));
        }
        2 => {
            // aaaaa | aaa00
            let val = (decode_one(encoded[0])? << 5) | decode_one(encoded[1])?;

            if (val & 0x3) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "lower 2 bits in trailing base32hex encoded data group of 2 symbols are non-zero",
                ));
            }

            dst.push(((val >> 2) & 0xff) as u8);
        }
        3 => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "last base32hex encoded data group contains three characters",
            ));
        }
        4 => {
            // aaaaa | aaabb | bbbbb | b0000
            let val = (decode_one(encoded[0])? << 15)
                | (decode_one(encoded[1])? << 10)
                | (decode_one(encoded[2])? << 5)
                | decode_one(encoded[3])?;

            if (val & 0xf) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "lower 4 bits in trailing base32hex encoded data group of 4 symbols are non-zero",
                ));
            }

            dst.push(((val >> 12) & 0xff) as u8);
            dst.push(((val >> 4) & 0xff) as u8);
        }
        5 => {
            // aaaaa | aaabb | bbbbb | bcccc | cccc0
            let val = (decode_one(encoded[0])? << 20)
                | (decode_one(encoded[1])? << 15)
                | (decode_one(encoded[2])? << 10)
                | (decode_one(encoded[3])? << 5)
                | decode_one(encoded[4])?;

            if (val & 0x1) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "lower bit in trailing base32hex encoded data group of 5 symbols is non-zero",
                ));
            }

            dst.push(((val >> 17) & 0xff) as u8);
            dst.push(((val >> 9) & 0xff) as u8);
            dst.push(((val >> 1) & 0xff) as u8);
        }
        6 => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "last base32hex encoded data group contains three characters",
            ));
        }
        7 => {
            // aaaaa | aaabb | bbbbb | bcccc | ccccd | ddddd | dd000
            let val = (decode_one(encoded[0])? << 30)
                | (decode_one(encoded[1])? << 25)
                | (decode_one(encoded[2])? << 20)
                | (decode_one(encoded[3])? << 15)
                | (decode_one(encoded[4])? << 10)
                | (decode_one(encoded[5])? << 5)
                | decode_one(encoded[6])?;

            if (val & 0x7) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "lower 3 bits in trailing base32hex encoded data group of 7 symbols is non-zero",
                ));
            }

            dst.push(((val >> 27) & 0xff) as u8);
            dst.push(((val >> 19) & 0xff) as u8);
            dst.push(((val >> 11) & 0xff) as u8);
            dst.push(((val >> 3) & 0xff) as u8);
        }
        _ => unreachable!(),
    }

    debug_assert_eq!(dst.len(), dst_len + decoded_len);

    Ok(())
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

pub fn decode_as_vec<T: AsRef<[u8]>>(encoded: T) -> Result<Vec<u8>, Error> {
    let mut dst = Vec::new();

    decode(&mut dst, encoded)?;

    Ok(dst)
}

#[allow(dead_code)]
pub const fn decode_nodeid(src: &[u8]) -> [u8; NODE_ID_LEN] {
    if src.len() != 52 {
        panic!("Argument should be 52 base32hex characters");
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
                    panic!("Argument should be 52 base32hex characters");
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
                panic!(
                    "Argument has lower 4 bits in trailing base32hex encoded data group non-zero"
                );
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

#[cfg(test)]
mod test {
    use super::{BASE32HEX, decode_as_vec, decode_one, encode};

    #[test]
    fn test_alphabet() {
        for i in 0..BASE32HEX.len() {
            assert_eq!(
                i,
                decode_one(BASE32HEX[i]).expect("Decoding BASE32HEX character failed") as usize,
            );
        }
    }

    fn test_encode_decode(data: &[u8]) {
        let encoded = encode(data);

        let decoded = decode_as_vec(&encoded).expect("Decoding encoded base32hex string failed");

        if data != decoded {
            println!("{:?} {:?} {:?}", data, encoded, decoded);
        }

        assert_eq!(data, decoded);
    }

    #[test]
    fn test_encode_decode_1() {
        for v in 0u8..=255 {
            test_encode_decode(&v.to_le_bytes()[..]);
        }
    }

    #[test]
    fn test_encode_decode_2() {
        for v in 0u16..=65535 {
            test_encode_decode(&v.to_le_bytes()[..]);
        }
    }

    #[test]
    fn test_encode_decode_3() {
        for bit in 0..24 {
            for bit2 in 0..24 {
                let v: u64 = (1 << bit) | (1 << bit2);

                test_encode_decode(&v.to_le_bytes()[..3]);
            }
        }
    }

    #[test]
    fn test_encode_decode_4() {
        for bit in 0..32 {
            for bit2 in 0..32 {
                let v: u64 = (1 << bit) | (1 << bit2);

                test_encode_decode(&v.to_le_bytes());
            }
        }
    }

    #[test]
    fn test_encode_decode_8() {
        for bit in 0..64 {
            for bit2 in 0..64 {
                let v: u64 = (1 << bit) | (1 << bit2);

                test_encode_decode(&v.to_le_bytes());
            }
        }
    }

    fn valid_chars() -> [bool; 256] {
        let mut valid: [bool; 256] = [false; 256];

        for v in BASE32HEX {
            valid[usize::from(v)] = true;

            if (b'a'..=b'z').contains(&v) {
                valid[usize::from(b'A' + (v - b'a'))] = true;
            }
        }

        valid
    }

    #[test]
    fn test_alphabet_invalid() {
        let valid = valid_chars();

        for i in 0..valid.len() {
            let byte = u8::try_from(i).expect("Conversion into u8 failed");

            if !valid[i] {
                decode_one(byte).unwrap_err();
            }
        }
    }
}

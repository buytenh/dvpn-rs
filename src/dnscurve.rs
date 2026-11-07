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

// DNSCurve Base-32 alphabet from draft-dempsky-dnscurve-01
const BASE32: [u8; 32] = *b"0123456789bcdfghjklmnpqrstuvwxyz";

const _: () = {
    assert!(BASE32.is_ascii());
};

pub fn encode(data: &[u8]) -> String {
    let encoded_len = data.len().strict_add((3 * data.len()).div_ceil(5));

    let mut encoded = Vec::with_capacity(encoded_len);

    let mut data = data;

    while data.len() >= 5 {
        let (l, r) = data.split_at(5);

        // eeeee | eeedd | ddddd | dcccc | ccccb | bbbbb | bbaaa | aaaaa
        let val = u64::from(l[0])
            | (u64::from(l[1]) << 8)
            | (u64::from(l[2]) << 16)
            | (u64::from(l[3]) << 24)
            | (u64::from(l[4]) << 32);

        encoded.push(BASE32[(val & 0x1f) as usize]);
        encoded.push(BASE32[((val >> 5) & 0x1f) as usize]);
        encoded.push(BASE32[((val >> 10) & 0x1f) as usize]);
        encoded.push(BASE32[((val >> 15) & 0x1f) as usize]);
        encoded.push(BASE32[((val >> 20) & 0x1f) as usize]);
        encoded.push(BASE32[((val >> 25) & 0x1f) as usize]);
        encoded.push(BASE32[((val >> 30) & 0x1f) as usize]);
        encoded.push(BASE32[((val >> 35) & 0x1f) as usize]);

        data = r;
    }

    match data.len() {
        0 => {}
        1 => {
            let val = u16::from(data[0]);

            encoded.push(BASE32[(val & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 5) & 0x1f) as usize]);
        }
        2 => {
            let val = u32::from(data[0]) | (u32::from(data[1]) << 8);

            encoded.push(BASE32[(val & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 5) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 10) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 15) & 0x1f) as usize]);
        }
        3 => {
            let val = u64::from(data[0]) | (u64::from(data[1]) << 8) | (u64::from(data[2]) << 16);

            encoded.push(BASE32[(val & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 5) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 10) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 15) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 20) & 0x1f) as usize]);
        }
        4 => {
            let val = u64::from(data[0])
                | (u64::from(data[1]) << 8)
                | (u64::from(data[2]) << 16)
                | (u64::from(data[3]) << 24);

            encoded.push(BASE32[(val & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 5) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 10) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 15) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 20) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 25) & 0x1f) as usize]);
            encoded.push(BASE32[((val >> 30) & 0x1f) as usize]);
        }
        _ => panic!(),
    }

    debug_assert_eq!(encoded.len(), encoded_len);

    debug_assert!(str::from_utf8(&encoded).is_ok());

    // SAFETY: `encoded` is valid UTF-8, as all bytes in BASE32 are ASCII
    // bytes (<= 127), which is checked by the compile-time assert above.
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

        // eeeee | eeedd | ddddd | dcccc | ccccb | bbbbb | bbaaa | aaaaa
        let val = decode_one(l[0])?
            | (decode_one(l[1])? << 5)
            | (decode_one(l[2])? << 10)
            | (decode_one(l[3])? << 15)
            | (decode_one(l[4])? << 20)
            | (decode_one(l[5])? << 25)
            | (decode_one(l[6])? << 30)
            | (decode_one(l[7])? << 35);

        dst.push((val & 0xff) as u8);
        dst.push(((val >> 8) & 0xff) as u8);
        dst.push(((val >> 16) & 0xff) as u8);
        dst.push(((val >> 24) & 0xff) as u8);
        dst.push(((val >> 32) & 0xff) as u8);

        encoded = r;
    }

    match encoded.len() {
        0 => {}
        1 => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "last base32 encoded data group contains only one character",
            ));
        }
        2 => {
            let val = decode_one(encoded[0])? | (decode_one(encoded[1])? << 5);

            if (val & 0x300) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "upper 2 bits in trailing base32 encoded data group of 2 symbols are non-zero",
                ));
            }

            dst.push((val & 0xff) as u8);
        }
        3 => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "last base32 encoded data group contains three characters",
            ));
        }
        4 => {
            let val = decode_one(encoded[0])?
                | (decode_one(encoded[1])? << 5)
                | (decode_one(encoded[2])? << 10)
                | (decode_one(encoded[3])? << 15);

            if (val & 0xf0000) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "upper 4 bits in trailing base32 encoded data group of 4 symbols are non-zero",
                ));
            }

            dst.push((val & 0xff) as u8);
            dst.push(((val >> 8) & 0xff) as u8);
        }
        5 => {
            let val = decode_one(encoded[0])?
                | (decode_one(encoded[1])? << 5)
                | (decode_one(encoded[2])? << 10)
                | (decode_one(encoded[3])? << 15)
                | (decode_one(encoded[4])? << 20);

            if (val & 0x1000000) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "upper bit in trailing base32 encoded data group of 5 symbols is non-zero",
                ));
            }

            dst.push((val & 0xff) as u8);
            dst.push(((val >> 8) & 0xff) as u8);
            dst.push(((val >> 16) & 0xff) as u8);
        }
        6 => {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "last base32 encoded data group contains three characters",
            ));
        }
        7 => {
            let val = decode_one(encoded[0])?
                | (decode_one(encoded[1])? << 5)
                | (decode_one(encoded[2])? << 10)
                | (decode_one(encoded[3])? << 15)
                | (decode_one(encoded[4])? << 20)
                | (decode_one(encoded[5])? << 25)
                | (decode_one(encoded[6])? << 30);

            if (val & 0x700000000) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "upper 3 bits in trailing base32 encoded data group of 7 symbols is non-zero",
                ));
            }

            dst.push((val & 0xff) as u8);
            dst.push(((val >> 8) & 0xff) as u8);
            dst.push(((val >> 16) & 0xff) as u8);
            dst.push(((val >> 24) & 0xff) as u8);
        }
        _ => panic!(),
    }

    debug_assert_eq!(dst.len(), dst_len + decoded_len);

    Ok(())
}

fn decode_one(byte: u8) -> Result<u64, Error> {
    const BASE32IDX: [i8; 26] = [
        -1, 10, 11, 12, -1, 13, 14, 15, -1, 16, 17, 18, 19, 20, -1, 21, 22, 23, 24, 25, 26, 27, 28,
        29, 30, 31,
    ];

    if byte.is_ascii_digit() {
        return Ok(u64::from(byte - b'0'));
    }

    if byte.is_ascii_lowercase() {
        let idx = BASE32IDX[usize::from(byte - b'a')];

        if idx >= 0 {
            return Ok(idx as u64);
        }
    }

    if byte.is_ascii_uppercase() {
        let idx = BASE32IDX[usize::from(byte - b'A')];

        if idx >= 0 {
            return Ok(idx as u64);
        }
    }

    Err(Error::new(
        ErrorKind::InvalidData,
        format!("byte 0x{:02x} is not a valid base32 character", byte),
    ))
}

pub fn decode_as_vec<T: AsRef<[u8]>>(encoded: T) -> Result<Vec<u8>, Error> {
    let mut dst = Vec::new();

    decode(&mut dst, encoded)?;

    Ok(dst)
}

#[cfg(test)]
mod test {
    use super::{BASE32, decode_as_vec, decode_one, encode};

    #[test]
    fn test_alphabet() {
        for i in 0..BASE32.len() {
            assert_eq!(
                i,
                decode_one(BASE32[i]).expect("Decoding BASE32 character failed") as usize,
            );
        }
    }

    fn test_encode_decode(data: &[u8]) {
        let encoded = encode(data);

        let decoded = decode_as_vec(&encoded).expect("Decoding encoded base32 string failed");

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
            let v: u64 = 1 << bit;

            test_encode_decode(&v.to_le_bytes()[..3]);
        }
    }

    #[test]
    fn test_encode_decode_4() {
        for bit in 0..32 {
            let v: u64 = 1 << bit;

            test_encode_decode(&v.to_le_bytes());
        }
    }

    #[test]
    fn test_encode_decode_8() {
        for bit in 0..64 {
            let v: u64 = 1 << bit;

            test_encode_decode(&v.to_le_bytes());
        }
    }

    fn valid_chars() -> [bool; 256] {
        let mut valid: [bool; 256] = [false; 256];

        for v in BASE32 {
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

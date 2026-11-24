/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2025 Lennert Buytenhek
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

const BASE64URL: [u8; 64] = *b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const _: () = {
    assert!(BASE64URL.is_ascii());
};

pub fn encode(data: &[u8]) -> String {
    let encoded_len = data.len().strict_add(data.len().div_ceil(3));

    let mut encoded = Vec::with_capacity(encoded_len);

    let mut data = data;

    while data.len() >= 3 {
        let (l, r) = data.split_at(3);

        // aaaaaa | aabbbb | bbbbcc | cccccc
        let val = (usize::from(l[0]) << 16) | (usize::from(l[1]) << 8) | usize::from(l[2]);

        encoded.push(BASE64URL[(val >> 18) & 0x3f]);
        encoded.push(BASE64URL[(val >> 12) & 0x3f]);
        encoded.push(BASE64URL[(val >> 6) & 0x3f]);
        encoded.push(BASE64URL[val & 0x3f]);

        data = r;
    }

    match data.len() {
        0 => {}
        1 => {
            // aaaaaa | aa0000
            let val = usize::from(data[0]) << 4;

            encoded.push(BASE64URL[(val >> 6) & 0x3f]);
            encoded.push(BASE64URL[val & 0x3f]);
        }
        2 => {
            // aaaaaa | aabbbb | bbbb00
            let val = (usize::from(data[0]) << 10) | (usize::from(data[1]) << 2);

            encoded.push(BASE64URL[(val >> 12) & 0x3f]);
            encoded.push(BASE64URL[(val >> 6) & 0x3f]);
            encoded.push(BASE64URL[val & 0x3f]);
        }
        _ => panic!(),
    }

    debug_assert_eq!(encoded.len(), encoded_len);

    debug_assert!(str::from_utf8(&encoded).is_ok());

    // SAFETY: `encoded` is valid UTF-8, as all bytes in BASE64URL are ASCII
    // bytes (<= 127), which is checked by the compile-time assert above.
    unsafe { String::from_utf8_unchecked(encoded) }
}

fn decode_one(byte: u8) -> Result<u32, Error> {
    match byte {
        b'A'..=b'Z' => Ok(u32::from(byte - b'A')),
        b'a'..=b'z' => Ok(26 + u32::from(byte - b'a')),
        b'0'..=b'9' => Ok(52 + u32::from(byte - b'0')),
        b'-' => Ok(62),
        b'_' => Ok(63),
        _ => Err(Error::new(
            ErrorKind::InvalidData,
            format!("byte 0x{:02x} is not a valid base64url character", byte),
        )),
    }
}

pub fn decode<T: AsRef<[u8]>>(dst: &mut Vec<u8>, encoded: T) -> Result<(), Error> {
    let mut encoded = encoded.as_ref();
    let encoded_len = encoded.len();

    let dst_len = dst.len();

    let decoded_len = encoded_len - encoded_len.div_ceil(4);
    dst.reserve(decoded_len);

    while encoded.len() >= 4 {
        let (l, r) = encoded.split_at(4);

        // aaaaaa | aabbbb | bbbbcc | cccccc
        let val = (decode_one(l[0])? << 18)
            | (decode_one(l[1])? << 12)
            | (decode_one(l[2])? << 6)
            | decode_one(l[3])?;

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
                "last base64url encoded data group contains only one character",
            ));
        }
        2 => {
            // aaaaaa | aa0000
            let val = (decode_one(encoded[0])? << 6) | decode_one(encoded[1])?;

            dst.push(((val >> 4) & 0xff) as u8);

            if (val & 0xf) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "lower 4 bits in trailing base64url encoded data group of 2 symbols are non-zero",
                ));
            }
        }
        3 => {
            // aaaaaa | aabbbb | bbbb00
            let val = (decode_one(encoded[0])? << 12)
                | (decode_one(encoded[1])? << 6)
                | decode_one(encoded[2])?;

            dst.push(((val >> 10) & 0xff) as u8);
            dst.push(((val >> 2) & 0xff) as u8);

            if (val & 0x3) != 0 {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "lower 2 bits in trailing base64url encoded data group of 3 symbols are non-zero",
                ));
            }
        }
        _ => panic!(),
    }

    debug_assert_eq!(dst.len(), dst_len + decoded_len);

    Ok(())
}

pub fn decode_as_vec<T: AsRef<[u8]>>(encoded: T) -> Result<Vec<u8>, Error> {
    let mut dst = Vec::new();

    decode(&mut dst, encoded)?;

    Ok(dst)
}

#[cfg(test)]
mod test {
    use super::{BASE64URL, decode_as_vec, decode_one, encode};

    #[test]
    fn test_alphabet() {
        for i in 0..BASE64URL.len() {
            assert_eq!(
                i,
                decode_one(BASE64URL[i]).expect("Decoding BASE64URL character failed") as usize,
            );
        }
    }

    fn test_encode_decode(data: &[u8]) {
        let encoded = encode(data);

        let decoded = decode_as_vec(&encoded).expect("Decoding encoded base64url string failed");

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
            let v: u32 = 1 << bit;

            test_encode_decode(&v.to_le_bytes()[..3]);
        }
    }

    #[test]
    fn test_encode_decode_4() {
        for bit in 0..32 {
            let v: u32 = 1 << bit;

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

        for v in BASE64URL {
            valid[usize::from(v)] = true;
        }

        valid
    }

    #[test]
    fn test_alphabet_invalid() {
        let valid = valid_chars();

        for i in 0..valid.len() {
            if !valid[i] {
                decode_one(u8::try_from(i).expect("Conversion into u8 failed")).unwrap_err();
            }
        }
    }
}

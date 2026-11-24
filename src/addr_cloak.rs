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

use std::{io::Error, mem::size_of_val, net::Ipv4Addr};

use openssl::{
    rand::rand_bytes,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use pbkdf2::{pbkdf2_hmac, sha2::Sha256};
use serde::{Deserialize, Serialize};

use crate::{NodeId, base64url};

// Chosen so that pbkdf2_hmac::<Sha256>() takes ~0.1 ms in release mode on a
// random contemporary machine at the time of development of this feature.
const ITERATIONS: u32 = 650;

const MAX_ITERATIONS: u32 = 100 * ITERATIONS;

const SALT_BYTES: usize = 16;
const AUTHENTICATION_TAG_BYTES: usize = 16;
const KEY_BYTES: usize = 32;
const IV_BYTES: usize = 12;

#[derive(Debug, Deserialize, Serialize)]
struct AlgV1 {
    // algorithm
    a: u32,

    // salt
    s: String,

    // iterations
    i: u32,

    // encrypted
    e: String,

    // authentication tag
    t: String,
}

pub fn default_subnet_identifier(gateway_ip: Ipv4Addr, gateway_lladdr: [u8; 6]) -> [u8; 10] {
    let mut subnet_identifier = [0; 10];

    subnet_identifier[0..][..4].copy_from_slice(&gateway_ip.octets());
    subnet_identifier[4..][..6].copy_from_slice(&gateway_lladdr);

    subnet_identifier
}

pub fn cloak_addr(node_id: &NodeId, node_ip: Ipv4Addr, subnet_identifier: &[u8]) -> String {
    let mut salt = [0; SALT_BYTES];
    rand_bytes(&mut salt).unwrap();

    let (key, iv) = key_iv(subnet_identifier, &salt, ITERATIONS);

    let mut authentication_tag = [0; AUTHENTICATION_TAG_BYTES];

    let encrypted = encrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&iv),
        node_id.id(),
        &node_ip.octets(),
        &mut authentication_tag,
    )
    .unwrap();

    serde_json::to_string(&AlgV1 {
        a: 1,
        s: base64url::encode(&salt),
        i: ITERATIONS,
        e: base64url::encode(&encrypted),
        t: base64url::encode(&authentication_tag),
    })
    .unwrap()
}

pub fn uncloak_addr(
    cloaked: &str,
    node_id: &NodeId,
    subnet_identifier: &[u8],
) -> Result<Ipv4Addr, Error> {
    let fields: AlgV1 = serde_json::from_str(cloaked)?;

    if fields.a != 1 {
        return Err(Error::other(format!("Unknown algorithm {}", fields.a)));
    }

    if fields.i > MAX_ITERATIONS {
        return Err(Error::other(format!(
            "Iteration count {} > {}",
            fields.i, MAX_ITERATIONS
        )));
    }

    let salt = base64url::decode_as_vec(&fields.s)?;
    let encrypted = base64url::decode_as_vec(&fields.e)?;
    let authentication_tag = base64url::decode_as_vec(&fields.t)?;

    let (key, iv) = key_iv(subnet_identifier, &salt, fields.i);

    let dec = decrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&iv),
        node_id.id(),
        &encrypted,
        &authentication_tag,
    )
    .map_err(|_err| Error::other("Authenticated decryption error"))?;

    let mut dec = &dec[..];

    if let Some(ip_octets) = dec.split_off(..size_of::<Ipv4Addr>()) {
        Ok(Ipv4Addr::from_octets(ip_octets.try_into().unwrap()))
    } else {
        Err(Error::other(format!(
            "Insufficient bytes in decrypted data: {} < {}",
            dec.len(),
            size_of::<Ipv4Addr>()
        )))
    }
}

fn key_iv(password: &[u8], salt: &[u8], iterations: u32) -> ([u8; KEY_BYTES], [u8; IV_BYTES]) {
    let mut key = [0; KEY_BYTES];
    let mut iv = [0; IV_BYTES];

    let mut res = [0; KEY_BYTES + IV_BYTES];

    pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut res);

    let (bytes, res) = res.split_at(size_of_val(&key));
    key.copy_from_slice(bytes);

    let (bytes, res) = res.split_at(size_of_val(&iv));
    iv.copy_from_slice(bytes);

    debug_assert!(res.is_empty());

    (key, iv)
}

#[cfg(test)]
mod test {
    use std::{net::Ipv4Addr, str::FromStr};

    use super::{cloak_addr, default_subnet_identifier, uncloak_addr};
    use crate::nodeid;

    #[test]
    fn test() {
        let node_id = nodeid!("lalalalalalalalalalalalalalalalalalalalalalalalalal0");
        let node_ip = Ipv4Addr::from_str("192.168.88.100").unwrap();

        let subnet_identifier = default_subnet_identifier(
            Ipv4Addr::from_str("192.168.88.1").unwrap(),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        );

        let ca = cloak_addr(&node_id, node_ip, &subnet_identifier);

        assert_eq!(
            uncloak_addr(&ca, &node_id, &subnet_identifier).unwrap(),
            node_ip
        );

        // Incorrect node ID
        uncloak_addr(
            &ca,
            &nodeid!("lalalalalalalalalalalalalalalalalalalalalalalalalalg"),
            &subnet_identifier,
        )
        .unwrap_err();

        // Incorrect subnet identifier
        uncloak_addr(&ca, &node_id, &[0xaa; 10]).unwrap_err();
    }
}

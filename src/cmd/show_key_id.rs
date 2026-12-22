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

use std::{fs::read, io::Error};

use dvpn::NodeId;
use openssl::pkey::PKey;

pub fn show_key_id_base32hex(file: &str) -> Result<(), Error> {
    let key = read(file).unwrap();

    if let Ok(key) = PKey::public_key_from_pem(&key) {
        println!("{}", NodeId::from_pkey(&key).unwrap());
    } else if let Ok(key) = PKey::private_key_from_pem(&key) {
        println!("{}", NodeId::from_pkey(&key).unwrap());
    } else {
        eprintln!("error parsing {}", file);
    }

    Ok(())
}

pub fn show_key_id_hex(file: &str) -> Result<(), Error> {
    let key = read(file).unwrap();

    if let Ok(key) = PKey::public_key_from_pem(&key) {
        println!("{:x}", NodeId::from_pkey(&key).unwrap());
    } else if let Ok(key) = PKey::private_key_from_pem(&key) {
        println!("{:x}", NodeId::from_pkey(&key).unwrap());
    } else {
        eprintln!("error parsing {}", file);
    }

    Ok(())
}

pub fn show_key_id_hex_nocolon(file: &str) -> Result<(), Error> {
    let key = read(file).unwrap();

    if let Ok(key) = PKey::public_key_from_pem(&key) {
        println!("{:#x}", NodeId::from_pkey(&key).unwrap());
    } else if let Ok(key) = PKey::private_key_from_pem(&key) {
        println!("{:#x}", NodeId::from_pkey(&key).unwrap());
    } else {
        eprintln!("error parsing {}", file);
    }

    Ok(())
}

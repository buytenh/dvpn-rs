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

use dvpn::cert::generate_self_signed;
use openssl::pkey::{PKey, Private};

pub fn gencerts(key_files: &[&str]) -> Result<(), Error> {
    let pkeys = key_files
        .iter()
        .map(|file| Ok(PKey::private_key_from_pem(&read(file)?)?))
        .collect::<Result<Vec<PKey<Private>>, Error>>()
        .unwrap();

    for cert in generate_self_signed(&pkeys.iter().collect::<Vec<&PKey<Private>>>())? {
        print!("{}", str::from_utf8(&cert.to_pem()?).unwrap());
    }

    Ok(())
}

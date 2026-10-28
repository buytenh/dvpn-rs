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

use dvpn::cert;
use openssl::pkey::PKey;

pub fn gencert(file: &str) -> Result<(), Error> {
    let key = read(file)?;

    let pkey = PKey::private_key_from_pem(&key)?;

    let cert = cert::generate_self_signed(&pkey)?;

    let pem = cert.to_pem()?;

    print!("{}", str::from_utf8(&pem).unwrap());

    Ok(())
}

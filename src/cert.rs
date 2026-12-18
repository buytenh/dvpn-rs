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

use std::io::Error;

use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509, X509Builder, X509NameBuilder, extension::BasicConstraints},
};

use crate::NodeId;

pub fn generate_self_signed(keys: &[&PKey<Private>]) -> Result<Box<[X509]>, Error> {
    let ids = keys
        .iter()
        .map(|pkey| NodeId::from_pkey(pkey).unwrap())
        .collect::<Vec<NodeId>>();

    let names = ids
        .iter()
        .map(|id| {
            let mut name = X509NameBuilder::new().unwrap();

            name.append_entry_by_nid(Nid::COMMONNAME, &format!("{}", id))
                .unwrap();

            name.build()
        })
        .collect::<Vec<_>>();

    let mut certs = Vec::with_capacity(keys.len());

    for i in 0..keys.len() {
        let mut x509builder = X509Builder::new()?;

        x509builder.set_version(0)?;

        let serial_number_bn = BigNum::from_u32(1)?;
        let serial_number_asn1 = Asn1Integer::from_bn(&serial_number_bn)?;
        x509builder.set_serial_number(&serial_number_asn1)?;

        if keys.len() > 1 {
            if i + 1 < keys.len() {
                x509builder.set_issuer_name(&names[i + 1])?;
            } else {
                x509builder.set_issuer_name(&names[i])?;
            }
        }

        let not_before = Asn1Time::from_str_x509("700101000000Z")?;
        x509builder.set_not_before(&not_before)?;

        // This is GNUTLS_X509_NO_WELL_DEFINED_EXPIRATION == ((time_t)4294197631).
        let not_after = Asn1Time::from_str_x509("21060129084031Z")?;
        x509builder.set_not_after(&not_after)?;

        if keys.len() > 1 {
            x509builder.set_subject_name(&names[i])?;
        }

        x509builder.set_pubkey(keys[i])?;

        if i > 0 {
            x509builder.append_extension(BasicConstraints::new().ca().critical().build()?)?;
        }

        if i + 1 < keys.len() {
            x509builder.sign(keys[i + 1], MessageDigest::sha256())?;
        } else {
            x509builder.sign(keys[i], MessageDigest::sha256())?;
        }

        certs.push(x509builder.build());
    }

    Ok(certs.into())
}

#[cfg(test)]
mod test {
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
    };

    use super::generate_self_signed;

    #[test]
    fn test_generate_ec() {
        generate_self_signed(&[&PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
        )
        .unwrap()])
        .unwrap();
    }

    #[test]
    fn test_generate_ec_multiple() {
        generate_self_signed(&[
            &PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            &PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
            &PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
        ])
        .unwrap();
    }

    #[test]
    fn test_generate_rsa() {
        generate_self_signed(&[&PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap()]).unwrap();
    }
}

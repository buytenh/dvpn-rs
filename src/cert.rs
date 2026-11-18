use std::io::Error;

use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    x509::{X509, X509Builder},
};

pub fn generate_self_signed(key: &PKey<Private>) -> Result<X509, Error> {
    let mut x509builder = X509Builder::new()?;

    x509builder.set_version(0)?;

    let serial_number_bn = BigNum::from_u32(1)?;
    let serial_number_asn1 = Asn1Integer::from_bn(&serial_number_bn)?;
    x509builder.set_serial_number(&serial_number_asn1)?;

    let not_before = Asn1Time::from_str_x509("700101000000Z")?;
    x509builder.set_not_before(&not_before)?;

    // This is GNUTLS_X509_NO_WELL_DEFINED_EXPIRATION == ((time_t)4294197631).
    let not_after = Asn1Time::from_str_x509("21060129084031Z")?;
    x509builder.set_not_after(&not_after)?;

    x509builder.set_pubkey(key)?;

    x509builder.sign(key, MessageDigest::sha256())?;

    Ok(x509builder.build())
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
        generate_self_signed(
            &PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP112R1).unwrap()).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn test_generate_rsa() {
        generate_self_signed(&PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap()).unwrap();
    }
}

/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2024, 2026 Lennert Buytenhek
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

use openssl::x509::{X509Ref, X509StoreContextRef, X509VerifyResult};
use openssl_sys::{
    X509_V_ERR_CERT_SIGNATURE_FAILURE, X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
    X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN, X509_V_OK,
};
use tracing::{info, trace};

use crate::NodeId;

pub fn verify_callback(preverify_ok: bool, x509_store_context: &mut X509StoreContextRef) -> bool {
    trace!(
        preverify_ok,
        current_cert = x509_store_context
            .chain()
            .unwrap()
            .iter()
            .position(|cert| std::ptr::eq(cert, x509_store_context.current_cert().unwrap())),
        error = ?x509_store_context.error(),
        error_depth = x509_store_context.error_depth(),
        "entering verify_callback"
    );

    match x509_store_context.error().as_raw() {
        X509_V_OK => {
            return true;
        }
        X509_V_ERR_CERT_SIGNATURE_FAILURE => {
            // This indicates a signature failure in the certificate chain, and is
            // always a fatal error.

            return false;
        }
        X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT => {
            // For certificate chains consisting of a single certificate, we get this
            // with preverify_ok == false.  This is expected, and we ignore this error.

            let len = x509_store_context.chain().unwrap().len();

            if !preverify_ok && len == 1 && x509_store_context.error_depth() == 0 {
                x509_store_context.set_error(X509VerifyResult::OK);

                return true;
            }
        }
        X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN => {
            // For certificate chains consisting of multiple certificates, we get this
            // with preverify_ok == false for the root certificate.  This is expected,
            // and we ignore this error.

            let len = x509_store_context.chain().unwrap().len();

            if !preverify_ok
                && len > 1
                && x509_store_context.error_depth() == u32::try_from(len - 1).unwrap()
            {
                x509_store_context.set_error(X509VerifyResult::OK);

                return true;
            }
        }
        _ => {}
    }

    // Unknown/unhandled error
    info!(
        preverify_ok,
        current_cert = x509_store_context
            .chain()
            .unwrap()
            .iter()
            .position(|cert| std::ptr::eq(cert, x509_store_context.current_cert().unwrap())),
        error = ?x509_store_context.error(),
        error_depth = x509_store_context.error_depth(),
        "certificate chain validation error"
    );

    false
}

pub fn key_ids(certs: &[&X509Ref]) -> Result<Box<[NodeId]>, String> {
    let mut key_ids = Vec::new();

    for (i, cert) in certs.iter().enumerate() {
        match cert.public_key() {
            Err(err) => {
                return Err(format!(
                    "peer presented certificate {} with no public key: {:?}",
                    i, err
                ));
            }
            Ok(pkey) => match NodeId::from_pkey(&pkey) {
                Err(err) => {
                    return Err(format!(
                        "peer presented public key {} that does not map to a NodeId: {:?}",
                        i, err
                    ));
                }
                Ok(node_id) => key_ids.push(node_id),
            },
        }
    }

    Ok(key_ids.into())
}

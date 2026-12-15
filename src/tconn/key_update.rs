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

use std::{ffi::c_int, pin::Pin};

use foreign_types_shared::ForeignTypeRef;
use openssl::error::ErrorStack;
use openssl_sys::SSL;
use tokio_openssl::SslStream;

use crate::split_local::WriteHalf;

// Hard limit from RFC 8446 section 5.5
pub const TLS13_TX_RECORD_HARD_LIMIT: u32 = 23_726_566;
pub const TLS13_TX_RECORD_SOFT_LIMIT: u32 = 23_726_500;

unsafe extern "C" {
    pub fn SSL_key_update(s: *mut SSL, updatetype: c_int) -> c_int;
    pub fn SSL_get_key_update_type(s: *const SSL) -> c_int;
}

const SSL_KEY_UPDATE_NONE: c_int = -1;
const SSL_KEY_UPDATE_NOT_REQUESTED: c_int = 0;
const SSL_KEY_UPDATE_REQUESTED: c_int = 1;

pub trait KeyUpdate {
    fn schedule_key_update(self: Pin<&mut Self>) -> Result<(), ErrorStack>;
    fn key_update_pending(&self) -> bool;
}

impl<S> KeyUpdate for SslStream<S> {
    fn schedule_key_update(self: Pin<&mut Self>) -> Result<(), ErrorStack> {
        let ret = unsafe { SSL_key_update(self.ssl().as_ptr(), SSL_KEY_UPDATE_NOT_REQUESTED) };

        match ret {
            0 => Err(ErrorStack::get()),
            1 => Ok(()),
            _ => panic!("SSL_key_update() returned {}", ret),
        }
    }

    fn key_update_pending(&self) -> bool {
        let ret = unsafe { SSL_get_key_update_type(self.ssl().as_ptr()) };

        match ret {
            SSL_KEY_UPDATE_NONE => false,
            SSL_KEY_UPDATE_NOT_REQUESTED => true,
            SSL_KEY_UPDATE_REQUESTED => true,
            _ => panic!("SSL_get_key_update_type() returned {}", ret),
        }
    }
}

impl<T: KeyUpdate> KeyUpdate for WriteHalf<T> {
    fn schedule_key_update(self: Pin<&mut Self>) -> Result<(), ErrorStack> {
        self.with_borrow_mut(|stream| stream.schedule_key_update())
    }

    fn key_update_pending(&self) -> bool {
        self.with_borrow_mut(|stream| stream.key_update_pending())
    }
}

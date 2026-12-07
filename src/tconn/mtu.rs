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

use std::{
    io::Error,
    mem,
    os::fd::{AsRawFd, RawFd},
};

use crate::tconn::alpn::TconnProtocol;

// Encapsulated record layout for TLSv1.3:
//
//    1 TLS content type (0x17)
//    2 TLS legacy version (0x0303)
//    2 TLS length
//  2/3 tconn header
// NNNN tconn packet
//   16 TLS authentication tag / MAC
//    1 TLS encrypted content type
//
// That is, total encapsulation overhead is 24/25 bytes.
pub fn tconn_mtu(stream: &impl AsRawFd, alpn_protocol: TconnProtocol) -> i32 {
    let max_seg = tcp_max_seg(stream.as_raw_fd()).unwrap_or(1448);

    let mtu = match alpn_protocol {
        TconnProtocol::V1 => max_seg - 5 - 3 - 16 - 1,
        TconnProtocol::V2 => max_seg - 5 - 2 - 16 - 1,
    };

    mtu.clamp(1280, 1500)
}

fn tcp_max_seg(raw_fd: RawFd) -> Result<i32, Error> {
    let mut max_seg: i32 = 0;

    let mut len = mem::size_of_val(&max_seg) as libc::socklen_t;

    let res = unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_TCP,
            libc::TCP_MAXSEG,
            &mut max_seg as *mut i32 as *mut libc::c_void,
            &mut len,
        )
    };

    if res == 0 {
        if usize::try_from(len) == Ok(mem::size_of_val(&max_seg)) && max_seg >= 556 {
            Ok(max_seg)
        } else {
            Ok(556)
        }
    } else {
        Err(Error::last_os_error())
    }
}

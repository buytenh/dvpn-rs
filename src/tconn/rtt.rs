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

use std::{io::Error, mem, mem::offset_of, os::fd::AsRawFd};

pub fn tcp_rtt(stream: &impl AsRawFd) -> Result<u16, Error> {
    // SAFETY: libc::tcp_info contains only u{8,16,32,64} members
    let mut info: libc::tcp_info = unsafe { mem::zeroed() };

    let mut len = mem::size_of::<libc::tcp_info>() as libc::socklen_t;

    let res = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_TCP,
            libc::TCP_INFO,
            &mut info as *mut libc::tcp_info as *mut libc::c_void,
            &mut len,
        )
    };

    if res == 0 {
        if usize::try_from(len).unwrap()
            >= offset_of!(libc::tcp_info, tcpi_min_rtt) + size_of_val(&info.tcpi_min_rtt)
        {
            Ok(info
                .tcpi_min_rtt
                .div_ceil(1000)
                .try_into()
                .unwrap_or(u16::MAX))
        } else {
            Ok(u16::MAX)
        }
    } else {
        Err(Error::last_os_error())
    }
}

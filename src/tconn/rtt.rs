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

use std::{collections::VecDeque, io::Error, mem, mem::offset_of, os::fd::RawFd, time::Duration};

use tokio::time::sleep;
use tracing::trace;

use crate::dgp::instance::PeerInterfaceHandle;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(10);
const NUM_SAMPLES: usize = 45;

pub async fn rtt_monitor<'a>(
    raw_fd: RawFd,
    peer_interface_handle: &PeerInterfaceHandle<'a>,
    log_metric_change: impl Fn(Option<u16>, Option<u16>, Option<u16>, &VecDeque<u16>),
) {
    let mut rtts = VecDeque::new();

    loop {
        sleep(SAMPLE_INTERVAL).await;

        let removed_sample = if rtts.len() >= NUM_SAMPLES {
            rtts.pop_front()
        } else {
            None
        };
        rtts.push_back(tcp_rtt(raw_fd).unwrap());

        let metric = rtts.iter().min().copied();

        trace!(
            name = %peer_interface_handle.name(),
            metric,
            removed_sample,
            ?rtts,
            "RTT sampled"
        );

        let previous_metric = peer_interface_handle.update_metric(metric);

        if previous_metric != metric {
            log_metric_change(previous_metric, metric, removed_sample, &rtts);
        }
    }
}

fn tcp_rtt(raw_fd: RawFd) -> Result<u16, Error> {
    // SAFETY: libc::tcp_info contains only u{8,16,32,64} members
    let mut info: libc::tcp_info = unsafe { mem::zeroed() };

    let mut len = mem::size_of::<libc::tcp_info>() as libc::socklen_t;

    let res = unsafe {
        libc::getsockopt(
            raw_fd,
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

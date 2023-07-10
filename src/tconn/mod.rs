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

use std::{
    io::{Error, ErrorKind},
    mem,
    os::fd::RawFd,
    time::Duration,
};

use rand::Rng;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, split},
    time::{Instant, timeout_at},
};
use tokio_tun::Tun;

const IPV6_ETHERTYPE: u16 = 0x86DD;
const KEEPALIVE_INTERVAL: u64 = 15;
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

const MAX_PACKET_SIZE: usize = 16384;

pub async fn bridge_tun<T>(stream: T, tun: &Tun) -> Result<(), Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut rx_stream, mut tx_stream) = split(stream);

    tokio::select! {
        ret = tconn_to_tun(&mut rx_stream, tun) => { ret },
        ret = tun_to_tconn(&mut tx_stream, tun) => { ret },
    }
}

async fn tconn_to_tun<T>(stream: &mut T, tun: &Tun) -> Result<(), Error>
where
    T: AsyncRead + Unpin,
{
    let mut prefix = [0; 3];
    let mut buf = [0; 4 + MAX_PACKET_SIZE];

    loop {
        let deadline = Instant::now() + KEEPALIVE_TIMEOUT;

        timeout_at(deadline, stream.read_exact(&mut prefix))
            .await
            .unwrap_or_else(|_| Err(Error::new(ErrorKind::TimedOut, "Packet read timeout")))?;

        if prefix[0] != 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "Packet parsing error: first byte is not 0x00",
            ));
        }

        let len: usize = u16::from_be_bytes(prefix[1..3].try_into().unwrap()).into();

        if len > MAX_PACKET_SIZE {
            return Err(Error::other(format!(
                "Trying to receive {} byte packet into {} byte buffer",
                len, MAX_PACKET_SIZE,
            )));
        }

        if len != 0 {
            timeout_at(deadline, stream.read_exact(&mut buf[4..][..len]))
                .await
                .unwrap_or_else(|_| Err(Error::new(ErrorKind::TimedOut, "Packet read timeout")))?;

            buf[0..2].copy_from_slice(&u16::to_ne_bytes(0)); // flags
            buf[2..4].copy_from_slice(&u16::to_be_bytes(IPV6_ETHERTYPE)); // proto

            tun.send_all(&buf[..4 + len]).await?;
        }
    }
}

// TODO: coalesce records in the tun-to-tconn direction
async fn tun_to_tconn<T>(stream: &mut T, tun: &Tun) -> Result<(), Error>
where
    T: AsyncWrite + Unpin,
{
    let mut buf = [0; 4 + MAX_PACKET_SIZE];

    let mut deadline = Instant::now();

    loop {
        match timeout_at(deadline, tun.recv(&mut buf[..])).await {
            Ok(ret) => {
                let n = ret?;

                let buf = &mut buf[..n];

                if buf.len() < 4 {
                    eprintln!(
                        "received undersized tun packet ({} bytes) on {}",
                        buf.len(),
                        tun.name(),
                    );
                    continue;
                }

                let flags = u16::from_ne_bytes(buf[0..2].try_into().unwrap());
                let proto = u16::from_be_bytes(buf[2..4].try_into().unwrap());

                if flags != 0 || proto != IPV6_ETHERTYPE {
                    eprintln!(
                        "received tun packet with flags={:#06x} and proto={:#06x} on {}",
                        flags,
                        proto,
                        tun.name(),
                    );
                    continue;
                }

                buf[1] = 0;

                buf[2..4].copy_from_slice(
                    &u16::try_from(n - 4)
                        .map_err(|_| {
                            Error::new(
                                ErrorKind::InvalidData,
                                format!("Unable to map tun packet length {} to u16", n),
                            )
                        })?
                        .to_be_bytes(),
                );

                stream.write_all(&buf[1..]).await?;
            }
            Err(_) => {
                // send keepalive
                stream.write_all(&[0, 0, 0]).await?;
            }
        }

        deadline = Instant::now()
            + Duration::from_millis(
                rand::thread_rng().gen_range(900 * KEEPALIVE_INTERVAL..=1100 * KEEPALIVE_INTERVAL),
            );
    }
}

pub fn tcp_rtt(raw_fd: RawFd) -> Result<u16, Error> {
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

    if res == 0 && usize::try_from(len).unwrap() >= mem::size_of::<libc::tcp_info>() {
        Ok(info
            .tcpi_min_rtt
            .div_ceil(1000)
            .try_into()
            .unwrap_or(u16::MAX))
    } else {
        Err(Error::last_os_error())
    }
}

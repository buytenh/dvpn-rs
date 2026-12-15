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
    net::Ipv6Addr,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use rand::Rng;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::watch,
    time::{Instant, timeout_at},
};
use tokio_tun::Tun;
use tracing::{debug, trace, warn};

use crate::{
    Tbf,
    rib::IngressFilter,
    split_local,
    tconn::key_update::{KeyUpdate, TLS13_TX_RECORD_HARD_LIMIT, TLS13_TX_RECORD_SOFT_LIMIT},
};

const IPV6_ETHERTYPE: u16 = 0x86DD;
const KEEPALIVE_INTERVAL: u64 = 15;
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

const MAX_PACKET_SIZE: usize = 1500;

pub async fn bridge_tun_v2(
    stream: impl AsyncRead + AsyncWrite + KeyUpdate + Unpin,
    tun: &Tun,
    ingress_filter_rx: watch::Receiver<Arc<IngressFilter>>,
) -> Result<(), Error> {
    let (rx_stream, tx_stream) = split_local(stream);

    tokio::select! {
        ret = tconn_to_tun(rx_stream, tun, ingress_filter_rx) => { ret },
        ret = tun_to_tconn(tx_stream, tun) => { ret },
    }
}

async fn tconn_to_tun(
    mut stream: impl AsyncRead + Unpin,
    tun: &Tun,
    ingress_filter_rx: watch::Receiver<Arc<IngressFilter>>,
) -> Result<(), Error> {
    let mut prefix = [0; 2];
    let mut buf = [0; 4 + MAX_PACKET_SIZE];

    let mut ingress_filter = ingress_filter_rx.borrow().clone();
    let mut ingress_filter_fails: u64 = 0;
    let mut ingress_filter_fails_tbf = Tbf::new(1, 5, Instant::now());

    loop {
        let deadline = Instant::now() + KEEPALIVE_TIMEOUT;

        timeout_at(deadline, stream.read_exact(&mut prefix))
            .await
            .unwrap_or_else(|_| Err(Error::new(ErrorKind::TimedOut, "Packet read timeout")))?;

        let len: usize = u16::from_be_bytes(prefix[0..2].try_into().unwrap()).into();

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

            if let Ok(has_changed) = ingress_filter_rx.has_changed()
                && has_changed
            {
                ingress_filter = ingress_filter_rx.borrow().clone();
            }

            let src = Ipv6Addr::from(TryInto::<[u8; 16]>::try_into(&buf[12..28]).unwrap());
            let dst = Ipv6Addr::from(TryInto::<[u8; 16]>::try_into(&buf[28..44]).unwrap());

            let ingress_check_ok = ingress_filter.ingress_check(&src, &dst);

            if ingress_check_ok {
                trace!(itf = tun.name(), len, "forwarding packet from tconn to tun");

                buf[0..2].copy_from_slice(&u16::to_ne_bytes(0)); // flags
                buf[2..4].copy_from_slice(&u16::to_be_bytes(IPV6_ETHERTYPE)); // proto

                tun.send(&buf[..4 + len]).await?;
            }

            if (!ingress_check_ok || ingress_filter_fails != 0)
                && ingress_filter_fails_tbf
                    .try_consume_token(Instant::now)
                    .is_ok()
            {
                if ingress_filter_fails != 0 {
                    warn!(
                        itf = tun.name(),
                        num = ingress_filter_fails,
                        "ingress check failures suppressed"
                    );

                    ingress_filter_fails = 0;
                }

                if !ingress_check_ok {
                    // TODO: add more debug info
                    warn!(itf = tun.name(), ?src, ?dst, "packet failed ingress check");
                }
            } else if !ingress_check_ok {
                ingress_filter_fails += 1;
            }
        } else {
            trace!(itf = tun.name(), "received keepalive from tconn");
        }
    }
}

const MAX_TLS_RECORD_SIZE: usize = 16384;

async fn tun_to_tconn(
    mut stream: impl AsyncWrite + KeyUpdate + Unpin,
    tun: &Tun,
) -> Result<(), Error> {
    let mut records_sent: u32 = 0;

    let mut buf = [0; 2 + MAX_TLS_RECORD_SIZE];

    let mut deadline = Instant::now();

    loop {
        // Required re-keying after sending a certain number of records,
        // as per RFC 8446 section 5.5.
        if records_sent >= TLS13_TX_RECORD_HARD_LIMIT {
            return Err(Error::other(format!(
                "Maximum transmit record count ({}) reached",
                TLS13_TX_RECORD_HARD_LIMIT
            )));
        } else if records_sent == TLS13_TX_RECORD_SOFT_LIMIT {
            debug!(
                itf = tun.name(),
                records_sent, TLS13_TX_RECORD_SOFT_LIMIT, "scheduling key update"
            );

            Pin::new(&mut stream).schedule_key_update()?;

            if !stream.key_update_pending() {
                return Err(Error::other("Failed to schedule key update"));
            }
        }

        let mut offset: usize = 0;

        loop {
            let read_into = offset.saturating_sub(2);
            let buf = &mut buf[read_into..];

            if buf.len() < 4 + MAX_PACKET_SIZE {
                break;
            }

            // Save two trailing bytes of previous packet
            let buf0 = buf[0];
            let buf1 = buf[1];

            let ret = if offset == 0 {
                timeout_at(deadline, tun.recv(buf))
                    .await
                    .unwrap_or(Err(Error::from(ErrorKind::WouldBlock)))
            } else {
                tun.try_recv(buf)
            }
            .map(|pkt| pkt.len());

            let flags = u16::from_ne_bytes(buf[0..2].try_into().unwrap());
            let proto = u16::from_be_bytes(buf[2..4].try_into().unwrap());

            // Restore two trailing bytes of previous packet
            buf[0] = buf0;
            buf[1] = buf1;

            match ret {
                Ok(n) => {
                    if n < 4 {
                        warn!(
                            itf = tun.name(),
                            len = buf.len(),
                            "received undersized packet from tun interface"
                        );
                        continue;
                    }

                    if flags != 0 || proto != IPV6_ETHERTYPE {
                        warn!(
                            itf = tun.name(),
                            flags = format_args!("{:#06x}", flags),
                            proto = format_args!("{:#06x}", proto),
                            "received packet from tun interface with invalid flags or protocol",
                        );
                        continue;
                    }

                    let Ok(len) = u16::try_from(n - 4) else {
                        warn!(
                            itf = tun.name(),
                            n, "unable to map received tun packet length to u16",
                        );
                        continue;
                    };

                    trace!(
                        itf = tun.name(),
                        read_into, offset, len, "forwarding packet from tun to tconn"
                    );

                    buf[2..4].copy_from_slice(&len.to_be_bytes());

                    offset = read_into + n;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if offset == 0 {
                        trace!(itf = tun.name(), "sending tconn keepalive");

                        buf[2..4].copy_from_slice(&[0, 0]);

                        offset = 4;
                    }

                    break;
                }
                Err(err) => {
                    return Err(err);
                }
            }
        }

        stream.write_all(&buf[2..offset]).await?;

        if records_sent >= TLS13_TX_RECORD_SOFT_LIMIT && !stream.key_update_pending() {
            debug!(itf = tun.name(), records_sent, "key update completed");

            records_sent = 0;
        }

        records_sent += 1;

        deadline = Instant::now()
            + Duration::from_millis(
                rand::thread_rng().gen_range(900 * KEEPALIVE_INTERVAL..=1100 * KEEPALIVE_INTERVAL),
            );
    }
}

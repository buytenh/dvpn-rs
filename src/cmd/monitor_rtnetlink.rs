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

use dvpn::rtnetlink_monitor;
use tokio::sync::watch;

pub async fn monitor_rtnetlink() -> ! {
    let (default_subnet_info_tx, mut default_subnet_info_rx) = watch::channel(None);

    let (ipv6_forwarding_tx, mut ipv6_forwarding_rx) = watch::channel(false);

    let rtnetlink_monitor = rtnetlink_monitor(default_subnet_info_tx, ipv6_forwarding_tx);

    let default_subnet_info_watcher = async {
        while default_subnet_info_rx.changed().await.is_ok() {
            println!(
                "default subnet info: {:02x?}",
                *default_subnet_info_rx.borrow_and_update()
            );
        }
    };

    let ipv6_forwarding_watcher = async {
        while ipv6_forwarding_rx.changed().await.is_ok() {
            println!(
                "IPv6 forwarding: {}",
                *ipv6_forwarding_rx.borrow_and_update()
            );
        }
    };

    tokio::select! {
        _ = rtnetlink_monitor => panic!(),
        _ = default_subnet_info_watcher => panic!(),
        _ = ipv6_forwarding_watcher => panic!(),
    }
}

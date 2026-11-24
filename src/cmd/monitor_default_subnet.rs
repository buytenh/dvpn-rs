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

use dvpn::default_subnet_info_monitor;
use tokio::sync::watch;

pub async fn monitor_default_subnet() -> ! {
    let (tx, mut rx) = watch::channel(None);

    let default_subnet_info_monitor = default_subnet_info_monitor(tx);

    let watcher = async {
        while rx.changed().await.is_ok() {
            println!("{:02x?}", *rx.borrow_and_update());
        }
    };

    tokio::select! {
        _ = default_subnet_info_monitor => panic!(),
        _ = watcher => panic!(),
    }
}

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

use std::{cell::Cell, cmp::Ordering, io::Error, sync::Arc};

use dvpn::{
    Config, NODE_ID_LEN, NodeId, dgp,
    lsa::{
        AttrData, AttrKey, AttrValue, Lsa, Valid,
        attr::{
            ATTR_TYPE_ADV_PATH, ATTR_TYPE_NODE_NAME, ATTR_TYPE_PEER, ATTR_TYPE_PUBKEY,
            ATTR_TYPE_SIGNATURE, ATTR_TYPE_VERSION, PEER_ATTR_TYPE_FLAGS, PEER_ATTR_TYPE_METRIC,
        },
        valid::Remote,
    },
    rib::{LsaCollection, LsaSet},
};
use time::{OffsetDateTime, format_description};
use tokio::signal;

pub async fn dbmon(config: Option<&str>) -> Result<(), Error> {
    let config = Config::parse(config);

    let shutdown = Cell::new(false);

    let mut lsas: LsaSet<Remote> = LsaSet::new();

    let format = format_description::parse_borrowed::<3>(
        "[weekday repr:short] [month repr:short] [day] [hour]:[minute]:[second] [year] [offset_hour sign:mandatory]:[offset_minute]",
    ).unwrap();

    let mut last_update_time = None;

    let dgp_monitor = dgp::connect_monitor(&config.local_id, |updates| {
        if !shutdown.get() && !updates.is_empty() {
            let now = OffsetDateTime::now_local().unwrap();

            if last_update_time != Some(now.unix_timestamp()) {
                println!("===== {} =====", now.format(&format).unwrap());

                last_update_time = Some(now.unix_timestamp());
            }

            for update in &updates {
                if update.new_lsa.is_none() {
                    lsa_del(&lsas, update.old_lsa.as_ref().unwrap());
                }
            }

            lsas.update_adj_rib(&updates);

            for update in &updates {
                if update.old_lsa.is_none() {
                    lsa_add(&lsas, update.new_lsa.as_ref().unwrap());
                } else if update.new_lsa.is_some() {
                    lsa_mod(
                        &lsas,
                        update.old_lsa.as_ref().unwrap(),
                        update.new_lsa.as_ref().unwrap(),
                    );
                }
            }

            println!();
        }
    });

    let ctrl_c_monitor = async {
        signal::ctrl_c().await.unwrap();

        eprintln!("SIGINT received, shutting down");
        shutdown.set(true);
    };

    tokio::select! {
        _ = dgp_monitor => { },
        _ = ctrl_c_monitor => { },
    }

    Ok(())
}

fn lsa_add<T>(lsa_collection: &impl LsaCollection, lsa: &Arc<Lsa<Valid<T>>>) {
    println!(
        "lsa add: [{:#}]",
        lsa_name_with_fingerprint(lsa_collection, lsa.id()),
    );

    for (key, value) in &lsa.root.attr_set {
        attr_add(lsa_collection, key, value);
    }

    println!();
}

fn lsa_mod<T>(
    lsa_collection: &impl LsaCollection,
    old_lsa: &Arc<Lsa<Valid<T>>>,
    new_lsa: &Arc<Lsa<Valid<T>>>,
) {
    println!(
        "lsa mod: [{:#}]",
        lsa_name_with_fingerprint(lsa_collection, old_lsa.id()),
    );

    let mut old_attrs = old_lsa.root.attr_set.iter();
    let mut new_attrs = new_lsa.root.attr_set.iter();

    let mut old_attr = old_attrs.next();
    let mut new_attr = new_attrs.next();

    while let Some((old_key, old_value)) = old_attr
        && let Some((new_key, new_value)) = new_attr
    {
        match old_key.cmp(&new_key) {
            Ordering::Less => {
                attr_del(lsa_collection, old_key, old_value);
                old_attr = old_attrs.next();
            }
            Ordering::Equal => {
                if old_value != new_value {
                    attr_mod(lsa_collection, old_key, old_value, new_value);
                }
                old_attr = old_attrs.next();
                new_attr = new_attrs.next();
            }
            Ordering::Greater => {
                attr_add(lsa_collection, new_key, new_value);
                new_attr = new_attrs.next();
            }
        }
    }

    while let Some((old_key, old_value)) = old_attr {
        attr_del(lsa_collection, old_key, old_value);
        old_attr = old_attrs.next();
    }

    while let Some((new_key, new_value)) = new_attr {
        attr_add(lsa_collection, new_key, new_value);
        new_attr = new_attrs.next();
    }

    println!();
}

fn lsa_del<T>(lsa_collection: &impl LsaCollection, lsa: &Arc<Lsa<Valid<T>>>) {
    println!(
        "lsa del: [{:#}]",
        lsa_name_with_fingerprint(lsa_collection, lsa.id()),
    );

    for (key, value) in &lsa.root.attr_set {
        attr_del(lsa_collection, key, value);
    }

    println!();
}

fn lsa_name_with_fingerprint(lsa_collection: &impl LsaCollection, node_id: &NodeId) -> String {
    if let Some(lsa) = lsa_collection.best_lsa(node_id)
        && let Some(node_name) = lsa.node_name()
    {
        format!("{}({:#})", node_name, node_id)
    } else {
        format!("{:#}", node_id)
    }
}

fn attr_add(lsa_collection: &impl LsaCollection, key: &AttrKey, value: &AttrValue) {
    println!(
        "attr add: {} = [{}]",
        format_key(lsa_collection, key, value),
        format_value(lsa_collection, key, value)
    );
}

fn attr_mod(
    lsa_collection: &impl LsaCollection,
    key: &AttrKey,
    old_value: &AttrValue,
    new_value: &AttrValue,
) {
    let old_key = format_key(lsa_collection, key, old_value);
    let old_value = format_value(lsa_collection, key, old_value);

    let new_key = format_key(lsa_collection, key, new_value);
    let new_value = format_value(lsa_collection, key, new_value);

    if old_key == new_key {
        println!("attr mod: {} = [{}] -> [{}]", old_key, old_value, new_value);
    } else {
        println!(
            "attr mod: {} = [{}] -> {} = [{}]",
            old_key, old_value, new_key, new_value
        );
    }
}

fn attr_del(lsa_collection: &impl LsaCollection, key: &AttrKey, value: &AttrValue) {
    println!(
        "attr del: {} = [{}]",
        format_key(lsa_collection, key, value),
        format_value(lsa_collection, key, value)
    );
}

fn format_key(lsa_collection: &impl LsaCollection, key: &AttrKey, value: &AttrValue) -> String {
    if key.attr_type == ATTR_TYPE_ADV_PATH && key.key.is_none() {
        format!("ADV_PATH")
    } else if key.attr_type == ATTR_TYPE_PEER
        && let Some(key) = key.key.as_deref()
        && key.len() == NODE_ID_LEN
    {
        format!(
            "PEER{}({})",
            value_signed(value),
            lsa_collection.lsa_name_base32(<&NodeId>::from(
                TryInto::<&[u8; NODE_ID_LEN]>::try_into(&key[..]).unwrap()
            ))
        )
    } else if key.attr_type == ATTR_TYPE_NODE_NAME && key.key.is_none() {
        format!("NODE_NAME{}", value_signed(value))
    } else if key.attr_type == ATTR_TYPE_VERSION && key.key.is_none() {
        format!("VERSION{}", value_signed(value))
    } else if key.attr_type == ATTR_TYPE_PUBKEY && key.key.is_none() {
        format!("PUBKEY{}", value_signed(value))
    } else if key.attr_type == ATTR_TYPE_SIGNATURE && key.key.is_none() {
        format!("SIGNATURE{}", value_signed(value))
    } else {
        format!("{:?}", key)
    }
}

fn format_value(lsa_collection: &impl LsaCollection, key: &AttrKey, value: &AttrValue) -> String {
    if key.attr_type == ATTR_TYPE_ADV_PATH
        && key.key.is_none()
        && let AttrData::Value(val) = &value.data
        && let Some(val) = NodeId::slice_from_bytes(val)
    {
        val.into_iter()
            .map(|node_id| lsa_collection.lsa_name_base32(node_id))
            .collect::<Vec<String>>()
            .join(" ")
    } else if key.attr_type == ATTR_TYPE_PEER
        && let Some(key) = key.key.as_deref()
        && key.len() == NODE_ID_LEN
        && let AttrData::Set(set) = &value.data
    {
        set.attr_set
            .iter()
            .map(|(key, value)| {
                if key.attr_type == PEER_ATTR_TYPE_METRIC
                    && key.key.is_none()
                    && let AttrData::Value(val) = &value.data
                    && val.len() == size_of::<u16>()
                {
                    format!(
                        "metric{}={}",
                        value_signed(value),
                        u16::from_be_bytes(val[..].try_into().unwrap())
                    )
                } else if key.attr_type == PEER_ATTR_TYPE_FLAGS
                    && key.key.is_none()
                    && let AttrData::Value(val) = &value.data
                    && val.len() == size_of::<u8>()
                {
                    let flags = val[0];

                    format!(
                        "metric{}={}",
                        value_signed(value),
                        match flags {
                            0 => format!("epeer"),
                            1 => format!("customer"),
                            2 => format!("transit"),
                            3 => format!("ipeer"),
                            _ => format!("{:#04x}", flags),
                        },
                    )
                } else {
                    format!("{:?}", value)
                }
            })
            .collect::<Vec<String>>()
            .join(" ")
    } else if key.attr_type == ATTR_TYPE_NODE_NAME
        && key.key.is_none()
        && let AttrData::Value(val) = &value.data
    {
        String::from_utf8_lossy(val).into_owned()
    } else if key.attr_type == ATTR_TYPE_VERSION
        && key.key.is_none()
        && let AttrData::Value(val) = &value.data
        && val.len() == size_of::<u64>()
    {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            val[0], val[1], val[2], val[3], val[4], val[5], val[6], val[7]
        )
    } else if key.attr_type == ATTR_TYPE_PUBKEY
        && key.key.is_none()
        && let AttrData::Value(_) = &value.data
    {
        format!("<pubkey>")
    } else if key.attr_type == ATTR_TYPE_SIGNATURE
        && key.key.is_none()
        && let AttrData::Value(_) = &value.data
    {
        format!("<signature>")
    } else {
        format!("{:?}", value)
    }
}

fn value_signed(value: &AttrValue) -> &str {
    if value.is_signed { "(signed)" } else { "" }
}

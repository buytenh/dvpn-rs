/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2024 Lennert Buytenhek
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

use std::borrow::Cow;

use crate::lsa::Lsa;

#[derive(Debug)]
pub struct Invalid {
    serialised_length: usize,
    first_validation_error: Cow<'static, str>,
}

impl Invalid {
    pub fn new(serialised_length: usize, first_validation_error: Cow<'static, str>) -> Self {
        Invalid {
            serialised_length,
            first_validation_error,
        }
    }
}

impl Lsa<Invalid> {
    pub fn serialised_length(&self) -> usize {
        self.state.serialised_length
    }

    pub fn first_validation_error(&self) -> &str {
        &self.state.first_validation_error
    }
}

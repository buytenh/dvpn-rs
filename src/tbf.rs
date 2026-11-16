/*
 * dvpn, a multipoint vpn implementation
 * Copyright (C) 2023, 2026 Lennert Buytenhek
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
    ops::{Add, AddAssign, Sub},
    time::Duration,
};

pub struct Tbf<T> {
    refill_interval: Duration,
    burst: u32,

    tokens_consumed: u32,
    next_refill: T,
    full_refill: T,
}

impl<T> Tbf<T>
where
    T: Add<Duration, Output = T>
        + AddAssign<Duration>
        + Clone
        + Copy
        + PartialOrd
        + Sub<Duration, Output = T>,
{
    pub fn new(rate: u32, burst: u32, now: T) -> Tbf<T> {
        let refill_interval = Duration::from_nanos((1_000_000_000 / rate).into());

        // TODO: Protect against underflow
        let long_ago = now - burst * refill_interval;

        Tbf {
            refill_interval,
            burst,

            // Trigger full refill on the next consume
            tokens_consumed: burst,
            next_refill: long_ago,
            full_refill: long_ago,
        }
    }

    pub fn try_consume_token<F>(&mut self, fetch_now: F) -> Result<(), T>
    where
        F: Fn() -> T,
    {
        if self.tokens_consumed < self.burst {
            // Still tokens available
            self.tokens_consumed += 1;
            self.full_refill += self.refill_interval;

            return Ok(());
        }

        let now = fetch_now();

        if now >= self.full_refill {
            // All tokens replenished since the last call
            self.tokens_consumed = 1;
            self.next_refill = now + self.refill_interval;
            self.full_refill = now + self.refill_interval;

            Ok(())
        } else if now >= self.next_refill {
            // At least one token replenished since the last call
            self.next_refill += self.refill_interval;
            self.full_refill += self.refill_interval;

            Ok(())
        } else {
            // No tokens available, tell the caller to wait
            Err(self.next_refill)
        }
    }
}

impl Tbf<std::time::Instant> {
    pub fn consume_token(&mut self) {
        use std::{thread::sleep_until, time::Instant};

        while let Err(refill_moment) = self.try_consume_token(Instant::now) {
            sleep_until(refill_moment);
        }
    }
}

impl Tbf<tokio::time::Instant> {
    pub async fn consume_token(&mut self) {
        use tokio::time::{Instant, sleep_until};

        while let Err(refill_moment) = self.try_consume_token(Instant::now) {
            sleep_until(refill_moment).await;
        }
    }
}

#[cfg(test)]
mod test {
    use std::time::{Duration, Instant};

    use super::Tbf;

    const RATE: u32 = 10;
    const BURST: u32 = 10;
    const REFILL_INTERVAL: Duration = Duration::from_nanos((1_000_000_000u32 / RATE) as u64);

    #[test]
    fn test_burst_exhaust() {
        let now = Instant::now();

        let mut tbf = Tbf::new(RATE, BURST, now);

        for i in 1..=BURST {
            assert_eq!(tbf.try_consume_token(|| now), Ok(()));

            assert_eq!(tbf.tokens_consumed, i);
            assert_eq!(tbf.next_refill, now + REFILL_INTERVAL);
            assert_eq!(tbf.full_refill, now + i * REFILL_INTERVAL);
        }

        assert_eq!(tbf.try_consume_token(|| now), Err(now + REFILL_INTERVAL));
    }

    #[test]
    fn test_consume_reserve() {
        let mut now = Instant::now();

        let mut tbf = Tbf::new(RATE, BURST, now);

        assert_eq!(tbf.try_consume_token(|| now), Ok(()));

        now += REFILL_INTERVAL;

        assert_eq!(tbf.try_consume_token(|| now), Ok(()));

        assert_eq!(tbf.tokens_consumed, 2);
        assert_eq!(tbf.next_refill, now);
        assert_eq!(tbf.full_refill, now + REFILL_INTERVAL);
    }

    #[test]
    fn test_partial_refill() {
        let mut now = Instant::now();

        let mut tbf = Tbf::new(RATE, BURST, now);

        for _ in 1..=BURST {
            assert_eq!(tbf.try_consume_token(|| now), Ok(()));
        }

        now += REFILL_INTERVAL;

        assert_eq!(tbf.try_consume_token(|| now), Ok(()));

        assert_eq!(tbf.tokens_consumed, BURST);
        assert_eq!(tbf.next_refill, now + REFILL_INTERVAL);
        assert_eq!(tbf.full_refill, now + BURST * REFILL_INTERVAL);
    }

    #[test]
    fn test_full_refill() {
        let mut now = Instant::now();

        let mut tbf = Tbf::new(RATE, BURST, now);

        for _ in 1..=BURST {
            assert_eq!(tbf.try_consume_token(|| now), Ok(()));
        }

        now += BURST * REFILL_INTERVAL;

        assert_eq!(tbf.try_consume_token(|| now), Ok(()));

        assert_eq!(tbf.tokens_consumed, 1);
        assert_eq!(tbf.next_refill, now + REFILL_INTERVAL);
        assert_eq!(tbf.full_refill, now + REFILL_INTERVAL);
    }
}

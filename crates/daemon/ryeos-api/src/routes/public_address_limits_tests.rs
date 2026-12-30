use super::*;

fn ip(last: u8) -> IpAddr {
    IpAddr::from([10, 0, 0, last])
}

#[test]
fn a_burst_up_to_capacity_then_refused_with_a_wait() {
    let limiter = AddressLimiter::new(3, 1_000, 10);
    let t0 = Instant::now();
    for _ in 0..3 {
        limiter.take(ip(1), t0).unwrap();
    }
    assert_eq!(
        limiter.take(ip(1), t0),
        Err(AddressRefusal::Drained {
            retry_after: Duration::from_millis(1_000)
        })
    );
    // One refill period later one request is back, and only one.
    let t1 = t0 + Duration::from_millis(1_000);
    limiter.take(ip(1), t1).unwrap();
    assert!(limiter.take(ip(1), t1).is_err());
    // Another address has its own bucket.
    limiter.take(ip(2), t0).unwrap();
}

#[test]
fn the_wait_names_the_time_to_the_next_request() {
    let limiter = AddressLimiter::new(1, 1_000, 10);
    let t0 = Instant::now();
    limiter.take(ip(1), t0).unwrap();
    let t1 = t0 + Duration::from_millis(400);
    assert_eq!(
        limiter.take(ip(1), t1),
        Err(AddressRefusal::Drained {
            retry_after: Duration::from_millis(600)
        })
    );
}

#[test]
fn a_flood_of_addresses_stays_under_the_cap_and_a_limited_address_stays_limited() {
    let cap = 50u32;
    let limiter = AddressLimiter::new(1, 1_000, cap);
    let t0 = Instant::now();
    // The first address spends its burst and is limited.
    limiter.take(ip(1), t0).unwrap();
    assert!(limiter.take(ip(1), t0).is_err());
    // A flood of other addresses, each spending its one request.
    let mut refused_full = 0;
    for n in 0..5_000u32 {
        let address = IpAddr::from([172, 16, (n >> 8) as u8, n as u8]);
        match limiter.take(address, t0) {
            Ok(()) => {}
            Err(AddressRefusal::TableFull) => refused_full += 1,
            Err(other) => panic!("{other:?}"),
        }
        assert!(limiter.tracked() <= cap as usize, "memory stays bounded");
    }
    assert!(refused_full > 0, "a full table of drained buckets refuses");
    // The limited address was never dropped to make room.
    assert!(limiter.take(ip(1), t0).is_err());
    assert!(matches!(
        limiter.take(ip(1), t0),
        Err(AddressRefusal::Drained { .. })
    ));
}

#[test]
fn full_buckets_are_dropped_to_make_room() {
    let limiter = AddressLimiter::new(2, 1_000, 2);
    let t0 = Instant::now();
    limiter.take(ip(1), t0).unwrap();
    limiter.take(ip(2), t0).unwrap();
    assert_eq!(limiter.take(ip(3), t0), Err(AddressRefusal::TableFull));
    // Both buckets have refilled to capacity: a new address fits.
    let later = t0 + Duration::from_millis(1_000);
    limiter.take(ip(3), later).unwrap();
    assert!(limiter.tracked() <= 2);
}

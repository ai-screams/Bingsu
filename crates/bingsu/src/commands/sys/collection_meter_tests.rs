use super::*;

// 이것을 실패시키는 것: 16ms 작업 경계나 20ms checkpoint 경계를 넘겨 허용하는 것.
#[test]
fn elapsed_time_reserves_checkpoint_and_enforces_cap() {
    let mut meter = MeterState {
        started: None,
        max_ops: 4_096,
        max_ns: 20_000_000,
        used: 0,
        checkpoint: false,
        stop: None,
        clock: None,
    };
    // Inject elapsed time instead of sleeping: scheduling cannot change
    // which side of either exact deadline this assertion exercises.
    meter.charge(1, Some(15_999_999)).unwrap();
    assert_eq!(
        meter.charge(1, Some(16_000_000)).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(meter.used, 1);
    meter.checkpoint = true;
    meter.charge(1, Some(19_999_999)).unwrap();
    assert_eq!(
        meter.charge(1, Some(20_000_000)).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(meter.used, 2);
    // 이것을 실패시키는 것: 마감 뒤 checkpoint 진입 검사를 생략하는 것.
    let meter = CollectionMeter::fixture_clock(4_096, 20_000_000, || 20_000_000);
    assert_eq!(
        meter.checkpoint().unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(meter.used(), 0);
}

// 이것을 실패시키는 것: 기능 fixture에서 연산 한도나 checkpoint 예약까지 없애는 것.
#[test]
fn operation_only_fixture_keeps_checkpoint_reserve() {
    let meter = CollectionMeter::fixture_operations(4_096);
    collection_ops(3_584).unwrap();
    assert_eq!(
        collection_ops(1).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(meter.used(), 3_584);
    meter.checkpoint().unwrap();
    collection_ops(512).unwrap();
    assert_eq!(
        collection_ops(1).unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    assert_eq!(meter.used(), 4_096);
    drop(meter);
    collection_ops(u32::MAX).unwrap();
}

use super::*;

/// Which of `HELD_SIGNALS` this thread blocks now.
fn blocked() -> Vec<bool> {
    // SAFETY: all-zero storage; pthread_sigmask fills it.
    let mut now: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: a null new set only reads this thread's mask.
    let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut now) };
    assert_eq!(rc, 0);
    HELD_SIGNALS
        .iter()
        // SAFETY: `now` is initialized and each is a valid signal.
        .map(|&s| unsafe { libc::sigismember(&now, s) } == 1)
        .collect()
}

// 이것을 실패시키는 것: 셋 가운데 하나(INT, TERM, HUP)를 막지 않는 것, 끝난 뒤 원래 마스크로 돌려놓지 않는 것,
// 막아 둔 신호가 기다리는지 셋 가운데 하나라도 보지 못하는 것.
#[test]
fn the_three_end_signals_wait_while_held() {
    std::thread::spawn(|| {
        // SAFETY: all-zero storage, emptied below.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        // SAFETY: `set` is writable.
        unsafe { libc::sigemptyset(&mut set) };
        for sig in HELD_SIGNALS {
            // SAFETY: `set` is initialized and `sig` is a valid signal.
            unsafe { libc::sigaddset(&mut set, sig) };
        }
        // SAFETY: `set` is initialized; only this thread's mask changes.
        let rc = unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut()) };
        assert_eq!(rc, 0);
        assert_eq!(blocked(), [false; 3]);
        let held = hold_signals().unwrap();
        assert_eq!(blocked(), [true; 3]);
        // A held signal waits; taking it here keeps it from ending the
        // test once the mask goes back.
        for sig in HELD_SIGNALS {
            assert!(!held_pending());
            // SAFETY: pthread_self has no preconditions.
            let me = unsafe { libc::pthread_self() };
            // SAFETY: a valid signal to this very thread, which holds it.
            assert_eq!(unsafe { libc::pthread_kill(me, sig) }, 0);
            assert!(held_pending(), "{sig}");
            // SAFETY: all-zero storage, emptied below.
            let mut one: libc::sigset_t = unsafe { std::mem::zeroed() };
            // SAFETY: `one` is writable.
            unsafe { libc::sigemptyset(&mut one) };
            // SAFETY: `one` is initialized and `sig` is valid.
            unsafe { libc::sigaddset(&mut one, sig) };
            let mut got = 0;
            // SAFETY: `one` holds a pending, blocked signal: no wait.
            assert_eq!(unsafe { libc::sigwait(&one, &mut got) }, 0);
            assert_eq!(got, sig);
        }
        assert!(!held_pending());
        drop(held);
        assert_eq!(blocked(), [false; 3]);
    })
    .join()
    .unwrap();
    assert_eq!(HELD_SIGNALS, [libc::SIGINT, libc::SIGTERM, libc::SIGHUP]);
}

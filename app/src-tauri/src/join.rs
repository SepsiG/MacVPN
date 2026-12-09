//! Joining a worker thread at quit without waiting for it forever.

use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Joins `handle`, waiting at most `wait` (blocking on a channel, no polling). `true`: the thread ended in time.
/// One that is still running is left to end on its own (the quit goes on without it).
pub fn join_within(handle: JoinHandle<()>, wait: Duration) -> bool {
    if handle.is_finished() {
        let _ = handle.join();
        return true;
    }
    let (done, finished) = mpsc::channel();
    let joiner = thread::Builder::new().name("macvpn-quit-join".into()).spawn(move || {
        let _ = handle.join();
        let _ = done.send(());
    });
    joiner.is_ok() && finished.recv_timeout(wait).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn a_thread_that_ends_is_joined_at_once() {
        let (go, wait) = mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let _ = wait.recv();
        });
        let started = Instant::now();
        go.send(()).unwrap();
        assert!(join_within(handle, Duration::from_secs(5)));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_thread_that_keeps_running_is_left_after_the_wait() {
        let (stop, wait) = mpsc::channel::<()>();
        let handle = thread::spawn(move || {
            let _ = wait.recv();
        });
        let started = Instant::now();
        assert!(!join_within(handle, Duration::from_millis(50)));
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(stop);
    }
}

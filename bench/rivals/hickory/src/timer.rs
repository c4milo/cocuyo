//! The wait until a lookup is due. On Linux it is a timerfd that Tokio's reactor polls, exact to
//! the microsecond. Tokio's own timer counts whole milliseconds. Only Linux's numbers are
//! published, and elsewhere the wait is Tokio's timer.

use std::time::Instant;

#[cfg(target_os = "linux")]
pub struct Timer {
    fd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>,
}

#[cfg(target_os = "linux")]
impl Timer {
    pub fn new() -> Timer {
        use std::os::fd::FromRawFd;
        let fd = unsafe {
            libc::timerfd_create(
                libc::CLOCK_MONOTONIC,
                libc::TFD_NONBLOCK | libc::TFD_CLOEXEC,
            )
        };
        assert!(
            fd >= 0,
            "timerfd_create: {}",
            std::io::Error::last_os_error()
        );
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        Timer {
            fd: tokio::io::unix::AsyncFd::new(owned).expect("Tokio's reactor polls the timerfd"),
        }
    }

    /// Returns once `due` has passed. The task waits in the reactor, and the worker runs the
    /// other tasks meanwhile.
    pub async fn wait_until(&self, due: Instant) {
        use std::os::fd::AsRawFd;
        let wait = due.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return;
        }
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let value = libc::timespec {
            tv_sec: wait.as_secs() as libc::time_t,
            tv_nsec: wait.subsec_nanos() as libc::c_long,
        };
        let spec = libc::itimerspec {
            it_interval: zero,
            it_value: value,
        };
        let status =
            unsafe { libc::timerfd_settime(self.fd.as_raw_fd(), 0, &spec, std::ptr::null_mut()) };
        assert_eq!(
            status,
            0,
            "timerfd_settime: {}",
            std::io::Error::last_os_error()
        );
        // Each pass reads the timer once it is readable, or finds it not yet fired and waits again.
        loop {
            let mut guard = self
                .fd
                .readable()
                .await
                .expect("the reactor polls the timerfd");
            let read = guard.try_io(|fd| {
                let mut expirations = [0u8; 8];
                let got = unsafe {
                    libc::read(
                        fd.as_raw_fd(),
                        expirations.as_mut_ptr().cast(),
                        expirations.len(),
                    )
                };
                if got < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            match read {
                Ok(result) => return result.expect("a read of a fired timerfd"),
                Err(_not_yet) => continue,
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub struct Timer;

#[cfg(not(target_os = "linux"))]
impl Timer {
    pub fn new() -> Timer {
        Timer
    }

    pub async fn wait_until(&self, due: Instant) {
        tokio::time::sleep_until(due.into()).await;
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    #[test]
    fn a_wait_lasts_until_its_due_time() {
        let runtime = tokio::runtime::Runtime::new().expect("a Tokio runtime");
        runtime.block_on(async {
            let timer = super::Timer::new();
            for wait in [0, 200, 5_000] {
                let due = Instant::now() + Duration::from_micros(wait);
                timer.wait_until(due).await;
                assert!(
                    Instant::now() >= due,
                    "a wait of {wait} µs returned before it was due"
                );
            }
        });
    }
}

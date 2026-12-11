//! hickory-resolver's side of the rivals' comparison (bench/rivals/README.md): a `Resolver` on
//! Tokio's runtime, asked for the A record of distinct names, each when the schedule says it is
//! due, with at most `in_flight` out at once. The warm-up and the measured row each build their
//! own resolver, as the Zig clients build their own channel or engine for each.
//!
//!     hickory-client <port> <period_ns> <in_flight> <total> <warm_up> <responder_pid>
//!
//! On Linux it reads the CPU time of process `responder_pid` before and after the measured row; 0
//! names no process. It prints one line of JSON, which bench/rivals/run.py reads.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hickory_resolver::Resolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;

mod timer;

#[derive(Clone, Copy)]
struct Row {
    period_ns: u64,
    in_flight: usize,
    total: usize,
    prefix: &'static str,
}

struct Outcome {
    elapsed_ns: u64,
    failures: usize,
    latencies: Vec<u64>,
    late: Vec<u64>,
}

fn argument(args: &[String], index: usize) -> u64 {
    args[index]
        .parse()
        .expect("every argument is a whole number")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(
        args.len(),
        7,
        "hickory-client <port> <period_ns> <in_flight> <total> <warm_up> <responder_pid>"
    );
    let port = argument(&args, 1) as u16;
    let period_ns = argument(&args, 2);
    let in_flight = argument(&args, 3) as usize;
    let total = argument(&args, 4) as usize;
    let warm_up = argument(&args, 5) as usize;
    let responder = argument(&args, 6);
    assert!(in_flight >= 1 && total >= 1);

    // Linux lets a timer fire up to 50 µs late by default, which would add to each lookup's
    // lateness. The runtime's threads, made next, take the value from this one.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_TIMERSLACK, 1);
    }
    let runtime = Runtime::new().expect("a Tokio runtime");
    if warm_up > 0 {
        run(
            &runtime,
            port,
            &Row {
                period_ns: 0,
                in_flight,
                total: warm_up,
                prefix: "w",
            },
        );
    }
    let before = cpu_ns();
    let responder_before = responder_ns(responder);
    let outcome = run(
        &runtime,
        port,
        &Row {
            period_ns,
            in_flight,
            total,
            prefix: "h",
        },
    );
    let responder_after = responder_ns(responder);
    let after = cpu_ns();
    let used = Used {
        cpu_ns: after - before,
        rss_kib: peak_kib(),
        responder_ns: responder_after - responder_before,
    };
    report(&outcome, &used);
}

/// The resolver: one server, the responder on the loopback, over UDP alone. The hosts file is
/// never read, as c-ares and cocuyo read none in this comparison. Every other option is
/// hickory's default.
fn resolver(port: u16) -> Resolver<TokioRuntimeProvider> {
    let mut connection = ConnectionConfig::udp();
    connection.port = port;
    let server = NameServerConfig::new(IpAddr::V4(Ipv4Addr::LOCALHOST), true, vec![connection]);
    let config = ResolverConfig::from_parts(None, vec![], vec![server]);
    let mut builder = Resolver::builder_with_config(config, TokioRuntimeProvider::default());
    builder.options_mut().use_hosts_file = ResolveHosts::Never;
    builder.build().expect("a resolver")
}

/// Runs one row with a resolver of its own: lookup `index` is due `index` periods after the row
/// began, and its latency runs from then to its result. One task paces the row on the runtime's
/// own worker, as cocuyo's engine paces its row on its own loop: it waits for room, waits on a
/// timerfd until the lookup is due, and spawns the lookup. Tokio's timer counts whole
/// milliseconds, so a lookup due in 200 µs would start up to 1 ms late. Each lookup writes its
/// result by its index and the row keeps no handle to it, so a lookup's task is freed once it
/// ends, and the row's memory is hickory's.
fn run(runtime: &Runtime, port: u16, row: &Row) -> Outcome {
    let resolver = Arc::new(runtime.block_on(async { resolver(port) }));
    let latencies: Arc<Vec<AtomicU64>> =
        Arc::new((0..row.total).map(|_| AtomicU64::new(0)).collect());
    let failures = Arc::new(AtomicUsize::new(0));
    let row = *row;
    let shared = (latencies.clone(), failures.clone());
    let pacer = runtime.spawn(async move {
        let (latencies, failures) = shared;
        let room = Arc::new(Semaphore::new(row.in_flight));
        let timer = timer::Timer::new();
        let mut late = Vec::with_capacity(row.total);
        let begin = Instant::now();
        for index in 0..row.total {
            let permit = room
                .clone()
                .acquire_owned()
                .await
                .expect("the row never closes its room");
            let due = begin + Duration::from_nanos(row.period_ns * index as u64);
            timer.wait_until(due).await;
            late.push(Instant::now().saturating_duration_since(due).as_nanos() as u64);
            let (resolver, latencies, failures) =
                (resolver.clone(), latencies.clone(), failures.clone());
            let name = format!("{}{}.example.", row.prefix, index);
            // The handle is dropped here: the task runs to its end on its own.
            drop(tokio::spawn(async move {
                if resolver.ipv4_lookup(name).await.is_err() {
                    failures.fetch_add(1, Ordering::Relaxed);
                }
                latencies[index].store(due.elapsed().as_nanos() as u64, Ordering::Relaxed);
                drop(permit);
            }));
        }
        // Every lookup gives its room back when it ends.
        let all = u32::try_from(row.in_flight).expect("at most 128 in flight");
        drop(
            room.acquire_many(all)
                .await
                .expect("the row never closes its room"),
        );
        (late, begin.elapsed().as_nanos() as u64)
    });
    let (late, elapsed_ns) = runtime.block_on(pacer).expect("the pacing task ends");
    let latencies = latencies
        .iter()
        .map(|latency| latency.load(Ordering::Relaxed))
        .collect();
    Outcome {
        elapsed_ns,
        failures: failures.load(Ordering::Relaxed),
        latencies,
        late,
    }
}

/// The CPU time of every thread of the process, in nanoseconds.
fn cpu_ns() -> u64 {
    let mut value: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut value) }, 0);
    let ns = |time: libc::timeval| time.tv_sec as u64 * 1_000_000_000 + time.tv_usec as u64 * 1_000;
    ns(value.ru_utime) + ns(value.ru_stime)
}

/// The peak resident set of this program, in KiB. On Linux it is the `VmHWM` line of
/// `/proc/self/status`: `ru_maxrss` keeps the peak the process had before its `exec`, which is
/// the parent's. macOS counts `ru_maxrss` in bytes.
fn peak_kib() -> u64 {
    if cfg!(target_os = "linux") {
        return vm_hwm_kib(
            &std::fs::read_to_string("/proc/self/status").expect("/proc/self/status"),
        );
    }
    let mut value: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut value) }, 0);
    value.ru_maxrss as u64 / 1024
}

/// The CPU time of process `pid` so far, in nanoseconds: the first field of Linux's
/// `/proc/<pid>/schedstat`. It is 0 for `pid` 0, and on a system that is not Linux.
fn responder_ns(pid: u64) -> u64 {
    if !cfg!(target_os = "linux") || pid == 0 {
        return 0;
    }
    schedstat_ns(
        &std::fs::read_to_string(format!("/proc/{pid}/schedstat")).expect("a schedstat file"),
    )
}

fn schedstat_ns(text: &str) -> u64 {
    let (field, _) = text
        .split_once(' ')
        .expect("a schedstat file has three fields");
    field.parse().expect("a whole number of nanoseconds")
}

fn vm_hwm_kib(status: &str) -> u64 {
    let (_, rest) = status.split_once("\nVmHWM:").expect("a VmHWM line");
    rest.split_whitespace()
        .next()
        .expect("a value")
        .parse()
        .expect("a whole number of kB")
}

fn at_permille(sorted: &[u64], permille: usize) -> u64 {
    sorted[sorted.len() * permille / 1000]
}

/// What the process and the responder used over the measured row.
struct Used {
    cpu_ns: u64,
    rss_kib: u64,
    responder_ns: u64,
}

fn report(outcome: &Outcome, used: &Used) {
    let mut sorted = outcome.latencies.clone();
    sorted.sort_unstable();
    let mut late = outcome.late.clone();
    late.sort_unstable();
    println!(
        "{{\"lookups\": {}, \"elapsed_ns\": {}, \"failures\": {}, \"p50_ns\": {}, \"p99_ns\": {}, \"p999_ns\": {}, \"max_ns\": {}, \"late_p99_ns\": {}, \"cpu_ns\": {}, \"rss_kib\": {}, \"responder_ns\": {}, \"version\": \"{}\"}}",
        sorted.len(),
        outcome.elapsed_ns,
        outcome.failures,
        at_permille(&sorted, 500),
        at_permille(&sorted, 990),
        at_permille(&sorted, 999),
        sorted[sorted.len() - 1],
        at_permille(&late, 990),
        used.cpu_ns,
        used.rss_kib,
        used.responder_ns,
        env!("HICKORY_VERSION"),
    );
}

#[cfg(test)]
mod tests {
    #[test]
    fn vm_hwm_is_read_from_its_own_line() {
        let status = "Name:\thickory-client\nVmPeak:\t  901234 kB\nVmHWM:\t    4180 kB\nVmRSS:\t    4000 kB\n";
        assert_eq!(super::vm_hwm_kib(status), 4180);
    }

    #[test]
    fn the_responder_time_is_the_first_schedstat_field() {
        assert_eq!(super::schedstat_ns("123456789 4567 89\n"), 123456789);
        assert_eq!(super::responder_ns(0), 0);
    }
}

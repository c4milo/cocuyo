//! hickory-resolver's side of the rivals' comparison (bench/rivals/README.md): one `Resolver` on
//! Tokio's runtime, asked for the A record of distinct names, each when the schedule says it is
//! due, with at most `in_flight` out at once.
//!
//!     hickory-client <port> <period_ns> <in_flight> <total> <warm_up>
//!
//! It prints one line of JSON, which bench/rivals/run.py reads.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hickory_resolver::Resolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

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
}

fn argument(args: &[String], index: usize) -> u64 {
    args[index].parse().expect("every argument is a whole number")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 6, "hickory-client <port> <period_ns> <in_flight> <total> <warm_up>");
    let port = argument(&args, 1) as u16;
    let period_ns = argument(&args, 2);
    let in_flight = argument(&args, 3) as usize;
    let total = argument(&args, 4) as usize;
    let warm_up = argument(&args, 5) as usize;
    assert!(in_flight >= 1 && total >= 1);

    let runtime = tokio::runtime::Runtime::new().expect("a Tokio runtime");
    runtime.block_on(async {
        let resolver = Arc::new(resolver(port));
        let warm = Row { period_ns: 0, in_flight, total: warm_up, prefix: "w" };
        run(&resolver, &warm).await;
        let before = usage();
        let row = Row { period_ns, in_flight, total, prefix: "h" };
        let outcome = run(&resolver, &row).await;
        let after = usage();
        report(&outcome, before, after);
    });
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

/// Runs one row: lookup `index` is due `index` periods after the row began, and its latency runs
/// from then to its result.
async fn run(resolver: &Arc<Resolver<TokioRuntimeProvider>>, row: &Row) -> Outcome {
    let room = Arc::new(Semaphore::new(row.in_flight));
    let mut lookups = JoinSet::new();
    let begin = Instant::now();
    for index in 0..row.total {
        let permit = room.clone().acquire_owned().await.expect("the semaphore stays open");
        let due = begin + Duration::from_nanos(row.period_ns * index as u64);
        tokio::time::sleep_until(due.into()).await;
        let resolver = resolver.clone();
        let name = format!("{}{}.example.", row.prefix, index);
        lookups.spawn(async move {
            let answered = resolver.ipv4_lookup(name).await.is_ok();
            drop(permit);
            (due.elapsed().as_nanos() as u64, answered)
        });
    }
    let mut latencies = Vec::with_capacity(row.total);
    let mut failures = 0;
    while let Some(done) = lookups.join_next().await {
        let (latency, answered) = done.expect("a lookup task ends");
        latencies.push(latency);
        if !answered {
            failures += 1;
        }
    }
    Outcome { elapsed_ns: begin.elapsed().as_nanos() as u64, failures, latencies }
}

/// The CPU time of every thread of the process, in nanoseconds, and its peak resident set in KiB.
fn usage() -> (u64, u64) {
    let mut value: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut value) }, 0);
    let ns = |time: libc::timeval| time.tv_sec as u64 * 1_000_000_000 + time.tv_usec as u64 * 1_000;
    let kib = if cfg!(target_os = "macos") { value.ru_maxrss as u64 / 1024 } else { value.ru_maxrss as u64 };
    (ns(value.ru_utime) + ns(value.ru_stime), kib)
}

fn at_permille(sorted: &[u64], permille: usize) -> u64 {
    sorted[sorted.len() * permille / 1000]
}

fn report(outcome: &Outcome, before: (u64, u64), after: (u64, u64)) {
    let mut sorted = outcome.latencies.clone();
    sorted.sort_unstable();
    println!(
        "{{\"lookups\": {}, \"elapsed_ns\": {}, \"failures\": {}, \"p50_ns\": {}, \"p99_ns\": {}, \"p999_ns\": {}, \"max_ns\": {}, \"cpu_ns\": {}, \"rss_kib\": {}, \"version\": \"{}\"}}",
        sorted.len(),
        outcome.elapsed_ns,
        outcome.failures,
        at_permille(&sorted, 500),
        at_permille(&sorted, 990),
        at_permille(&sorted, 999),
        sorted[sorted.len() - 1],
        after.0 - before.0,
        after.1,
        env!("HICKORY_VERSION"),
    );
}

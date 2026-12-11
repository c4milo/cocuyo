"""Measures cocuyo against four other DNS resolvers, as bench/rivals/README.md describes, and writes
each run's values to one JSON file, which bench/rivals/chart.py draws.

    python3 bench/rivals/run.py [--rounds <n>] [--port <port>] [--stacks <a,b,...>] [--cares <prefix>] <out.json>
    python3 bench/rivals/run.py --test

It builds the five clients and the responder, starts the responder on 127.0.0.1, and runs each
row of each client in a process of its own, in turns, for each round. On Linux the responder runs
on core 2 and each client on core 1. glibc's `getaddrinfo` reads its server from `resolv.conf`,
which names no port, so it runs only on Linux with `--port 53`, through `sudo -n` in a mount
namespace whose `resolv.conf` names the responder.
"""
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = ROOT / "bench" / "rivals"
STACKS = ("cocuyo", "c-ares", "getaddrinfo", "go", "hickory")
# The rows: lookups in flight with each lookup due at once, which measures throughput and memory,
# then rates offered with at most IN_FLIGHT_MAX in flight, which measure latency and CPU time.
CLOSED = (1, 16, 128)
RATES = (5_000, 10_000, 20_000, 40_000, 80_000, 160_000)
IN_FLIGHT_MAX = 128
TOTAL = 20_000
WARM_UP = 2_000
ROUNDS = 3
NS_PER_S = 1_000_000_000
CLIENT_CORE, RESPONDER_CORE = "1", "2"
# A row that takes longer than this has stalled.
ROW_SECONDS_MAX = 600
REPORT_KEYS = ("lookups", "elapsed_ns", "failures", "p50_ns", "p99_ns", "p999_ns", "max_ns", "cpu_ns",
               "rss_kib", "version")
CPU_PARTS = {"0xd49": "Neoverse-N2", "0xd40": "Neoverse-V1", "0xd4f": "Neoverse-V2", "0xd0c": "Neoverse-N1"}


def rows():
    """Each row as (kind, load, period_ns, in_flight)."""
    closed = [("closed", count, 0, count) for count in CLOSED]
    rated = [("rate", rate, NS_PER_S // rate, IN_FLIGHT_MAX) for rate in RATES]
    return closed + rated


def turn(stacks, index):
    """The order of the stacks in round `index`: each round starts with the next stack, so no stack
    always runs first."""
    start = index % len(stacks)
    return stacks[start:] + stacks[:start]


def pinned(core, argv):
    """`argv` on one core, where the system can pin it."""
    if platform.system() == "Linux" and shutil.which("taskset"):
        return ["taskset", "-c", core, *argv]
    return argv


def isolated(argv, folder):
    """`argv` in a mount namespace whose `resolv.conf` names 127.0.0.1 and whose `nsswitch.conf` asks
    DNS alone, as c-ares and cocuyo read no hosts file here."""
    resolv, nsswitch = folder / "resolv.conf", folder / "nsswitch.conf"
    resolv.write_text("nameserver 127.0.0.1\n")
    nsswitch.write_text("hosts: dns\n")
    script = 'mount --bind "$1" /etc/resolv.conf && mount --bind "$2" /etc/nsswitch.conf && shift 2 && exec "$@"'
    return ["sudo", "-n", "unshare", "--mount", "sh", "-c", script, "sh", str(resolv), str(nsswitch), *argv]


def build(folder, cares):
    """Builds the programs into `folder` and returns the responder and each client's command."""
    zig = folder / "zig"
    subprocess.run(["zig", "build", "bench-rivals", f"-Dcares={cares}", "--prefix", str(zig)], cwd=ROOT, check=True)
    subprocess.run(["go", "build", "-o", str(folder / "go-client"), "."], cwd=HERE / "go", check=True)
    subprocess.run(["cargo", "build", "--release", "--locked", "--target-dir", str(folder / "cargo")],
                   cwd=HERE / "hickory", check=True)
    client = str(zig / "bin" / "bench-rivals-client")
    commands = {
        "cocuyo": [client, "cocuyo"],
        "c-ares": [client, "c-ares"],
        "getaddrinfo": [client, "getaddrinfo"],
        "go": [str(folder / "go-client")],
        "hickory": [str(folder / "cargo" / "release" / "hickory-client")],
    }
    return str(zig / "bin" / "bench-rivals-responder"), commands


def parsed(line):
    """One client's line of JSON, checked for every key."""
    value = json.loads(line)
    missing = [key for key in REPORT_KEYS if key not in value]
    if missing:
        raise ValueError(f"the client's line lacks {', '.join(missing)}: {line}")
    return value


def measure(stack, command, port, row, folder):
    kind, load, period_ns, in_flight = row
    argv = pinned(CLIENT_CORE, [*command, str(port), str(period_ns), str(in_flight), str(TOTAL), str(WARM_UP)])
    if stack == "getaddrinfo":
        argv = isolated(argv, folder)
    done = subprocess.run(argv, capture_output=True, text=True, timeout=ROW_SECONDS_MAX, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"{stack} {kind} {load} exited {done.returncode}:\n{done.stderr}")
    value = parsed(done.stdout.strip().splitlines()[-1])
    value.update(stack=stack, kind=kind, load=load)
    return value


def machine():
    """The CPU, the cores and the kernel."""
    model = platform.machine()
    if pathlib.Path("/proc/cpuinfo").exists():
        info = pathlib.Path("/proc/cpuinfo").read_text()
        part = re.search(r"^CPU part\s*:\s*(\S+)", info, re.M)
        name = re.search(r"^model name\s*:\s*(.+)$", info, re.M)
        model = CPU_PARTS.get(part.group(1), part.group(1)) if part else (name.group(1) if name else model)
    cores = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
    return f"{model}, {cores} cores, {platform.system()} {platform.release().split('-')[0]}"


def cocuyo_version():
    zon = (ROOT / "build.zig.zon").read_text()
    version = re.search(r'\.version = "([^"]+)"', zon).group(1)
    commit = subprocess.run(["git", "rev-parse", "--short=8", "HEAD"], cwd=ROOT, capture_output=True,
                            text=True, check=True).stdout.strip()
    return f"{version} at {commit}"


def chosen(stacks, port, system):
    """The stacks asked for, less getaddrinfo where it cannot run, which it says."""
    if "getaddrinfo" in stacks and (system != "Linux" or port != 53):
        print("run.py: getaddrinfo runs only on Linux with --port 53; it is left out", file=sys.stderr)
        stacks = [stack for stack in stacks if stack != "getaddrinfo"]
    return stacks


def options(argv):
    values = {"--rounds": str(ROUNDS), "--port": "0", "--stacks": ",".join(STACKS),
              "--cares": os.environ.get("CARES_PREFIX", "/opt/homebrew/opt/c-ares")}
    rest = []
    while argv:
        word = argv.pop(0)
        if word in values:
            values[word] = argv.pop(0)
        else:
            rest.append(word)
    if len(rest) != 1:
        raise SystemExit(__doc__)
    stacks = values["--stacks"].split(",")
    unknown = [stack for stack in stacks if stack not in STACKS]
    if unknown:
        raise SystemExit(f"run.py: no stack {', '.join(unknown)}")
    return int(values["--rounds"]), int(values["--port"]), stacks, values["--cares"], pathlib.Path(rest[0])


def run(argv):
    rounds, port, stacks, cares, out = options(argv)
    stacks = chosen(stacks, port, platform.system())
    with tempfile.TemporaryDirectory() as scratch:
        folder = pathlib.Path(scratch)
        responder_binary, commands = build(folder, cares)
        responder = subprocess.Popen(pinned(RESPONDER_CORE, [responder_binary, str(port)]), stdout=subprocess.PIPE, text=True)
        try:
            port = int(re.match(r"listening on port (\d+)", responder.stdout.readline()).group(1))
            values = []
            for index in range(rounds):
                for row in rows():
                    for stack in turn(stacks, index):
                        value = measure(stack, commands[stack], port, row, folder)
                        value["round"] = index
                        values.append(value)
                        print(f"round {index + 1} {stack} {row[0]} {row[1]}: {value['lookups'] * NS_PER_S // value['elapsed_ns']:,}/s, "
                              f"p99 {value['p99_ns'] // 1000:,} us, {value['failures']} failed", file=sys.stderr)
        finally:
            responder.kill()
            responder.wait()
    for value in values:
        if value["stack"] == "cocuyo":
            value["version"] = cocuyo_version()
    date = subprocess.run(["date", "+%F"], capture_output=True, text=True, check=True).stdout.strip()
    document = {"format": 1, "date": date, "machine": machine(), "rounds": rounds, "total": TOTAL,
                "warm_up": WARM_UP, "in_flight_max": IN_FLIGHT_MAX, "values": values}
    out.write_text(json.dumps(document, indent=1) + "\n")


def test():
    assert rows()[0] == ("closed", 1, 0, 1)
    assert rows()[2] == ("closed", 128, 0, 128)
    assert rows()[3] == ("rate", 5_000, 200_000, IN_FLIGHT_MAX)
    assert len(rows()) == len(CLOSED) + len(RATES)
    assert [turn(["a", "b", "c"], index)[0] for index in range(4)] == ["a", "b", "c", "a"]
    assert turn(["a", "b", "c"], 1) == ["b", "c", "a"]
    with tempfile.TemporaryDirectory() as scratch:
        argv = isolated(["client", "getaddrinfo"], pathlib.Path(scratch))
        assert argv[:4] == ["sudo", "-n", "unshare", "--mount"] and argv[-2:] == ["client", "getaddrinfo"]
        assert pathlib.Path(scratch, "resolv.conf").read_text() == "nameserver 127.0.0.1\n"
    line = json.dumps({key: 1 for key in REPORT_KEYS})
    assert parsed(line)["cpu_ns"] == 1
    try:
        parsed(json.dumps({"lookups": 1}))
        raise AssertionError("a line that lacks keys was read")
    except ValueError:
        pass
    assert chosen(list(STACKS), 53, "Linux") == list(STACKS)
    assert chosen(list(STACKS), 53, "Darwin") == [stack for stack in STACKS if stack != "getaddrinfo"]
    assert "getaddrinfo" not in chosen(list(STACKS), 0, "Linux")
    assert options(["--rounds", "2", "--stacks", "cocuyo,go", "out.json"])[:3] == (2, 0, ["cocuyo", "go"])
    print("run.py: every test passed")


if __name__ == "__main__":
    if sys.argv[1:] == ["--test"]:
        test()
    else:
        run(sys.argv[1:])

"""Measures cocuyo against four other DNS resolvers, as bench/rivals/README.md describes, and writes
each run's values to one JSON file, which bench/rivals/chart.py draws.

    python3 bench/rivals/run.py [--rounds <n>] [--port <port>] [--stacks <a,b,...>] [--cares <prefix>] <out.json>
    python3 bench/rivals/run.py --test

It builds the clients and the responder, starts the responder on 127.0.0.1, and runs each row of
each client in a process of its own, in turns, for each round. The clients are the five resolvers
and the floor, which sends raw queries with no resolver. On Linux the responder runs on core 2 and
each client on core 1, and each row records the share of its core the responder was busy for. glibc's `getaddrinfo` reads
its server from `resolv.conf`, which names no port, so it runs only on Linux with `--port 53`,
through `sudo -n` in a mount namespace whose `resolv.conf` names the responder. Go runs in the
same namespace, so it reads no hosts file.
"""
import io
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

from chart_values import FORMAT, REACHED_SHARE

ROOT = pathlib.Path(__file__).resolve().parents[2]
HERE = ROOT / "bench" / "rivals"
STACKS = ("cocuyo", "c-ares", "getaddrinfo", "go", "hickory", "floor")
# The rows. `closed`: lookups in flight with each lookup due at once, which measures throughput.
# `rate`: rates offered with at most IN_FLIGHT_MAX in flight, which measure latency and CPU time,
# up to a rate the floor alone holds. A rate row lasts RATE_SECONDS, and has at least TOTAL
# lookups. Once a client falls behind a rate in a round, it runs no higher rate in that round.
# `names`: distinct names asked one at a time with no warm-up, which measures the memory a
# resolver keeps for the names it has asked.
CLOSED = (1, 16, 128)
RATES = (5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 320_000, 640_000)
NAMES = (2_000, 20_000)
IN_FLIGHT_MAX = 128
TOTAL = 20_000
RATE_SECONDS = 2
WARM_UP = 2_000
ROUNDS = 10
NS_PER_S = 1_000_000_000
CLIENT_CORE, RESPONDER_CORE = "1", "2"
# A row that takes longer than this has stalled.
ROW_SECONDS_MAX = 600
REPORT_KEYS = ("lookups", "elapsed_ns", "failures", "p50_ns", "p99_ns", "p999_ns", "max_ns", "late_p99_ns",
               "cpu_ns", "rss_kib", "responder_ns", "version")
# In a closed or names row every lookup is due when the row begins, so a latency there is the time
# since the row began, and the file keeps none.
LATENCY_KEYS = ("p50_ns", "p99_ns", "p999_ns", "max_ns", "late_p99_ns")
CPU_PARTS = {"0xd49": "Neoverse-N2", "0xd40": "Neoverse-V1", "0xd4f": "Neoverse-V2", "0xd0c": "Neoverse-N1"}
CPU_IMPLEMENTERS = {"0x41": "Arm", "0x61": "Apple"}


def rows():
    """Each row as (kind, load, period_ns, in_flight, total, warm_up)."""
    closed = [("closed", count, 0, count, TOTAL, WARM_UP) for count in CLOSED]
    rated = [("rate", rate, NS_PER_S // rate, IN_FLIGHT_MAX, max(TOTAL, rate * RATE_SECONDS), WARM_UP)
             for rate in RATES]
    named = [("names", count, 0, 1, count, 0) for count in NAMES]
    return closed + rated + named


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


def behind(value, kind):
    """Whether the client fell behind a rate row: it answered under REACHED_SHARE of the rate."""
    return kind == "rate" and value["lookups"] * NS_PER_S < REACHED_SHARE * value["load"] * value["elapsed_ns"]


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
        "floor": [client, "floor"],
    }
    return str(zig / "bin" / "bench-rivals-responder"), commands


def parsed(line):
    """One client's line of JSON, checked for every key."""
    value = json.loads(line)
    missing = [key for key in REPORT_KEYS if key not in value]
    if missing:
        raise ValueError(f"the client's line lacks {', '.join(missing)}: {line}")
    return value


def kept(value, kind):
    """The client's values as the file keeps them: no latency for a row whose lookups are all due
    when it begins."""
    return value if kind == "rate" else {key: number for key, number in value.items() if key not in LATENCY_KEYS}


def measure(stack, command, port, row, folder, responder):
    """One client's run of one row, with the share of its core the responder was busy for over the
    measured row, which the client reads from the responder's schedstat on Linux."""
    kind, load, period_ns, in_flight, total, warm_up = row
    system = platform.system()
    argv = [*command, str(port), str(period_ns), str(in_flight), str(total), str(warm_up),
            str(responder if system == "Linux" else 0)]
    argv = pinned(CLIENT_CORE, argv)
    if stack in ("getaddrinfo", "go") and system == "Linux":
        argv = isolated(argv, folder)
    done = subprocess.run(argv, capture_output=True, text=True, timeout=ROW_SECONDS_MAX, check=False)
    if done.returncode != 0:
        raise RuntimeError(f"{stack} {kind} {load} exited {done.returncode}:\n{done.stderr}")
    value = kept(parsed(done.stdout.strip().splitlines()[-1]), kind)
    busy = value["responder_ns"] / value["elapsed_ns"] if system == "Linux" else None
    value.update(stack=stack, kind=kind, load=load, responder_busy=busy)
    return value


def machine():
    """The CPU, the cores and the kernel."""
    model = platform.machine()
    if pathlib.Path("/proc/cpuinfo").exists():
        info = pathlib.Path("/proc/cpuinfo").read_text()
        model = cpu_model(info, model)
    cores = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()
    return f"{model}, {cores} cores, {platform.system()} {platform.release().split('-')[0]}"


def cpu_model(info, fallback):
    """The CPU's name from /proc/cpuinfo: x86-64 names it, and Arm gives a part number. A part this
    file does not know is named by its maker, or by the machine when the maker is unknown too, and
    by its number, so that a chart says which CPU ran it."""
    name = re.search(r"^model name\s*:\s*(.+)$", info, re.M)
    if name:
        return name.group(1)
    part = re.search(r"^CPU part\s*:\s*(\S+)", info, re.M)
    if not part:
        return fallback
    if part.group(1) in CPU_PARTS:
        return CPU_PARTS[part.group(1)]
    maker = re.search(r"^CPU implementer\s*:\s*(\S+)", info, re.M)
    known = maker and maker.group(1) in CPU_IMPLEMENTERS
    return f"{CPU_IMPLEMENTERS[maker.group(1)] if known else fallback} part {part.group(1)}"


def progress(index, value):
    """The line a row prints as it ends."""
    line = (f"round {index + 1} {value['stack']} {value['kind']} {value['load']}: "
            f"{value['lookups'] * NS_PER_S // value['elapsed_ns']:,}/s")
    if "p99_ns" in value:
        line += f", p99 {value['p99_ns'] // 1000:,} us"
    if value["responder_busy"] is not None:
        line += f", responder {value['responder_busy']:.0%}"
    return line + f", {value['failures']} failed"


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


def rounds_of(rounds, stacks, commands, port, folder, responder, measure=measure, log=None):
    """Every row of every round. A client that falls behind a rate runs no higher rate in that
    round: the row would only grow a backlog, and no chart draws it."""
    values = []
    for index in range(rounds):
        fallen = set()
        for row in rows():
            for stack in turn(stacks, index):
                if row[0] == "rate" and stack in fallen:
                    continue
                value = measure(stack, commands[stack], port, row, folder, responder)
                value["round"] = index
                values.append(value)
                print(progress(index, value), file=log or sys.stderr)
                if behind(value, row[0]):
                    fallen.add(stack)
    return values


def run(argv):
    rounds, port, stacks, cares, out = options(argv)
    stacks = chosen(stacks, port, platform.system())
    with tempfile.TemporaryDirectory() as scratch:
        folder = pathlib.Path(scratch)
        responder_binary, commands = build(folder, cares)
        responder = subprocess.Popen(pinned(RESPONDER_CORE, [responder_binary, str(port)]), stdout=subprocess.PIPE, text=True)
        try:
            port = int(re.match(r"listening on port (\d+)", responder.stdout.readline()).group(1))
            values = rounds_of(rounds, stacks, commands, port, folder, responder.pid)
        finally:
            responder.kill()
            responder.wait()
    for value in values:
        if value["stack"] == "cocuyo":
            value["version"] = cocuyo_version()
    date = subprocess.run(["date", "+%F"], capture_output=True, text=True, check=True).stdout.strip()
    document = {"format": FORMAT, "date": date, "machine": machine(), "rounds": rounds, "total": TOTAL,
                "rate_seconds": RATE_SECONDS, "warm_up": WARM_UP, "in_flight_max": IN_FLIGHT_MAX,
                "values": values}
    out.write_text(json.dumps(document, indent=1) + "\n")


def test():
    assert rows()[0] == ("closed", 1, 0, 1, TOTAL, WARM_UP)
    assert rows()[2] == ("closed", 128, 0, 128, TOTAL, WARM_UP)
    assert rows()[3] == ("rate", 5_000, 200_000, IN_FLIGHT_MAX, TOTAL, WARM_UP)
    # A rate row lasts RATE_SECONDS once that is more than TOTAL lookups.
    assert rows()[3 + len(RATES) - 1] == ("rate", 640_000, 1_562, IN_FLIGHT_MAX, 1_280_000, WARM_UP)
    # A names row asks its names one at a time, with no warm-up to add names of its own.
    assert rows()[-1] == ("names", 20_000, 0, 1, 20_000, 0)
    assert len(rows()) == len(CLOSED) + len(RATES) + len(NAMES)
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
    # A rate row keeps its latency; a closed or names row keeps none.
    assert kept(parsed(line), "rate")["p99_ns"] == 1
    for kind in ("closed", "names"):
        assert not set(LATENCY_KEYS) & set(kept(parsed(line), kind)) and kept(parsed(line), kind)["cpu_ns"] == 1
    # 95% of the rate is reached; under it the client fell behind. Only a rate row falls behind.
    held = {"load": 1_000, "lookups": 950, "elapsed_ns": NS_PER_S}
    assert not behind(held, "rate") and behind(dict(held, lookups=949), "rate")
    assert not behind(dict(held, lookups=1), "closed")
    # A client that fell behind a rate runs no higher rate in that round, and runs each in the next.
    ran = []

    def fake(stack, command, port, row, folder, responder):
        ran.append((stack, row[0], row[1]))
        lookups = row[4] if stack == "b" or row[1] < 20_000 else 1
        return {"lookups": lookups, "load": row[1], "elapsed_ns": row[4] * NS_PER_S // row[1],
                "stack": stack, "kind": row[0], "failures": 0, "responder_busy": None}

    values = rounds_of(2, ["a", "b"], {"a": [], "b": []}, 0, None, 0, measure=fake, log=io.StringIO())
    rated = [(stack, load) for stack, kind, load in ran if kind == "rate"]
    assert ("a", 20_000) in rated and ("a", 40_000) not in rated and ("b", 640_000) in rated
    assert rated.count(("a", 20_000)) == 2 and len(values) == len(ran)
    # The CPU's name: x86-64's model name, a known Arm part, a known maker, or the machine.
    assert cpu_model("model name\t: AMD EPYC 7763\n", "x86_64") == "AMD EPYC 7763"
    assert cpu_model("CPU implementer\t: 0x41\nCPU part\t: 0xd49\n", "aarch64") == "Neoverse-N2"
    assert cpu_model("CPU implementer\t: 0x61\nCPU part\t: 0x000\n", "aarch64") == "Apple part 0x000"
    assert cpu_model("CPU implementer\t: 0x41\nCPU part\t: 0xd8e\n", "aarch64") == "Arm part 0xd8e"
    assert cpu_model("CPU implementer\t: 0x99\nCPU part\t: 0x000\n", "aarch64") == "aarch64 part 0x000"
    value = {"stack": "floor", "kind": "closed", "load": 1, "lookups": 20, "elapsed_ns": 10**9, "failures": 0,
             "responder_busy": 0.5}
    assert progress(0, value) == "round 1 floor closed 1: 20/s, responder 50%, 0 failed"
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

"""Draws the charts of the rivals' comparison from bench/rivals/run.py's file, and publishes them
(bench/rivals/README.md).

    python3 bench/rivals/chart.py draw <rivals.json> <out> [<run>]
    python3 bench/rivals/chart.py publish <out> <label> <run> [<tag>]
    python3 bench/rivals/chart.py --test

`draw` writes throughput.svg, cpu.svg, memory.svg, latency.svg and summary.md into <out>, with a
copy of the values. Each value is the median of the rounds, drawn with their range. chart_values.py
holds the values and the rules, and chart_svg.py draws them. `publish` writes the files of <out> as
the one commit of the branch `charts`, which the README shows each chart from. With <tag> it also
attaches them to the tag's release and puts a section on them in the release's notes.
"""
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

from chart_svg import (ROW_PX, WIDTH, bars_panel, cpu_chart, latency_chart, latency_marks, memory_chart, text_width,
                       throughput_chart, whisker)
from chart_values import (FORMAT, RESOLVERS, Spread, first_behind, floor_fault, held, held_text, highest_held,
                          latency_rates, rates, ratio, ratio_text, responder_bound, summarize, summary, versions)

REPOSITORY = "c4milo/cocuyo"
BRANCH = "charts"
AUTHOR = ("github-actions[bot]", "41898182+github-actions[bot]@users.noreply.github.com")
SECTION = "## Charts"
# A tag's run can end before a person publishes the tag's release, so `publish` waits this long.
RELEASE_TRIES, RELEASE_PAUSE_S = 60, 60


def draw(source, out, run):
    document = json.loads(pathlib.Path(source).read_text())
    if document.get("format") != FORMAT:
        raise SystemExit(f"chart.py: {source} is not run.py's format {FORMAT}")
    values = summarize(document)
    out.mkdir(parents=True, exist_ok=True)
    for name, chart in (("throughput", throughput_chart), ("cpu", cpu_chart), ("memory", memory_chart), ("latency", latency_chart)):
        (out / f"{name}.svg").write_text(chart(document, values, run))
    (out / "summary.md").write_text(summary(document, values, run))
    shutil.copy(source, out / "rivals.json")


def with_section(body, section):
    """The release's notes with `section` in place of an earlier one, or after the notes."""
    lines = body.rstrip("\n").split("\n") if body.strip() else []
    if SECTION in lines:
        start = lines.index(SECTION)
        end = next((index for index in range(start + 1, len(lines)) if lines[index].startswith("## ")), len(lines))
        return "\n".join(lines[:start] + section.rstrip("\n").split("\n") + ([""] + lines[end:] if end < len(lines) else [])) + "\n"
    return "\n".join(lines + ([""] if lines else []) + section.rstrip("\n").split("\n")) + "\n"


def released(tag, tries=RELEASE_TRIES, pause_s=RELEASE_PAUSE_S, sleep=time.sleep):
    """Whether the release of `tag` exists, or comes to exist within `tries` checks."""
    for attempt in range(tries):
        if subprocess.run(["gh", "release", "view", tag, "--json", "tagName"], capture_output=True).returncode == 0:
            return True
        if attempt + 1 < tries:
            sleep(pause_s)
    return False


def publish(out, label, run, tag=None):
    """Writes the charts to the branch `charts`, then, for a tag, to its release and its notes."""
    files = sorted(str(path) for path in out.iterdir() if path.suffix in (".svg", ".json", ".md"))
    write_branch(files, label)
    if tag:
        if not released(tag):
            raise SystemExit(f"chart.py: {tag} has no release after {RELEASE_TRIES} minutes; "
                             "run this job again once it has one")
        subprocess.run(["gh", "release", "upload", tag, *files, "--clobber"], check=True)
        body = subprocess.run(["gh", "release", "view", tag, "--json", "body", "--jq", ".body"], check=True,
                              capture_output=True, text=True).stdout
        link = f"https://github.com/{REPOSITORY}/actions/runs/{run}"
        section = (f"{SECTION}\n\nThe README's charts, drawn from [run {run}]({link}) of `bench.yml` on this tag: "
                   "cocuyo against c-ares, glibc's getaddrinfo, Go's resolver and hickory-resolver.\n\n"
                   + (out / "summary.md").read_text())
        notes = out / "release-notes.md"
        notes.write_text(with_section(body, section))
        subprocess.run(["gh", "release", "edit", tag, "--notes-file", str(notes)], check=True)


def write_branch(files, label):
    """Makes `files` the one commit of the branch `charts`, which the README reads."""
    with tempfile.TemporaryDirectory() as scratch:
        tree = pathlib.Path(scratch, "charts")
        subprocess.run(["git", "worktree", "add", "--detach", str(tree)], check=True, capture_output=True)
        try:
            git = ["git", "-C", str(tree), "-c", f"user.name={AUTHOR[0]}", "-c", f"user.email={AUTHOR[1]}"]
            subprocess.run([*git, "checkout", "-q", "--orphan", f"{BRANCH}-{label}"], check=True)
            subprocess.run([*git, "rm", "-rqf", "."], check=True)
            for path in files:
                shutil.copy(path, tree)
            subprocess.run([*git, "add", "-A"], check=True)
            subprocess.run([*git, "commit", "-qm", f"The charts of {label}"], check=True)
            subprocess.run([*git, "push", "-q", "--force", "origin", f"HEAD:refs/heads/{BRANCH}"], check=True)
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(tree)], check=False)


# Each stack's factor in the sample: the floor costs half of what cocuyo costs, and each other
# resolver costs its factor times cocuyo's.
FACTORS = {"floor": 0.5, "cocuyo": 1, "c-ares": 2, "getaddrinfo": 3, "go": 4, "hickory": 5}


def sample():
    """A file as run.py writes it: three rounds of every row of the five resolvers and the floor."""
    values = []
    rows = [("closed", 1), ("closed", 16), ("closed", 128), ("rate", 5_000), ("rate", 20_000), ("rate", 160_000),
            ("names", 2_000), ("names", 20_000)]
    for index in range(3):
        for kind, load in rows:
            for stack, factor in FACTORS.items():
                lookups = load if kind == "names" else 20_000
                # A rate row reaches its rate up to 60,000 a second over the factor.
                rate = min(load, 60_000 / factor) if kind == "rate" else 100_000 / factor
                value = {"stack": stack, "kind": kind, "load": load, "round": index, "lookups": lookups,
                         "elapsed_ns": lookups / rate * 1e9, "failures": 0,
                         "cpu_ns": int(lookups * 100 * factor * (10 + index * index)), "rss_kib": int(2_048 * factor) + index,
                         "responder_busy": 0.5 + index / 100 if (stack, load) == ("floor", 128) else 0.3,
                         "version": {"go": "go1.27.4", "floor": ""}.get(stack, "1.0")}
                if kind == "rate":
                    value.update(p50_ns=50_000 * factor, p99_ns=200_000 * factor + index, p999_ns=0, max_ns=0,
                                 late_p99_ns=0)
                values.append(value)
    return {"format": FORMAT, "date": "2026-12-10", "machine": "Neoverse-N2, 4 cores, Linux 6.11", "rounds": 3,
            "total": 20_000, "rate_seconds": 2, "warm_up": 2_000, "in_flight_max": 128, "values": values}


def changed(document, stack, load, key, number, rounds=(0,)):
    """`document` with `key` of one row set to `number` in each of `rounds`."""
    for value in document["values"]:
        if (value["stack"], value["load"]) == (stack, load) and value["round"] in rounds:
            value[key] = number
    return document


def test_rounds():
    """The rules that judge a rate over the rounds, and cocuyo's ratio within each round."""
    values = summarize(sample())
    # A rate reached in two rounds of three is reached, and its p99 is the median of those two.
    slow = summarize(changed(changed(sample(), "cocuyo", 20_000, "elapsed_ns", 4e9), "cocuyo", 20_000, "p99_ns", 10**8))
    assert slow[("rate", 20_000)]["cocuyo"]["reached"] and slow[("rate", 20_000)]["cocuyo"]["p99_ns"].high < 10**6
    assert highest_held(slow, "cocuyo") == 20_000
    # Reached in one round of three, it is not, and the line ends below it.
    slower = summarize(changed(sample(), "cocuyo", 20_000, "elapsed_ns", 4e9, rounds=(0, 1)))
    assert highest_held(slower, "cocuyo") == 5_000 and first_behind(slower, "cocuyo") == 20_000
    # A round that did not run the row, as its client fell behind a lower rate, did not reach it.
    document = sample()
    document["values"] = [value for value in document["values"]
                          if not ((value["stack"], value["load"]) == ("cocuyo", 20_000) and value["round"] < 2)]
    assert first_behind(summarize(document), "cocuyo") == 20_000
    # A rate no round of the stack ran, as each fell behind a lower rate, was not reached either.
    document["values"] = [value for value in document["values"] if (value["stack"], value["load"]) != ("cocuyo", 20_000)]
    assert first_behind(summarize(document), "cocuyo") == 20_000
    # A failure in a round that did not reach the rate is not the point's.
    failed = changed(changed(sample(), "cocuyo", 20_000, "elapsed_ns", 4e9), "cocuyo", 20_000, "failures", 1)
    assert highest_held(summarize(failed), "cocuyo") == 20_000
    # cocuyo's ratio is taken within each round: the median of 1.0, 2.0 and 2.0, not 2,200 over 1,400.
    cpu = values[("rate", 5_000)]
    assert ratio(cpu["c-ares"], cpu["cocuyo"], "cpu_ns") == Spread(2.0, 2.0, 2.0)
    doubled = summarize(changed(sample(), "cocuyo", 5_000, "cpu_ns", 40_000_000))[("rate", 5_000)]
    assert ratio(doubled["c-ares"], doubled["cocuyo"], "cpu_ns") == Spread(2.0, 1.0, 2.0)
    assert ratio_text(Spread(2.0, 1.0, 2.0)) == "2.0× (1.0–2.0)" and ratio_text(Spread(12, 9.4, 15)) == "12× (9–15)"
    assert ratio_text(Spread(0.59, 0.58, 0.6)) == "0.59× (0.58–0.60)"
    assert ratio_text(Spread(0.066, 0.065, 0.068)) == "0.066× (0.065–0.068)"
    # The floor holds each rate it reaches, so the latency chart is drawn; a p99 of 2 ms in two
    # rounds of three at 5,000 a second is a fault. A rate it does not reach is no fault.
    assert floor_fault(values) is None
    assert floor_fault(summarize(changed(sample(), "floor", 5_000, "p99_ns", 2 * 10**6, rounds=(0, 1)))) == 5_000
    assert floor_fault(summarize(changed(sample(), "floor", 160_000, "p99_ns", 10**9, rounds=(0, 1, 2)))) is None
    # A row of a resolver in which the responder used over 70% of its core is named, and the floor's is not.
    busy = summarize(changed(changed(sample(), "cocuyo", 128, "responder_busy", 0.8, rounds=(0, 1)),
                             "floor", 16, "responder_busy", 0.9, rounds=(0, 1, 2)))
    assert responder_bound(busy) == [("cocuyo", "closed", 128)], responder_bound(busy)


def test_values():
    document = sample()
    values = summarize(document)
    cocuyo = values[("rate", 5_000)]["cocuyo"]
    # The median of 1,000, 1,100 and 1,400 ns of CPU a lookup is 1,100, and their mean is not.
    assert cocuyo["cpu_ns"] == Spread(1_100, 1_000, 1_400), cocuyo["cpu_ns"]
    assert values[("names", 2_000)]["c-ares"]["rss_kib"] == Spread(4_097, 4_096, 4_098)
    assert round(cocuyo["rate"].mid) == 5_000
    # cocuyo holds 5,000 and 20,000 a second, and reaches 60,000 of the 160,000 offered.
    assert highest_held(values, "cocuyo") == 20_000 and held_text(values, "cocuyo") == "20,000"
    # hickory's p99 is 1 ms, which is not under the bound.
    assert highest_held(values, "hickory") is None and held_text(values, "hickory") == "none"
    # Go reaches 15,000 of the 20,000 a second offered, under 95% of it.
    assert highest_held(values, "go") == 5_000 and first_behind(values, "go") == 20_000
    # One failed lookup in one round, and the rate is not held.
    assert highest_held(summarize(changed(sample(), "cocuyo", 20_000, "failures", 1)), "cocuyo") == 5_000
    # A rate held above one that is not held does not count.
    assert highest_held(summarize(changed(sample(), "cocuyo", 5_000, "failures", 1)), "cocuyo") is None
    # A p99 of 100 ms in one round of three leaves the median, and the rate stays held.
    assert highest_held(summarize(changed(sample(), "cocuyo", 20_000, "p99_ns", 10**8)), "cocuyo") == 20_000
    assert not held(values[("rate", 160_000)]["cocuyo"])
    # The top rate held is a lower bound on what the stack holds.
    del values[("rate", 160_000)]
    assert held_text(values, "cocuyo") == "20,000 or more"
    assert versions(document).startswith("cocuyo 1.0, c-ares 1.0, glibc 1.0, Go 1.27.4, hickory-resolver 1.0")
    table = summary(document, summarize(document), 7)
    assert "| hickory-resolver | 20,000 | 5.5 µs | 10.0 MiB | none |" in table, table
    assert "| UDP, no resolver | 200,000 | 0.6 µs | 1.0 MiB | 20,000 |" in table, table
    assert "at most 52% of its core" in table and "3 rounds, run 7 of bench.yml" in table, table
    assert "no latency chart" not in table
    faulty = changed(sample(), "floor", 5_000, "p99_ns", 2 * 10**6, rounds=(0, 1, 2))
    assert "p99 was over 1 ms at 5,000 lookups a second" in summary(faulty, summarize(faulty), 7)


def test_bars():
    stacks = {"cocuyo": (Spread(10, 10, 10), None), "go": (Spread(30, 29, 31), Spread(3, 2.9, 3.1)),
              "c-ares": (Spread(20, 19, 21), Spread(2, 1.9, 2.1)), "hickory": (Spread(40, 39, 41), Spread(4, 3.9, 4.1)),
              "getaddrinfo": (Spread(5, 4, 6), Spread(0.5, 0.4, 0.6))}
    drawn = "".join(bars_panel(stacks, Spread(2, 2, 2), "", (0, 0, 792), str)[0])
    # Every resolver sorts best first, cocuyo too.
    rows = re.findall(r'class="row"[^>]*>([^<]*)<', drawn)
    assert rows == ["glibc getaddrinfo", "cocuyo", "c-ares", "Go net", "hickory-resolver"], rows
    # Each value's label ends left of the ratio column, and each ratio ends at the panel's edge.
    for x, text in re.findall(r'class="val" x="([^"]*)" y="[^"]*">([^<]*)<', drawn):
        assert float(x) + text_width(text) <= 792 - 150 + 0.1, (x, text)
    assert re.findall(r'class="val" x="792" [^>]*text-anchor="end">([^<]*)<', drawn) == \
        ["0.50× (0.40–0.60)", "2.0× (1.9–2.1)", "3.0× (2.9–3.1)", "4.0× (3.9–4.1)"]
    # A range shorter than a cap of 8 px draws no whisker: cocuyo's, whose rounds agree, has none.
    assert whisker(10, 17.9, 5) == [] and len(whisker(10, 18, 5)) == 3
    assert drawn.count('stroke="var(--ink)"') == 4 * 3, drawn
    assert "UDP, no resolver: 2" in drawn and drawn.count('class="val"') == 5 + 4


def test_charts():
    document = sample()
    values = summarize(document)
    throughput = throughput_chart(document, values, 7)
    assert throughput.count("<polyline") == 6 and throughput.count('stroke-dasharray="6 4"') == 1, throughput
    # A dot for each round of each stack at each load.
    assert throughput.count('r="2"') == 6 * 3 * 3
    assert "cocuyo 100k/s" in throughput and "3 rounds, run 7 of bench.yml" in throughput
    cpu = cpu_chart(document, values, None)
    assert "1.1 µs" in cpu and "2.0× (2.0–2.0)" in cpu and "UDP, no resolver: 0.6 µs" in cpu, cpu
    memory = memory_chart(document, values, None)
    assert "2,000 names asked" in memory and "cocuyo 8,192 answers" in memory and "UDP, no resolver: 1.0 MiB" in memory
    latency = latency_chart(document, values, 7)
    # hickory reaches 5,000 a second with its p99 over the bound, and then falls behind: one open ring.
    assert latency_marks(rates(values), values, "hickory")[0][0][2] is False
    assert latency.count('r="4.5" fill="var(--surface)"') == 1, latency
    # Each stack falls behind once, and the legend draws one more cross.
    assert latency.count('stroke-linecap="round"') == 2 * (len(RESOLVERS) + 1 + 1), latency
    assert "cocuyo holds 20,000 lookups a second" in latency
    # Go's line ends at 5,000 a second, below the rate it fell behind.
    assert latency_marks(rates(values), values, "go")[1] == 20_000
    # Go's and hickory's lines each hold one point, at 5,000 a second.
    assert latency.count("<polyline") == 6 and len(re.findall(r'<polyline points="[0-9.,]+" fill="none"', latency)) == 2
    # The crosses stand at their rate, one under another: four at 160,000 a second and two at 20,000.
    names = re.findall(r'class="tick" x="([^"]*)" y="([^"]*)">(cocuyo|c-ares|glibc|Go|hickory|floor)<', latency)
    columns = {}
    for x, y, _ in names:
        columns.setdefault(x, set()).add(y)
    assert sorted(len(column) for column in columns.values()) == [2, 4], names
    # Each line's name ends inside the chart.
    for x, text in re.findall(r'class="end" x="([^"]*)" y="[^"]*">([^<]*)<', throughput + latency):
        assert float(x) + text_width(text, ROW_PX) <= WIDTH, (x, text)
    # Where the floor does not hold a rate it reaches, the chart says why it draws nothing.
    faulty = changed(sample(), "floor", 5_000, "p99_ns", 2 * 10**6, rounds=(0, 1, 2))
    withheld = latency_chart(faulty, summarize(faulty), 7)
    assert "not drawn for this run" in withheld and "<polyline" not in withheld and "at 5,000 lookups" in withheld
    # One rate below the fault is not a chart either.
    assert latency_rates(summarize(changed(sample(), "floor", 20_000, "p99_ns", 2 * 10**6, rounds=(0, 1, 2)))) == []
    # A floor that reached 160,000 a second and missed the bound there cuts the chart below that rate.
    cut = changed(changed(sample(), "floor", 160_000, "elapsed_ns", 125_000_000, rounds=(0, 1, 2)),
                  "floor", 160_000, "p99_ns", 2 * 10**6, rounds=(0, 1, 2))
    cut_values = summarize(cut)
    assert floor_fault(cut_values) == 160_000 and latency_rates(cut_values) == [5_000, 20_000]
    drawn = latency_chart(cut, cut_values, 7)
    assert "not drawn for this run" not in drawn and "Rates from 160,000 a second are not drawn" in drawn, drawn
    # The axis ends at 20,000, and only Go and hickory, which fell behind there, have a cross.
    assert ">160k<" not in drawn and ">20k<" in drawn
    assert drawn.count('stroke-linecap="round"') == 2 * (2 + 1), drawn
    assert "the latency chart stops below that rate" in summary(cut, cut_values, 7)
    assert "this run draws no latency chart" in summary(faulty, summarize(faulty), 7)


def test():
    test_rounds()
    test_values()
    test_bars()
    test_charts()
    assert with_section("Notes.\n", "## Charts\n\nA.\n") == "Notes.\n\n## Charts\n\nA.\n"
    assert with_section("Notes.\n\n## Charts\n\nOld.\n\n## Later\n", "## Charts\n\nNew.\n") == \
        "Notes.\n\n## Charts\n\nNew.\n\n## Later\n"
    with tempfile.TemporaryDirectory() as scratch:
        # A `gh` that finds the release on its third call.
        gh = pathlib.Path(scratch, "gh")
        gh.write_text('#!/bin/sh\necho >> "$0.calls"\n[ "$(wc -l < "$0.calls")" -ge 3 ]\n')
        gh.chmod(0o755)
        path = os.environ["PATH"]
        os.environ["PATH"] = f"{scratch}{os.pathsep}{path}"
        try:
            # Two checks pause once between them, and not after the last.
            pauses = []
            assert not released("v1.0.0", tries=2, pause_s=60, sleep=pauses.append)
            assert pauses == [60], pauses
            assert released("v1.0.0", tries=1, pause_s=60, sleep=pauses.append) and pauses == [60]
        finally:
            os.environ["PATH"] = path
        source = pathlib.Path(scratch, "rivals.json")
        source.write_text(json.dumps(sample()))
        draw(source, pathlib.Path(scratch, "out"), 7)
        assert sorted(path.name for path in pathlib.Path(scratch, "out").iterdir()) == \
            ["cpu.svg", "latency.svg", "memory.svg", "rivals.json", "summary.md", "throughput.svg"]
        source.write_text(json.dumps({**sample(), "format": 2}))
        try:
            draw(source, pathlib.Path(scratch, "old"), 7)
            raise AssertionError("a file of format 2 was drawn")
        except SystemExit:
            pass
    print("chart.py: every test passed")


def main(argv):
    if argv == ["--test"]:
        test()
    elif argv[:1] == ["draw"] and len(argv) in (3, 4):
        draw(argv[1], pathlib.Path(argv[2]), argv[3] if len(argv) == 4 else None)
    elif argv[:1] == ["publish"] and len(argv) in (4, 5):
        publish(pathlib.Path(argv[1]), argv[2], argv[3], argv[4] if len(argv) == 5 else None)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])

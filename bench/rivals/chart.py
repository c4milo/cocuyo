"""Draws the charts of the rivals' comparison from bench/rivals/run.py's file, and publishes them
(bench/rivals/README.md).

    python3 bench/rivals/chart.py draw <rivals.json> <out> [<run>]
    python3 bench/rivals/chart.py publish <out> <label> <run> [<tag>]
    python3 bench/rivals/chart.py --test

`draw` writes throughput.svg, cpu.svg, memory.svg, latency.svg and summary.md into <out>, with a
copy of the values. Each value is the median of the rounds. `publish` writes the files of <out> as
the one commit of the branch `charts`, which the README shows each chart from. With <tag> it also
attaches them to the tag's release and puts a section on them in the release's notes.
"""
import json
import math
import os
import pathlib
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

REPOSITORY = "c4milo/cocuyo"
BRANCH = "charts"
AUTHOR = ("github-actions[bot]", "41898182+github-actions[bot]@users.noreply.github.com")
SECTION = "## Charts"
# A tag's run can end before a person publishes the tag's release, so `publish` waits this long.
RELEASE_TRIES, RELEASE_PAUSE_S = 60, 60
NAMES = {"cocuyo": "cocuyo", "c-ares": "c-ares", "getaddrinfo": "glibc getaddrinfo", "go": "Go net",
         "hickory": "hickory-resolver"}
# One categorical color for each resolver in the latency chart, in a fixed order. The bar charts
# draw cocuyo in the first and every other resolver in gray. These are colibri's charts' colors.
SLOTS = {"cocuyo": "--s1", "c-ares": "--s2", "getaddrinfo": "--s3", "go": "--s4", "hickory": "--s5"}
THROUGHPUT_LOADS = (1, 16, 128)
CPU_RATES = (5_000, 20_000)
MEMORY_LOADS = (1, 128)
# A rate is held when no lookup failed, 95% of the rate was reached, and the p99 is under the bound.
REACHED_SHARE = 0.95
BOUND_MS = 1.0
NS_PER_S, NS_PER_US, NS_PER_MS = 1e9, 1e3, 1e6
WIDTH, PAD = 840, 24
STYLE = '''<style>
svg { --surface:#fcfcfb; --ink:#0b0b0b; --ink2:#52514e; --muted:#8a8984; --grid:#e4e3df; --other:#a3a29c;
  --s1:#2a78d6; --s2:#eb6834; --s3:#1baf7a; --s4:#eda100; --s5:#e87ba4; }
@media (prefers-color-scheme: dark) {
  svg { --surface:#1a1a19; --ink:#f0efec; --ink2:#c3c2b7; --muted:#8f8e86; --grid:#33332f; --other:#6b6a64;
    --s1:#3987e5; --s2:#d95926; --s3:#199e70; --s4:#c98500; --s5:#d55181; }
}
text { font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; fill: var(--ink); }
.title { font-size: 16px; font-weight: 600; }
.sub { font-size: 12.5px; fill: var(--ink2); }
.panel { font-size: 14px; font-weight: 600; }
.row { font-size: 12.5px; fill: var(--ink2); }
.val { font-size: 11px; font-weight: 600; }
.tick { font-size: 11px; fill: var(--muted); }
</style>'''


def medians(document):
    """{(kind, load): {stack: value}}: each value's median over the rounds, and its rate reached."""
    grouped = {}
    for value in document["values"]:
        grouped.setdefault((value["kind"], value["load"]), {}).setdefault(value["stack"], []).append(value)
    result = {}
    for row, stacks in grouped.items():
        result[row] = {}
        for stack, rounds in stacks.items():
            middle = {key: statistics.median(value[key] for value in rounds)
                      for key in ("p50_ns", "p99_ns", "p999_ns", "rss_kib")}
            middle["rate"] = statistics.median(value["lookups"] * NS_PER_S / value["elapsed_ns"] for value in rounds)
            middle["cpu_ns"] = statistics.median(value["cpu_ns"] / value["lookups"] for value in rounds)
            middle["failures"] = max(value["failures"] for value in rounds)
            result[row][stack] = middle
    return result


def held(rate, value):
    return value["failures"] == 0 and value["rate"] >= REACHED_SHARE * rate and value["p99_ns"] < BOUND_MS * NS_PER_MS


def highest_held(values, stack):
    rates = [load for (kind, load), stacks in values.items() if kind == "rate" and stack in stacks
             and held(load, stacks[stack])]
    return max(rates) if rates else None


def versions(document):
    found = {}
    for value in document["values"]:
        found.setdefault(value["stack"], value["version"])
    words = {"cocuyo": "cocuyo {}", "c-ares": "c-ares {}", "getaddrinfo": "glibc {}", "go": "Go {}",
             "hickory": "hickory-resolver {}"}
    return ", ".join(words[stack].format(found[stack].removeprefix("go")) for stack in SLOTS if stack in found)


def footer(document, run):
    where = f"run {run} of bench.yml" if run else "one run"
    rounds = "One round" if document["rounds"] == 1 else f"Median of {document['rounds']} rounds"
    return f"{rounds}, {where}, {document['machine']}, {document['date']}."


def svg_head(height, title, description):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" '
            f'height="{height}" role="img" aria-labelledby="t d">', f'<title id="t">{title}</title>',
            f'<desc id="d">{description}</desc>', STYLE,
            f'<rect width="{WIDTH}" height="{height}" rx="8" fill="var(--surface)"/>']


def heading(title, lines):
    parts, y = [f'<text class="title" x="{PAD}" y="34">{title}</text>'], 56
    for line in lines:
        parts.append(f'<text class="sub" x="{PAD}" y="{y}">{line}</text>')
        y += 18
    return parts, y


def nice_step(high, ticks_max):
    """The smallest of 1, 2 and 5 times a power of ten that marks [0, high] with ticks_max ticks."""
    power = 10 ** math.floor(math.log10(high / ticks_max))
    for factor in (1, 2, 5, 10):
        if high / (factor * power) <= ticks_max:
            return factor * power
    return 10 * power


def bar(x, y, width, height, fill):
    """A bar anchored at x whose far end is rounded."""
    width = max(width, 1)
    radius = min(4, width / 2)
    return (f'<path d="M{x},{y} h{width - radius:.1f} a{radius},{radius} 0 0 1 {radius},{radius} '
            f'v{height - 2 * radius} a{radius},{radius} 0 0 1 {-radius},{radius} h{-(width - radius):.1f} z" '
            f'fill="var({fill})"/>')


def bars_panel(stacks, label, place, lower_wins, units):
    """One panel: cocuyo first and in blue, then the others in gray, best first, each with its value
    and how far it is from cocuyo's."""
    (left, y0, panel_w), (unit, axis) = place, units
    bar_h, bar_gap, label_w = 18, 9, 118
    parts = [f'<text class="panel" x="{left}" y="{y0 + 14}">{label}</text>']
    # The room right of the longest bar holds its label.
    bar_left, bar_room = left + label_w, panel_w - label_w - 168
    ours = stacks["cocuyo"]
    others = sorted((stack for stack in stacks if stack != "cocuyo"), key=lambda stack: stacks[stack], reverse=not lower_wins)
    high = max(stacks.values())
    step = nice_step(high, 3)
    scale = bar_room / (math.ceil(high / step) * step)
    rows_y = y0 + 28
    axis_y = rows_y + (len(others) + 1) * (bar_h + bar_gap)
    ticks = [index * step for index in range(math.ceil(high / step) + 1)]
    for tick in ticks:
        x = bar_left + tick * scale
        # The last tick names the axis's unit.
        text = f"{tick:,g} {axis}" if tick == ticks[-1] else f"{tick:,g}"
        parts.append(f'<line x1="{x:.1f}" y1="{rows_y - 4}" x2="{x:.1f}" y2="{axis_y - bar_gap + 4}" stroke="var(--grid)" stroke-width="1"/>')
        parts.append(f'<text class="tick" x="{x:.1f}" y="{axis_y + 10}" text-anchor="middle">{text}</text>')
    for row, stack in enumerate(["cocuyo"] + others):
        y = rows_y + row * (bar_h + bar_gap)
        value = stacks[stack]
        parts.append(f'<text class="row" x="{bar_left - 8}" y="{y + bar_h / 2 + 4:.1f}" text-anchor="end">{NAMES[stack]}</text>')
        parts.append(bar(bar_left, y, value * scale, bar_h, "--s1" if stack == "cocuyo" else "--other"))
        ratio = value / ours if lower_wins else ours / value
        digits = 1 if ratio >= 10 else 2
        times = "" if stack == "cocuyo" else (f", {ratio:.{digits}f}× cocuyo" if lower_wins else f", cocuyo {ratio:.{digits}f}×")
        parts.append(f'<text class="val" x="{bar_left + value * scale + 6:.1f}" y="{y + bar_h / 2 + 4:.1f}">{unit(value)}{times}</text>')
    return parts, axis_y + 16


def bars_chart(panels, lower_wins, units, title, lines, description):
    """Panels of bars, two to a row. `panels` holds (label, {stack: value})."""
    head, top = heading(title, lines)
    panel_w, gap_x, parts, bottom = 384, 24, [], top
    for index, (label, stacks) in enumerate(panels):
        place = (PAD + (index % 2) * (panel_w + gap_x), top + 16 + (index // 2) * (len(stacks) * 27 + 62), panel_w)
        drawn, end = bars_panel(stacks, label, place, lower_wins, units)
        parts += drawn
        bottom = max(bottom, end)
    height = bottom + 12
    return "\n".join(svg_head(height, title, description) + head + parts + ["</svg>"]) + "\n"


def per_second(thousands):
    return f"{thousands:,.0f}k/s" if thousands >= 10 else f"{thousands * 1000:,.0f}/s"


def microseconds(value):
    return f"{value:,.1f} µs" if value < 10 else f"{value:,.0f} µs"


def mebibytes(value):
    return f"{value:,.1f} MiB"


def described(panels, unit):
    return "; ".join(f"{label}: " + ", ".join(f"{NAMES[stack]} {unit(value)}" for stack, value in stacks.items())
                     for label, stacks in panels)


def method(document, rule):
    """The lines that say what each client does, and the rule of this chart."""
    return [f"Each resolver asks one responder on the loopback for the A records of {document['total']:,} distinct names,",
            f"on one core. {rule}"]


def throughput_chart(document, values, run):
    panels = [(f"{load} in flight", {stack: value["rate"] / 1000 for stack, value in values[("closed", load)].items()})
              for load in THROUGHPUT_LOADS if ("closed", load) in values]
    lines = [versions(document), *method(document, "A lookup starts as soon as one ends."), footer(document, run)]
    title = "Lookups a second, by the lookups in flight"
    return bars_chart(panels, False, (per_second, "k/s"), title, lines, described(panels, per_second))


def cpu_chart(document, values, run):
    panels = [(f"{rate:,} lookups a second offered", {stack: value["cpu_ns"] / NS_PER_US for stack, value in values[("rate", rate)].items()})
              for rate in CPU_RATES if ("rate", rate) in values]
    lines = [versions(document), *method(document, "The time counts each thread of the client's process."),
             footer(document, run)]
    title = "CPU time a lookup, at a fixed rate"
    return bars_chart(panels, True, (microseconds, "µs"), title, lines, described(panels, microseconds))


def memory_chart(document, values, run):
    panels = [(f"{load} in flight", {stack: value["rss_kib"] / 1024 for stack, value in values[("closed", load)].items()})
              for load in MEMORY_LOADS if ("closed", load) in values]
    lines = [versions(document), *method(document, "The value is the peak resident memory of the client's process."),
             footer(document, run)]
    title = "Peak memory, by the lookups in flight"
    return bars_chart(panels, True, (mebibytes, "MiB"), title, lines, described(panels, mebibytes))


def latency_chart(document, values, run):
    rates = sorted(load for kind, load in values if kind == "rate")
    stacks = [stack for stack in SLOTS if any(stack in values[("rate", rate)] for rate in rates)]
    p99s = [values[("rate", rate)][stack]["p99_ns"] / NS_PER_MS for rate in rates for stack in stacks if stack in values[("rate", rate)]]
    y_low = 10 ** math.floor(math.log10(min(p99s)))
    y_high = 10 ** math.ceil(math.log10(max(max(p99s), BOUND_MS * 10)))
    title = f"p99 latency at each rate offered, with the bound of {BOUND_MS:g} ms"
    lines = [versions(document), *method(document, f"At most {document['in_flight_max']} are in flight."),
             f"A filled point is a rate held: no lookup failed, {REACHED_SHARE:.0%} of the rate was reached, and the p99 is under {BOUND_MS:g} ms.",
             footer(document, run)]
    head, top = heading(title, lines)
    # The room right of the plot holds the name at the end of each line.
    left, plot_w, plot_h, top = PAD + 48, WIDTH - PAD - 48 - 200, 240, top + 12
    height = top + plot_h + 44

    def sx(rate):
        return left + (math.log10(rate / rates[0])) / math.log10(rates[-1] / rates[0]) * plot_w

    def sy(ms):
        ms = min(max(ms, y_low), y_high)
        return top + plot_h - math.log10(ms / y_low) / math.log10(y_high / y_low) * plot_h

    parts = []
    for power in range(round(math.log10(y_low)), round(math.log10(y_high)) + 1):
        ms, bound = 10.0 ** power, math.isclose(10.0 ** power, BOUND_MS)
        dash = ' stroke-dasharray="4 3"' if bound else ""
        parts.append(f'<line x1="{left}" y1="{sy(ms):.1f}" x2="{left + plot_w}" y2="{sy(ms):.1f}" '
                     f'stroke="var({"--ink2" if bound else "--grid"})" stroke-width="1"{dash}/>')
        tick = f"{ms:g} ms" if ms < 1000 else f"{ms / 1000:g} s"
        parts.append(f'<text class="tick" x="{left - 6}" y="{sy(ms) + 4:.1f}" text-anchor="end">{tick}</text>')
    for rate in rates:
        parts.append(f'<text class="tick" x="{sx(rate):.1f}" y="{top + plot_h + 16}" text-anchor="middle">{rate / 1000:g}k</text>')
    parts.append(f'<text class="tick" x="{left + plot_w}" y="{top + plot_h + 32}" text-anchor="end">lookups a second offered</text>')
    for stack in reversed(stacks):
        points = [(sx(rate), sy(values[("rate", rate)][stack]["p99_ns"] / NS_PER_MS), held(rate, values[("rate", rate)][stack]))
                  for rate in rates if stack in values[("rate", rate)]]
        fill = SLOTS[stack]
        parts.append(f'<polyline points="{" ".join(f"{x:.1f},{y:.1f}" for x, y, _ in points)}" fill="none" stroke="var({fill})" stroke-width="2"/>')
        for x, y, kept in points:
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="var({"" + fill if kept else "--surface"})" stroke="var({fill})" stroke-width="2"/>')
    parts += end_labels(stacks, values, rates, sx, sy, left + plot_w)
    description = ", ".join(f"{NAMES[stack]} holds {highest_held(values, stack) or 0:,} lookups a second" for stack in stacks)
    return "\n".join(svg_head(height, title, f"{title}. {description}.") + head + parts + ["</svg>"]) + "\n"


def end_labels(stacks, values, rates, sx, sy, right):
    """Each line's name at its last point, moved apart where two would overlap."""
    ends = sorted((sy(values[("rate", rates[-1])][stack]["p99_ns"] / NS_PER_MS), stack) for stack in stacks
                  if stack in values[("rate", rates[-1])])
    parts, last = [], -math.inf
    for y, stack in ends:
        y = max(y + 4, last + 14)
        last = y
        parts.append(f'<rect x="{right + 12}" y="{y - 9:.1f}" width="10" height="10" rx="2" fill="var({SLOTS[stack]})"/>')
        parts.append(f'<text class="row" x="{right + 27}" y="{y:.1f}">{NAMES[stack]}</text>')
    return parts


def summary(document, values, run):
    """A table of the values the charts draw, for the release's notes and the run's summary."""
    stacks = [stack for stack in SLOTS if stack in values.get(("closed", 128), {})]
    lines = ["| Resolver | Lookups a second at 128 in flight | CPU a lookup at 20,000/s | Peak memory at 128 in flight | Highest rate held |",
             "| --- | --- | --- | --- | --- |"]
    for stack in stacks:
        closed, rated = values[("closed", 128)][stack], values.get(("rate", 20_000), {}).get(stack)
        held_rate = highest_held(values, stack)
        lines.append(f"| {NAMES[stack]} | {closed['rate']:,.0f} | {microseconds(rated['cpu_ns'] / NS_PER_US) if rated else '-'} | "
                     f"{mebibytes(closed['rss_kib'] / 1024)} | {f'{held_rate:,}' if held_rate else 'none'} |")
    return "\n".join([versions(document) + ".", "", *lines, "", footer(document, run), ""])


def draw(source, out, run):
    document = json.loads(pathlib.Path(source).read_text())
    if document.get("format") != 1:
        raise SystemExit(f"chart.py: {source} is not run.py's format 1")
    values = medians(document)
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


def released(tag, tries=RELEASE_TRIES, pause_s=RELEASE_PAUSE_S):
    """Whether the release of `tag` exists, or comes to exist within `tries` checks."""
    for attempt in range(tries):
        if subprocess.run(["gh", "release", "view", tag, "--json", "tagName"], capture_output=True).returncode == 0:
            return True
        if attempt + 1 < tries:
            time.sleep(pause_s)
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


def sample():
    """A file as run.py writes it: three rounds of every row of the five resolvers."""
    values = []
    for index in range(3):
        for kind, load in [("closed", 1), ("closed", 16), ("closed", 128)] + [("rate", rate) for rate in (5_000, 20_000, 160_000)]:
            for slot, stack in enumerate(SLOTS):
                rate = load if kind == "rate" else 100_000 / (slot + 1)
                elapsed = 20_000 / min(rate, 60_000 / (slot + 1)) * NS_PER_S
                values.append({"stack": stack, "kind": kind, "load": load, "round": index, "lookups": 20_000,
                               "elapsed_ns": elapsed, "failures": 0, "p50_ns": 50_000 * (slot + 1),
                               "p99_ns": 200_000 * (slot + 1) * (1 if load < 160_000 else 50), "p999_ns": 0,
                               "max_ns": 0, "cpu_ns": 20_000 * 1_000 * (slot + 1 + index * index), "rss_kib": 2_048 * (slot + 1),
                               "version": {"go": "go1.27.4"}.get(stack, "1.0")})
    return {"format": 1, "date": "2026-12-10", "machine": "Neoverse-N2, 4 cores, Linux 6.11", "rounds": 3,
            "total": 20_000, "warm_up": 2_000, "in_flight_max": 128, "values": values}


def test():
    document = sample()
    values = medians(document)
    cocuyo = values[("rate", 5_000)]["cocuyo"]
    # The median of 1,000, 2,000 and 5,000 ns of CPU a lookup is 2,000, and their mean is not.
    assert math.isclose(cocuyo["cpu_ns"], 2_000), cocuyo["cpu_ns"]
    assert math.isclose(cocuyo["rate"], 5_000)
    # cocuyo's p99 is 0.2 ms at 5,000 and 20,000 a second, and 10 ms at 160,000.
    assert highest_held(values, "cocuyo") == 20_000
    # hickory's p99 is 1 ms, which is not under the bound.
    assert highest_held(values, "hickory") is None
    # Go reaches 15,000 of the 20,000 a second offered, under 95% of it.
    assert highest_held(values, "go") == 5_000
    # One failed lookup in one round, and the rate is not held.
    failed = sample()
    next(value for value in failed["values"] if value["stack"] == "cocuyo" and value["load"] == 20_000)["failures"] = 1
    assert highest_held(medians(failed), "cocuyo") == 5_000
    assert not held(160_000, values[("rate", 160_000)]["cocuyo"])
    # A p99 of 100 ms in one round of three leaves the median, and the rate stays held.
    outlier = sample()
    next(value for value in outlier["values"] if value["stack"] == "cocuyo" and value["load"] == 20_000)["p99_ns"] = 10**8
    assert highest_held(medians(outlier), "cocuyo") == 20_000
    # The others sort best first, whichever way a value wins, and not in the order they came.
    shuffled = {"cocuyo": 10, "go": 30, "c-ares": 20, "hickory": 40, "getaddrinfo": 5}
    rows = lambda lower_wins: re.findall(r'class="row"[^>]*>([^<]*)<',
                                         "".join(bars_panel(shuffled, "", (0, 0, 400), lower_wins, (str, ""))[0]))
    assert rows(True) == ["cocuyo", "glibc getaddrinfo", "c-ares", "Go net", "hickory-resolver"], rows(True)
    assert rows(False) == ["cocuyo", "hickory-resolver", "Go net", "c-ares", "glibc getaddrinfo"], rows(False)
    assert versions(document).startswith("cocuyo 1.0, c-ares 1.0, glibc 1.0, Go 1.27.4")
    throughput = throughput_chart(document, values, 7)
    assert "cocuyo 2.00×" in throughput and "run 7 of bench.yml" in throughput, throughput
    cpu = cpu_chart(document, values, None)
    assert "2.0 µs" in cpu and "1.50× cocuyo" in cpu, cpu
    latency = latency_chart(document, values, 7)
    assert latency.count("<polyline") == 5 and "cocuyo holds 20,000 lookups a second" in latency
    table = summary(document, values, 7)
    assert "| hickory-resolver | 12,000 | 6.0 µs | 10.0 MiB | none |" in table, table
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
            begin = time.monotonic()
            assert not released("v1.0.0", tries=2, pause_s=0.2)
            assert 0.2 <= time.monotonic() - begin < 0.4
            assert released("v1.0.0", tries=1, pause_s=0)
        finally:
            os.environ["PATH"] = path
        source = pathlib.Path(scratch, "rivals.json")
        source.write_text(json.dumps(document))
        draw(source, pathlib.Path(scratch, "out"), 7)
        assert sorted(path.name for path in pathlib.Path(scratch, "out").iterdir()) == \
            ["cpu.svg", "latency.svg", "memory.svg", "rivals.json", "summary.md", "throughput.svg"]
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

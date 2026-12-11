"""The SVG charts of the rivals' comparison, drawn from chart_values.py (bench/rivals/README.md).
Each color is a CSS variable with a value for GitHub's light theme and one for its dark theme."""
import math
from typing import NamedTuple

from chart_values import (BOUND_MS, FLOOR, MEASURES, NAMES, NS_PER_MS, NS_PER_US, REACHED_SHARE, RESOLVERS,
                          first_behind, floor_fault, footer, held, held_text, latency_rates, mebibytes, microseconds,
                          ratio, ratio_text, versions)

# Each chart draws cocuyo in blue and every other resolver in gray, with each one's name beside
# its mark. Five hues on one plot fail a check of every pair: orange and yellow, and orange and
# pink, are hard to tell apart even with full color vision. The floor is dashed and gray.
# The names beside a cross, where the room between two rates is small.
SHORT = {"cocuyo": "cocuyo", "c-ares": "c-ares", "getaddrinfo": "glibc", "go": "Go", "hickory": "hickory",
         FLOOR: "floor"}
THROUGHPUT_LOADS = (1, 16, 128)
CPU_RATES = (5_000, 20_000)
MEMORY_NAMES = (2_000, 20_000)
CACHES = ("The caches: cocuyo 8,192 answers, hickory-resolver 8,192 answers, c-ares no limit it states, "
          "Go and glibc none.")
WIDTH, PAD, GAP = 840, 24, 8
STYLE = '''<style>
svg { --surface:#fcfcfb; --ink:#0b0b0b; --ink2:#52514e; --muted:#8a8984; --grid:#e4e3df; --other:#a3a29c;
  --s1:#2a78d6; }
@media (prefers-color-scheme: dark) {
  svg { --surface:#1a1a19; --ink:#f0efec; --ink2:#c3c2b7; --muted:#8f8e86; --grid:#33332f; --other:#6b6a64;
    --s1:#3987e5; }
}
text { font-family: -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; fill: var(--ink); }
.title { font-size: 16px; font-weight: 600; }
.sub { font-size: 12.5px; fill: var(--ink2); }
.panel { font-size: 14px; font-weight: 600; }
.row { font-size: 12.5px; fill: var(--ink2); }
.end { font-size: 12.5px; fill: var(--ink2); paint-order: stroke; stroke: var(--surface); stroke-width: 5px;
  stroke-linejoin: round; }
.val { font-size: 11px; font-weight: 600; }
.tick { font-size: 11px; fill: var(--muted); }
</style>'''
# The size in px of a value's text and of a row's text, and a width for each character no font of
# the chart's list draws wider.
VALUE_PX, ROW_PX, EM_PER_CHARACTER = 11, 12.5, 0.62


def text_width(text, px=VALUE_PX):
    return len(text) * px * EM_PER_CHARACTER


def svg_head(height, title, description):
    return [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height:.0f}" width="{WIDTH}" '
            f'height="{height:.0f}" role="img" aria-labelledby="t d">', f'<title id="t">{title}</title>',
            f'<desc id="d">{description}</desc>', STYLE,
            f'<rect width="{WIDTH}" height="{height:.0f}" rx="8" fill="var(--surface)"/>']


def heading(title, lines):
    parts, y = [f'<text class="title" x="{PAD}" y="34">{title}</text>'], 56
    for line in lines:
        parts.append(f'<text class="sub" x="{PAD}" y="{y}">{line}</text>')
        y += 18
    return parts, y


def preamble(document, run, rules):
    """The lines under each title: the versions, the chart's own rules and the run."""
    return [versions(document) + ".", *rules, footer(document, run)]


def nice_step(high, ticks_max):
    """The smallest of 1, 2 and 5 times a power of ten that marks [0, high] with ticks_max ticks."""
    power = 10 ** math.floor(math.log10(high / ticks_max))
    for factor in (1, 2, 5, 10):
        if high / (factor * power) <= ticks_max:
            return factor * power
    return 10 * power


def ladder(low, high):
    """Each of 1, 2 and 5 times a power of ten in [low, high]."""
    found = []
    for power in range(math.floor(math.log10(low)), math.ceil(math.log10(high)) + 1):
        found += [factor * 10.0 ** power for factor in (1, 2, 5) if low <= factor * 10.0 ** power <= high]
    return found


def ladder_around(low, high):
    """The largest step of the ladder at most `low`, and the smallest at least `high`."""
    steps = ladder(10 ** math.floor(math.log10(low)), 10 ** math.ceil(math.log10(high)))
    return max(step for step in steps if step <= low), min(step for step in steps if step >= high)


def bar(x, y, width, height, fill):
    """A bar anchored at x whose far end is rounded."""
    width = max(width, 1)
    radius = min(4, width / 2)
    return (f'<path d="M{x},{y} h{width - radius:.1f} a{radius},{radius} 0 0 1 {radius},{radius} '
            f'v{height - 2 * radius} a{radius},{radius} 0 0 1 {-radius},{radius} h{-(width - radius):.1f} z" '
            f'fill="var({fill})"/>')


def whisker(x1, x2, y):
    """The range of the rounds across a bar: a line with a cap of 8 px at each end, or nothing where
    the range is shorter than a cap. There the two caps read as a letter H before the bar's value."""
    if x2 - x1 < 8:
        return []
    line = 'stroke="var(--ink)" stroke-width="1.5"'
    return [f'<line x1="{x1:.1f}" y1="{y:.1f}" x2="{x2:.1f}" y2="{y:.1f}" {line}/>'] + [
        f'<line x1="{x:.1f}" y1="{y - 4:.1f}" x2="{x:.1f}" y2="{y + 4:.1f}" {line}/>' for x in (x1, x2)]


def bars_panel(stacks, floor, label, place, unit):
    """One panel of a measure where less wins, best first: cocuyo in blue and the others in gray. A
    bar is the median, and its whisker the range of the rounds. The column at the right gives each
    resolver's value over cocuyo's within each round. A dashed line marks the floor. `stacks` holds
    {stack: (Spread, ratio Spread or None)}."""
    left, y0, panel_w = place
    bar_h, bar_gap, label_w, ratio_w = 18, 9, 140, 150
    bar_left, room, right = left + label_w, panel_w - label_w - ratio_w, left + panel_w
    order = sorted(stacks, key=lambda stack: stacks[stack][0].mid)
    labels = {stack: unit(stacks[stack][0].mid) for stack in order}
    scale = min((room - 6 - text_width(labels[stack])) / stacks[stack][0].high for stack in order)
    if floor is not None:
        scale = min(scale, (room - text_width(floor_label(floor, unit))) / floor.mid)
    rows_y = y0 + 40
    axis_y = rows_y + len(order) * (bar_h + bar_gap)
    parts = [f'<text class="panel" x="{left}" y="{y0 + 14}">{label}</text>',
             f'<text class="tick" x="{right}" y="{rows_y - 6}" text-anchor="end">vs cocuyo, in each round</text>']
    parts += ticks(bar_left, room, scale, (rows_y - 4, axis_y - bar_gap + 4), unit(0).split()[-1])
    for row, stack in enumerate(order):
        (value, over), y = stacks[stack], rows_y + row * (bar_h + bar_gap)
        middle = y + bar_h / 2
        parts.append(f'<text class="row" x="{bar_left - 8}" y="{middle + 4:.1f}" text-anchor="end">{NAMES[stack]}</text>')
        parts.append(bar(bar_left, y, value.mid * scale, bar_h, "--s1" if stack == "cocuyo" else "--other"))
        parts += whisker(bar_left + value.low * scale, bar_left + value.high * scale, middle)
        parts.append(f'<text class="val" x="{bar_left + value.high * scale + 6:.1f}" y="{middle + 4:.1f}">{labels[stack]}</text>')
        if over is not None:
            parts.append(f'<text class="val" x="{right}" y="{middle + 4:.1f}" text-anchor="end">{ratio_text(over)}</text>')
    if floor is not None:
        x = bar_left + floor.mid * scale
        parts.append(f'<line x1="{x:.1f}" y1="{rows_y - 14}" x2="{x:.1f}" y2="{axis_y - bar_gap + 4}" '
                     'stroke="var(--muted)" stroke-width="1.5" stroke-dasharray="4 3"/>')
        parts.append(f'<text class="tick" x="{x + 4:.1f}" y="{rows_y - 6}">{floor_label(floor, unit)}</text>')
    return parts, axis_y + 16


def floor_label(floor, unit):
    return f"{NAMES[FLOOR]}: {unit(floor.mid)}"


def ticks(bar_left, room, scale, span, unit_name):
    """The value axis of a bar panel: grid lines at a round step, the last named with its unit."""
    top, bottom = span
    step = nice_step(room / scale, 4)
    marks = [index * step for index in range(int(room / scale / step) + 1) if index * step * scale <= room - 20]
    parts = []
    for mark in marks:
        x = bar_left + mark * scale
        text = f"{mark:,g} {unit_name}" if mark == marks[-1] else f"{mark:,g}"
        parts.append(f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{bottom}" stroke="var(--grid)" stroke-width="1"/>')
        parts.append(f'<text class="tick" x="{x:.1f}" y="{bottom + 12}" text-anchor="middle">{text}</text>')
    return parts


def bars_chart(panels, unit, title, lines, description):
    """Panels of bars, one under another. `panels` holds (label, stacks, the floor's Spread or None)."""
    head, top = heading(title, lines)
    parts, y = [], top
    for label, stacks, floor in panels:
        drawn, y = bars_panel(stacks, floor, label, (PAD, y + GAP, WIDTH - 2 * PAD), unit)
        parts += drawn
    return "\n".join(svg_head(y + 12, title, description) + head + parts + ["</svg>"]) + "\n"


def panel_of(row, measure, divisor):
    """A row's resolvers, each with its measure and its ratio to cocuyo's, and the floor's measure."""
    ours = row.get("cocuyo")
    stacks = {stack: (value[measure].over(divisor), ratio(value, ours, measure) if ours and stack != "cocuyo" else None)
              for stack, value in row.items() if stack != FLOOR}
    return stacks, row[FLOOR][measure].over(divisor) if FLOOR in row else None


def described(panels, unit):
    return "; ".join(f"{label}: " + ", ".join(f"{NAMES[stack]} {unit(value.mid)}" for stack, (value, _) in stacks.items())
                     for label, stacks, _ in panels)


def cpu_chart(document, values, run):
    panels = [(f"{rate:,} lookups a second offered", *panel_of(values[("rate", rate)], "cpu_ns", NS_PER_US))
              for rate in CPU_RATES if ("rate", rate) in values]
    rules = ["Each resolver runs on one core. The time counts each thread of the client's process. Less is better."]
    title = "CPU time a lookup, at a fixed rate"
    return bars_chart(panels, microseconds, title, preamble(document, run, rules), described(panels, microseconds))


def memory_chart(document, values, run):
    panels = [(f"{count:,} names asked", *panel_of(values[("names", count)], "rss_kib", 1024))
              for count in MEMORY_NAMES if ("names", count) in values]
    rules = ["Each resolver asks for distinct names, one at a time. The value is the program's peak resident "
             "memory, VmHWM.", CACHES + " Less is better."]
    title = "Peak memory, by the names asked"
    return bars_chart(panels, mebibytes, title, preamble(document, run, rules), described(panels, mebibytes))


class Axes(NamedTuple):
    """A plot with a log scale on each axis."""
    left: float
    top: float
    width: float
    height: float
    x_span: tuple
    y_span: tuple

    def x(self, value):
        low, high = self.x_span
        return self.left + math.log(value / low) / math.log(high / low) * self.width

    def y(self, value):
        low, high = self.y_span
        assert low <= value <= high, (value, self.y_span)
        return self.top + self.height - math.log(value / low) / math.log(high / low) * self.height


def grid(axes, x_marks, y_marks, x_text, y_text):
    parts = []
    for mark in y_marks:
        parts.append(f'<line x1="{axes.left}" y1="{axes.y(mark):.1f}" x2="{axes.left + axes.width}" y2="{axes.y(mark):.1f}" '
                     'stroke="var(--grid)" stroke-width="1"/>')
        parts.append(f'<text class="tick" x="{axes.left - 6}" y="{axes.y(mark) + 4:.1f}" text-anchor="end">{y_text(mark)}</text>')
    bottom = axes.top + axes.height
    for mark in x_marks:
        parts.append(f'<text class="tick" x="{axes.x(mark):.1f}" y="{bottom + 16}" text-anchor="middle">{x_text(mark)}</text>')
    return parts


def stroke(stack):
    """A line's color, and its dash for the floor."""
    if stack == FLOOR:
        return "--muted", ' stroke-dasharray="6 4"'
    return ("--s1" if stack == "cocuyo" else "--ink2"), ""


def line(axes, points, stack):
    """A thin line through the medians, a small dot in the line's color for each round, and a ring at
    each median, filled where the point is. `points` holds (x, Spread, filled, each round's value)."""
    color, dash = stroke(stack)
    path = " ".join(f"{axes.x(x):.1f},{axes.y(value.mid):.1f}" for x, value, _, _ in points)
    parts = [f'<polyline points="{path}" fill="none" stroke="var({color})" stroke-width="1.5" stroke-opacity="0.7"{dash}/>']
    for x, _, _, each in points:
        parts += [f'<circle cx="{axes.x(x):.1f}" cy="{axes.y(number):.1f}" r="2" fill="var({color})" fill-opacity="0.6"/>'
                  for number in each]
    for x, value, filled, _ in points:
        inside = color if filled else "--surface"
        ring = "--surface" if filled else color
        parts.append(f'<circle cx="{axes.x(x):.1f}" cy="{axes.y(value.mid):.1f}" r="4.5" fill="var({inside})" '
                     f'stroke="var({ring})" stroke-width="2"/>')
    return parts


def end_labels(ends):
    """Each line's name right of its last point, moved apart where two lines end at one x and their
    names would overlap. `ends` holds (x, y, text)."""
    parts, groups = [], {}
    for x, y, text in ends:
        groups.setdefault(round(x, 1), []).append((y, text))
    for x, group in sorted(groups.items()):
        last = -math.inf
        for y, text in sorted(group):
            y = max(y + 4, last + 15)
            last = y
            parts.append(f'<text class="end" x="{x + 9:.1f}" y="{y:.1f}">{text}</text>')
    return parts


def per_second(rate):
    return f"{rate / 1000:,.0f}k/s" if rate >= 10_000 else f"{rate / 1000:,.1f}k/s"


def each_round(value, measure, divisor=1):
    return [MEASURES[measure](row) / divisor for _, row in sorted(value["rounds"].items())]


def throughput_chart(document, values, run):
    loads = [load for load in THROUGHPUT_LOADS if ("closed", load) in values]
    stacks = [stack for stack in (*RESOLVERS, FLOOR) if all(stack in values[("closed", load)] for load in loads)]
    rules = ["Each resolver runs on one core, and starts a lookup as soon as one ends. A small dot is one round, "
             "and a ring the median."]
    title = "Lookups a second, by the lookups in flight"
    head, top = heading(title, preamble(document, run, rules))
    each = {(stack, load): each_round(values[("closed", load)][stack], "rate") for load in loads for stack in stacks}
    numbers = [number for found in each.values() for number in found]
    y_span = ladder_around(min(numbers), max(numbers))
    axes = Axes(PAD + 56, top + 16, WIDTH - 2 * PAD - 56 - 190, 260, (loads[0], loads[-1]), y_span)
    parts = grid(axes, loads, ladder(*y_span), str, per_second)
    parts.append(f'<text class="tick" x="{axes.left + axes.width}" y="{axes.top + axes.height + 32}" '
                 'text-anchor="end">lookups in flight</text>')
    ends = []
    for stack in reversed(stacks):
        points = [(load, values[("closed", load)][stack]["rate"], True, each[(stack, load)]) for load in loads]
        parts += line(axes, points, stack)
        ends.append((axes.x(loads[-1]), axes.y(points[-1][1].mid), f"{NAMES[stack]} {per_second(points[-1][1].mid)}"))
    parts += end_labels(ends)
    description = ", ".join(text for _, _, text in sorted(ends, key=lambda end: end[1])) + f" with {loads[-1]} in flight"
    height = axes.top + axes.height + 44
    return "\n".join(svg_head(height, title, f"{title}. {description}.") + head + parts + ["</svg>"]) + "\n"


def latency_marks(offered, values, stack):
    """A stack's points, at each rate it reached below the first rate it did not, and that rate or
    None. Its line ends where it fell behind."""
    behind = first_behind(values, stack)
    points = []
    for rate in offered:
        if behind is not None and rate >= behind:
            break
        value = values[("rate", rate)][stack]
        points.append((rate, value["p99_ns"].over(NS_PER_MS), held(value), [number / NS_PER_MS for number in value["p99_each"]]))
    return points, behind


def latency_chart(document, values, run):
    """The p99 at each rate below the floor's fault, or, where fewer than two rates remain, a chart
    that says why it is not drawn."""
    fault = floor_fault(values)
    offered = latency_rates(values)
    if not offered:
        return latency_withheld(document, run, fault)
    stacks = [stack for stack in (*RESOLVERS, FLOOR) if any(stack in values[("rate", rate)] for rate in offered)]
    marks = {stack: latency_marks(offered, values, stack) for stack in stacks}
    rules = [f"At most {document['in_flight_max']} lookups in flight. A latency counts from when its lookup is due. "
             "A small dot is one round that reached the rate."]
    if fault is not None:
        rules.append(f"Rates from {fault:,} a second are not drawn: with no resolver, raw UDP had a p99 over "
                     f"{BOUND_MS:g} ms there, which measures the machine.")
    title = f"p99 latency at each rate offered, with the bound of {BOUND_MS:g} ms"
    head, top = heading(title, preamble(document, run, rules))
    numbers = [number for points, _ in marks.values() for _, _, _, each in points for number in each]
    # The plot runs from the lowest round to the highest, and above the bound with room for its line.
    y_span = ladder_around(min(numbers), max(max(numbers), BOUND_MS * 1.5))
    behind = {}
    for stack in stacks:
        # A stack that fell behind past the last rate drawn has no cross.
        if marks[stack][1] is not None and marks[stack][1] <= offered[-1]:
            behind.setdefault(marks[stack][1], []).append(stack)
    # A strip above the plot holds a cross for each stack at the first rate it fell behind, one
    # under another where two fell behind at one rate.
    strip_top = top + 12
    strip = max((len(group) for group in behind.values()), default=0) * 14
    axes = Axes(PAD + 56, strip_top + strip + 14, WIDTH - 2 * PAD - 56 - 150, 240, (offered[0], offered[-1]), y_span)
    parts = grid(axes, offered, ladder(*y_span), lambda rate: f"{rate / 1000:g}k", lambda ms: f"{ms:g} ms" if ms < 1000 else f"{ms / 1000:g} s")
    parts.append(f'<line x1="{axes.left}" y1="{axes.y(BOUND_MS):.1f}" x2="{axes.left + axes.width}" y2="{axes.y(BOUND_MS):.1f}" '
                 'stroke="var(--ink2)" stroke-width="1" stroke-dasharray="4 3"/>')
    parts.append(f'<text class="tick" x="{axes.left + axes.width}" y="{axes.top + axes.height + 32}" '
                 'text-anchor="end">lookups a second offered</text>')
    if behind:
        parts.append(f'<text class="tick" x="{axes.left - 6}" y="{strip_top + 11}" text-anchor="end">fell behind</text>')
    for rate, group in behind.items():
        for row, stack in enumerate(group):
            y = strip_top + 7 + row * 14
            parts += cross(axes.x(rate), y, stroke(stack)[0])
            parts.append(f'<text class="tick" x="{axes.x(rate) + 8:.1f}" y="{y + 4:.1f}">{SHORT[stack]}</text>')
    ends = []
    for stack in reversed(stacks):
        points = marks[stack][0]
        if points:
            parts += line(axes, points, stack)
            ends.append((axes.x(points[-1][0]), axes.y(points[-1][1].mid), NAMES[stack]))
    parts += end_labels(ends)
    legend_y = axes.top + axes.height + 56
    parts += legend(PAD, legend_y)
    description = ", ".join(f"{NAMES[stack]} holds {held_text(values, stack)} lookups a second" for stack in stacks)
    return "\n".join(svg_head(legend_y + 3 * 18, title, f"{title}. {description}.") + head + parts + ["</svg>"]) + "\n"


def latency_withheld(document, run, rate):
    """The latency chart of a run in which the floor held fewer than two rates below its fault."""
    assert rate is not None
    title = "p99 latency at each rate offered: not drawn for this run"
    lines = [f"With no resolver, raw UDP queries had a p99 over {BOUND_MS:g} ms at {rate:,} lookups a second.",
             "That p99 measures the machine and not a resolver, so this run draws no latency chart.",
             footer(document, run)]
    head, top = heading(title, lines)
    return "\n".join(svg_head(top + 4, title, f"{title}. {lines[0]}") + head + ["</svg>"]) + "\n"


def cross(x, y, color):
    line_style = f'stroke="var({color})" stroke-width="2.5" stroke-linecap="round"'
    return [f'<line x1="{x - 4:.1f}" y1="{y - 4:.1f}" x2="{x + 4:.1f}" y2="{y + 4:.1f}" {line_style}/>',
            f'<line x1="{x - 4:.1f}" y1="{y + 4:.1f}" x2="{x + 4:.1f}" y2="{y - 4:.1f}" {line_style}/>']


def legend(x, y):
    """What each mark of the latency chart means."""
    meanings = [f"Held: every lookup answered, {REACHED_SHARE:.0%} of the rate reached, and the p99 under {BOUND_MS:g} ms.",
                f"Reached: {REACHED_SHARE:.0%} of the rate in most rounds, but a lookup failed or the p99 is over {BOUND_MS:g} ms.",
                f"Fell behind: under {REACHED_SHARE:.0%} of the rate in most rounds. The line ends, as its p99 measures a backlog."]
    parts = []
    for row, meaning in enumerate(meanings):
        cy = y + row * 18 - 4
        if row == 0:
            parts.append(f'<circle cx="{x + 5}" cy="{cy}" r="4.5" fill="var(--ink2)"/>')
        elif row == 1:
            parts.append(f'<circle cx="{x + 5}" cy="{cy}" r="4" fill="var(--surface)" stroke="var(--ink2)" stroke-width="2"/>')
        else:
            parts += cross(x + 5, cy, "--ink2")
        parts.append(f'<text class="row" x="{x + 18}" y="{y + row * 18}">{meaning}</text>')
    return parts

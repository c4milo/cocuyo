"""The values bench/rivals/chart.py draws: each measure's median and range over the rounds, each
resolver's value over cocuyo's within each round, and the rules that say whether a resolver reached
or held a rate (bench/rivals/README.md)."""
import statistics
from typing import NamedTuple

RESOLVERS = ("cocuyo", "c-ares", "getaddrinfo", "go", "hickory")
FLOOR = "floor"
NAMES = {"cocuyo": "cocuyo", "c-ares": "c-ares", "getaddrinfo": "glibc getaddrinfo", "go": "Go net",
         "hickory": "hickory-resolver", FLOOR: "UDP, no resolver"}
# A round reaches a rate when its client answered 95% of the rate. A rate is reached when more than
# half of the rounds reached it, and its p99 is then the median of those rounds' p99. Under 95%,
# the p99 measures the backlog the row built, so no chart draws it. A rate is held when it is
# reached, no lookup failed in a round that reached it, and the p99 is under the bound.
REACHED_SHARE = 0.95
BOUND_MS = 1.0
# A row in which the responder used more of its core than this may measure the responder and not
# the client. The summary names each such row of a resolver.
RESPONDER_BUSY_MAX = 0.7
NS_PER_S, NS_PER_US, NS_PER_MS = 1e9, 1e3, 1e6
FORMAT = 3
# Each measure of one round's row.
MEASURES = {
    "rate": lambda value: value["lookups"] * NS_PER_S / value["elapsed_ns"],
    "cpu_ns": lambda value: value["cpu_ns"] / value["lookups"],
    "rss_kib": lambda value: value["rss_kib"],
}


class Spread(NamedTuple):
    """A measure over the rounds: the median, the least and the most."""
    mid: float
    low: float
    high: float

    def over(self, divisor):
        """The spread in a larger unit."""
        return Spread(self.mid / divisor, self.low / divisor, self.high / divisor)


def spread(numbers):
    numbers = list(numbers)
    return Spread(statistics.median(numbers), min(numbers), max(numbers))


def summarize(document):
    """{(kind, load): {stack: {measure: Spread, ...}}}, with each round's row under "rounds"."""
    grouped = {}
    for value in document["values"]:
        grouped.setdefault((value["kind"], value["load"]), {}).setdefault(value["stack"], []).append(value)
    return {row: {stack: measures(row, rounds, document["rounds"]) for stack, rounds in stacks.items()}
            for row, stacks in grouped.items()}


def reached_in(rate, value):
    """Whether one round's row answered REACHED_SHARE of the rate."""
    return MEASURES["rate"](value) >= REACHED_SHARE * rate


def measures(row, rounds, count):
    """One stack's measures in one row, over its rounds. A round that did not run the row, because
    its client fell behind a lower rate, did not reach it."""
    kind, load = row
    middle = {key: spread(measure(value) for value in rounds) for key, measure in MEASURES.items()}
    middle["rounds"] = {value["round"]: value for value in rounds}
    middle["failures"] = max(value["failures"] for value in rounds)
    busy = [value["responder_busy"] for value in rounds if value.get("responder_busy") is not None]
    if busy:
        middle["responder_busy"] = spread(busy)
    if kind == "rate":
        kept = [value for value in rounds if reached_in(load, value)]
        middle["reached"] = 2 * len(kept) > count
        if kept:
            middle["p99_ns"] = spread(value["p99_ns"] for value in kept)
            middle["p99_each"] = sorted(value["p99_ns"] for value in kept)
            middle["failures"] = max(value["failures"] for value in kept)
    return middle


def reached(value):
    return value.get("reached", False)


def held(value):
    return reached(value) and value["failures"] == 0 and value["p99_ns"].mid < BOUND_MS * NS_PER_MS


def ratio(value, ours, measure):
    """A stack's measure over cocuyo's within each round the two both ran, as a Spread, or None."""
    shared = sorted(set(value["rounds"]) & set(ours["rounds"]))
    if not shared:
        return None
    return spread(MEASURES[measure](value["rounds"][index]) / MEASURES[measure](ours["rounds"][index])
                  for index in shared)


def ratio_text(value):
    """A ratio as the charts print it: the median, then the range of the rounds, each with at least
    two significant digits under 10. One digit printed 0.066 and 0.074 as 0.1."""
    digits = 0 if value.mid >= 10 else 1 if value.mid >= 1 else 2 if value.mid >= 0.1 else 3
    return f"{value.mid:.{digits}f}× ({value.low:.{digits}f}–{value.high:.{digits}f})"


def rates(values):
    return sorted(load for kind, load in values if kind == "rate")


def highest_held(values, stack):
    """The highest rate the stack held with every lower rate held too, or None."""
    best = None
    for rate in rates(values):
        value = values[("rate", rate)].get(stack)
        if value is None or not held(value):
            break
        best = rate
    return best


def held_text(values, stack):
    """The highest rate held, as the summary says it: the top rate held is a lower bound."""
    rate = highest_held(values, stack)
    if rate is None:
        return "none"
    return f"{rate:,} or more" if rate == rates(values)[-1] else f"{rate:,}"


def first_behind(values, stack):
    """The lowest rate the stack did not reach, or None. A rate no round of the stack ran, because
    each round fell behind a lower one, was not reached either."""
    for rate in rates(values):
        value = values[("rate", rate)].get(stack)
        if value is None or not reached(value):
            return rate
    return None


def floor_fault(values):
    """The lowest rate the floor reached and did not hold, or None. A p99 over the bound with no
    resolver measures the machine, not a resolver."""
    for rate in rates(values):
        value = values[("rate", rate)].get(FLOOR)
        if value is not None and reached(value) and not held(value):
            return rate
    return None


def latency_rates(values):
    """The rates the latency chart draws: each rate below the floor's fault. The chart is drawn only
    where two or more remain, and the list is empty otherwise."""
    fault = floor_fault(values)
    drawn = [rate for rate in rates(values) if fault is None or rate < fault]
    return drawn if len(drawn) >= 2 else []


def responder_busy_most(values):
    """The most of its core the responder used in any row, or None where it was not read."""
    shares = [value["responder_busy"].high for stacks in values.values() for value in stacks.values()
              if "responder_busy" in value]
    return max(shares) if shares else None


def responder_bound(values):
    """Each row of a resolver in which the responder used more than RESPONDER_BUSY_MAX of its core.
    The floor's rows are left out: the floor measures the responder's own limit."""
    return [(stack, kind, load) for (kind, load), stacks in sorted(values.items()) for stack, value in stacks.items()
            if stack != FLOOR and "responder_busy" in value and value["responder_busy"].mid > RESPONDER_BUSY_MAX]


def versions(document):
    found = {}
    for value in document["values"]:
        found.setdefault(value["stack"], value["version"])
    words = {"cocuyo": "cocuyo {}", "c-ares": "c-ares {}", "getaddrinfo": "glibc {}", "go": "Go {}",
             "hickory": "hickory-resolver {}"}
    return ", ".join(words[stack].format(found[stack].removeprefix("go")) for stack in RESOLVERS if stack in found)


def footer(document, run):
    where = f"run {run} of bench.yml" if run else "one run"
    rounds = "One round" if document["rounds"] == 1 else f"{document['rounds']} rounds"
    return f"{rounds}, {where}, {document['machine']}, {document['date']}."


def microseconds(value):
    return f"{value:,.1f} µs" if value < 10 else f"{value:,.0f} µs"


def mebibytes(value):
    return f"{value:,.1f} MiB"


def summary(document, values, run):
    """A table of the values the charts draw, for the release's notes and the run's summary."""
    lines = ["| Resolver | Lookups a second, 128 in flight | CPU a lookup, 20,000/s | Peak memory, 20,000 names "
             "| Highest rate held |", "| --- | --- | --- | --- | --- |"]
    for stack in (*RESOLVERS, FLOOR):
        closed = values.get(("closed", 128), {}).get(stack)
        if closed is None:
            continue
        rated = values.get(("rate", 20_000), {}).get(stack)
        named = values.get(("names", 20_000), {}).get(stack)
        cpu = microseconds(rated["cpu_ns"].mid / NS_PER_US) if rated else "-"
        memory = mebibytes(named["rss_kib"].mid / 1024) if named else "-"
        lines.append(f"| {NAMES[stack]} | {closed['rate'].mid:,.0f} | {cpu} | {memory} | {held_text(values, stack)} |")
    notes = ["Each value is the median of the rounds."]
    busy = responder_busy_most(values)
    if busy is not None:
        notes.append(f"The responder used at most {busy:.0%} of its core in any row.")
    bound = responder_bound(values)
    if bound:
        notes.append(f"The responder used more than {RESPONDER_BUSY_MAX:.0%} of its core in these rows, which may "
                     "measure the responder: " + ", ".join(f"{NAMES[stack]} {kind} {load:,}" for stack, kind, load in bound) + ".")
    fault = floor_fault(values)
    if fault is not None:
        cut = "the latency chart stops below that rate" if latency_rates(values) else "this run draws no latency chart"
        notes.append(f"With no resolver, the p99 was over {BOUND_MS:g} ms at {fault:,} lookups a second. That p99 "
                     f"measures the machine, so {cut}.")
    return "\n".join([versions(document) + ".", "", *lines, "", " ".join(notes), "", footer(document, run), ""])

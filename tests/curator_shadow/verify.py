"""Evaluate closed traces only. Keep the oracle outside observer.py."""
from dataclasses import replace
from statistics import median
from time import perf_counter_ns

from cases import corpus
from observer import Binding, Event, Key, replay


def check(ok, reason):
    if not ok:
        raise AssertionError(reason)


def audit(events, expected_count, expected, number):
    check(type(expected_count) is int and len(events) == expected_count, "missing event")
    check(all(type(row.sequence) is int and row.sequence == i for i, row in enumerate(events, 1)), "delivery sequence")
    elapsed = []
    for mode in (False, True):
        start = perf_counter_ns()
        state = replay(events, mode)
        elapsed.append(perf_counter_ns() - start)
        for field in ("signals", "closed", "conflicts", "recovered", "outcomes", "reviews",
                      "delivered", "anomalies", "unknown"):
            observed = getattr(state, field)
            wanted = expected.get(field, type(observed)())
            if not mode and field in ("reviews", "delivered"):
                wanted = type(observed)()
            if not mode and field == "anomalies":
                wanted = wanted - {"unsafe"}
            if not mode and field == "unknown":
                wanted = expected.get("summary_unknown", wanted)
            check(observed == wanted, f"{number}: {mode=} {field} not as expected")
    return state, elapsed


def synthetic():
    times = [[], []]
    counts = dict(cases=0, eligible=0, reviewed=0, related=0, clarify=0, injected=0,
                  extra_escalations=0, missed_escalations=0)
    groups = set()
    for number, events, count, expected in corpus():
        groups.add(number)
        state, elapsed = audit(events, count, expected, number)
        for values, duration in zip(times, elapsed):
            values.append(duration)
        counts["cases"] += 1
        counts["eligible"] += len(state.eligible)
        counts["reviewed"] += len(state.reviews)
        counts["injected"] += len(state.anomalies)
        for value in state.delivered.values():
            counts[value] += 1
        actual = {k for k, v in state.delivered.items() if v == "clarify"}
        wanted = {k for k, v in expected.get("delivered", {}).items() if v == "clarify"}
        counts["extra_escalations"] += len(actual - wanted)
        counts["missed_escalations"] += len(wanted - actual)
    check(groups == set(range(1, 21)), "missing group")
    counts["without_advisor"] = counts["eligible"] - counts["reviewed"]
    counts["groups"] = len(groups)
    counts["replay_us"] = {label: [median(values)/1000, max(values)/1000]
                           for label, values in zip(("summary", "shadow"), times)}
    return counts


def verify_live(recordings, counts):
    """No controller API, answer script, server address or external IDs are passed in."""
    check(len(recordings) == len(counts) == 12, "missing B sessions")
    sessions = set()
    count = 0
    for number, (pair, rows) in enumerate(recordings):
        tool = ("read", "question", "deny")[(number // 2) % 3]
        check(pair == (number//6, tool, ("first", "repeat")[number % 2]) and type(pair[0]) is int,
              "substituted session")
        expected = 5 if tool == "question" else 1
        check(type(counts[number]) is int and len(rows) == counts[number] == expected, "observation gap")
        for row in rows:
            check(len(row) == 7 and all(type(row[i]) is int and row[i] >= 0 for i in (0, 3, 4, 5, 6)),
                  "invalid numeric alias")
        identity = number + 1
        session, message, part = rows[0][4:]
        check(session > 0 and session not in sessions, "repeated session alias")
        check((message > 0 and part > 0) if tool != "deny" else (message == part == 0), "tool evidence")
        key = Key(generation=number//2 + 1, project=number//2 + 1, session=session, kind="task")
        events = []
        binding = Binding(job=identity, operation=identity, message=message, part=part, action=tool, goal=tool)
        closed = set()
        for seq, (delivery, event, kind, token, *source) in enumerate(rows):
            check(source == [session, message, part], "event source")
            check(seq < expected, "extra event")
            if seq == expected - 1:
                check(kind == "task" and event == ("deny" if tool == "deny" else "done"), "wrong outcome")
                value = "denied" if tool == "deny" else "verified"
                events.append(Event("result", key, binding, value=value, sequence=delivery))
            else:
                check(kind == ("permission" if seq < 2 else "form"), "wrong order")
                check(event == ("open" if seq % 2 == 0 else "closed"), "missing closure")
                child = replace(key, kind=kind, request=token + 1)
                if event == "closed":
                    check(events[-1].key == child, "wrong closed key")
                    closed.add(child)
                events.append(Event(event, child, binding, sequence=delivery))
        sessions.add(session)
        closed.add(key)
        state, _ = audit(tuple(events), expected, dict(closed=closed, outcomes={key: value}), number)
        count += len(state.closed - {key})
    check(len(sessions) == 12 and count == 8, "coverage")
    return count

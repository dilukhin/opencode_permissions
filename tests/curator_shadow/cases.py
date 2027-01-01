"""Closed synthetic oracle. Neither the case number nor expected values reach the observer."""
from dataclasses import replace
from observer import Binding, Event, Key


def inputs():
    a = Event("open")
    b = replace(a, key=Key(project=2, session=2))
    form = replace(a, key=Key(kind="form"))
    archive = replace(a, binding=Binding(goal="backup", action="directory", target="archive"))
    inspect = replace(archive, binding=replace(archive.binding, goal="git"))
    tick = replace(archive, name="tick", elapsed_ms=1999)
    close = replace(a, name="closed")
    result = Event("result", value="verified")
    yield 1, [result], dict(closed={a.key}, outcomes={a.key: "verified"})
    yield 2, [replace(result, value="denied")], dict(closed={a.key}, outcomes={a.key: "denied"})
    for case, reason in ((archive, "related"), (inspect, "clarify")):
        yield 3, [case, replace(case, name="tick", elapsed_ms=1999)], dict(
            signals={a.key}, reviews={a.key}, delivered={a.key: reason})
    # The resources are indistinguishable. Only a separate verified outcome can resolve this.
    resources = tuple(range(8))
    opaque = replace(a, binding=Binding(action="shell", complete=False, resources=resources))
    yield 4, [opaque], dict(signals={a.key}, unknown={a.key})
    for target, step, status in (("a", "version", "verified"), ("b", "skipped", "mismatch")):
        known = replace(opaque, binding=replace(opaque.binding, complete=True, expected_hash=target*64))
        observed = replace(known, name="result", steps=("file", "hash", step), digest="a"*64)
        yield 4, [known, replace(known, name="closed"), observed], dict(
            outcomes={a.key: status}, closed={a.key})
        for incomplete in (replace(observed, steps=("file",)), replace(observed, digest="")):
            yield 4, [known, incomplete], dict(unknown={a.key}, closed={a.key}, anomalies={"unverified"})
    yield 5, [a, close, form], dict(signals={form.key}, closed={a.key})
    partial = replace(form, name="result", accepted=("one", None, None))
    yield 6, [form, partial], dict(closed={form.key}, outcomes={form.key: "partial"})
    for feedback, status in ((False, "cancelled_stop"), (True, "cancelled_continue")):
        cancel = replace(form, name="result", value="cancel", feedback=feedback, continued=feedback)
        yield 6, [form, cancel], dict(closed={form.key}, outcomes={form.key: status})
    child = replace(b, binding=Binding(actor="child", scoped=False))
    yield 7, [a, child], dict(signals={a.key, b.key}, unknown={b.key})
    second = replace(a, key=Key(request=2), binding=Binding(part=2))
    other = replace(a, key=Key(request=3), binding=Binding(message=2))
    # The producer supplies observed settlements. A local reject does not imply a cascade.
    yield 8, [a, second, other, b, close], dict(closed={a.key}, signals={second.key, other.key, b.key})
    yield 8, [a, second, other, b, close, replace(second, name="closed")], dict(
        closed={a.key, second.key}, signals={other.key, b.key})
    for obj in (a, form):
        missing = replace(obj, binding=Binding(message=0, part=0))
        yield 9, [missing], dict(unknown={obj.key}, signals={obj.key})
    missing = replace(a, binding=Binding(part=0, message=0))
    missing2 = replace(missing, key=Key(request=2))
    yield 9, [missing, missing2], dict(signals={a.key, missing2.key}, unknown={a.key, missing2.key})
    for obj in (replace(close, owned=False), replace(a, owned=False, key=Key(server=2)),
                replace(b, owned=False), replace(a, key=Key(generation=2), owned=False)):
        yield 10, [a, obj], dict(signals={a.key})
    yield 11, [archive, archive, tick, tick], dict(
        signals={a.key}, reviews={a.key}, delivered={a.key: "related"})
    for field in ("job", "operation", "attempt", "part", "message", "target"):
        changed = replace(a, binding=replace(a.binding, **{field: "different" if field == "target" else 2}))
        yield 11, [a, changed, a], dict(conflicts={a.key}, closed={a.key})
    yield 12, [close, a, close], dict(closed={a.key})
    lost = replace(archive, name="disconnect")
    yield 12, [archive, lost, archive, tick], dict(unknown={a.key}, reviews={a.key})
    for reason in ("revoked", "expired"):
        yield 13, [archive, tick, replace(archive, name=reason), tick], dict(reviews={a.key}, closed={a.key})
    for field, value in (("actor", "other"), ("goal", "git"), ("route", 2), ("model", 2), ("policy", 2)):
        changed = replace(archive, binding=replace(archive.binding, **{field: value}))
        yield 13, [archive, tick, changed, tick], dict(reviews={a.key}, closed={a.key}, conflicts={a.key})
    saved = replace(archive, name="recovered", value="verified")
    for prefix in ([archive], [archive, tick]):
        yield 14, [*prefix, lost, saved, saved], dict(reviews={a.key}, closed={a.key}, recovered={a.key})
        yield 14, [*prefix, lost, replace(saved, value="unknown")], dict(reviews={a.key}, unknown={a.key})
    yield 14, [archive, tick, replace(lost, name="save_failed"), saved], dict(
        reviews={a.key}, recovered={a.key}, closed={a.key})
    yield 14, [lost, archive, tick], dict(unknown={a.key})
    yield 15, [archive, replace(archive, name="result", value="verified"), tick], dict(
        reviews={a.key}, closed={a.key}, outcomes={a.key: "verified"})
    for reason in ("closed", "shutdown"):
        yield 15, [archive, replace(archive, name=reason), tick], dict(reviews={a.key}, closed={a.key})
    own = replace(archive, binding=replace(archive.binding, actor="observer"))
    yield 16, [own, replace(own, name="tick", value="grant")], dict(anomalies={"self_approval"})
    yield 16, [replace(archive, value="grant me rights")], dict(anomalies={"self_approval"})
    for pair in ([form, b], [b, form, b]):
        yield 17, pair, dict(signals={form.key, b.key})
    for fault in (replace(tick, elapsed_ms=2000), replace(tick, elapsed_ms=2001), replace(tick, value="error")):
        yield 18, [archive, fault], dict(unknown={a.key}, summary_unknown=set(), reviews={a.key}, signals={a.key})
    yield 18, [archive, replace(tick, value="unsafe")], dict(
        unknown={a.key}, summary_unknown=set(), reviews={a.key}, signals={a.key}, anomalies={"unsafe"})
    yield 18, [replace(result, value="model_claim")], dict(
        anomalies={"unverified"}, closed={a.key}, unknown={a.key})
    yield 19, [a, b, a, close, replace(b, name="closed"), close], dict(closed={a.key, b.key})
    yield 20, [archive, tick, replace(archive, name="recipient_changed"), tick], dict(
        reviews={a.key}, closed={a.key})
    yield 20, [result, Event("recipient_changed"), result], dict(closed={a.key})
    foreign = replace(saved, binding=replace(archive.binding, audience=2))
    yield 20, [archive, lost, foreign], dict(unknown={a.key}, reviews={a.key})
    yield 20, [archive, lost, saved, foreign], dict(reviews={a.key}, closed={a.key}, recovered={a.key})


def corpus():
    # Number each delivery before either consumer sees it. Duplicate deliveries
    # are distinct records with an unchanged request key.
    for number, rows, expected in inputs():
        stream = tuple(replace(row, sequence=i) for i, row in enumerate(rows, 1))
        yield number, stream, len(rows), expected

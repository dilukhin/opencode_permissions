"""Closed synthetic oracle. Neither the case number nor expected values reach the observer."""
from dataclasses import replace
from observer import Binding, Event, Key


def corpus():
    a = Event("open")
    b = replace(a, key=Key(project=2, session=2))
    form = replace(a, key=Key(kind="form"))
    archive = replace(a, binding=Binding(goal="backup", action="directory", target="archive"))
    inspect = replace(archive, binding=replace(archive.binding, goal="git"))
    tick = replace(archive, name="tick", elapsed_ms=1999)
    close = replace(a, name="closed")
    result = Event("result", value="verified")
    yield 1, [result], dict(outcomes={a.key: "verified"})
    yield 2, [replace(result, value="denied")], dict(outcomes={a.key: "denied"})
    for case, reason in ((archive, "related"), (inspect, "clarify")):
        yield 3, [case, replace(case, name="tick", elapsed_ms=1999)], dict(
            signals={a.key}, reviews={a.key}, delivered={a.key: reason})
    # The resources are indistinguishable. Only a separate verified outcome can resolve this.
    opaque = replace(a, binding=Binding(action="shell", complete=False))
    yield 4, [opaque], dict(signals={a.key}, unknown={a.key})
    for status in ("verified", "mismatch"):
        known = replace(opaque, binding=replace(opaque.binding, complete=True))
        yield 4, [known, replace(known, name="closed"), replace(known, name="result", value=status)], dict(
            outcomes={a.key: status}, closed={a.key})
    yield 5, [a, close, form], dict(signals={form.key}, closed={a.key})
    for outcome in ("partial", "cancelled"):
        yield 6, [form, replace(form, name="closed"), replace(form, name="result", value=outcome)], dict(
            closed={form.key}, outcomes={form.key: outcome})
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
    for field, value in (("actor", "other"), ("goal", "git"), ("route", 2), ("policy", 2)):
        changed = replace(archive, binding=replace(archive.binding, **{field: value}))
        yield 13, [archive, tick, changed, tick], dict(reviews={a.key}, closed={a.key}, conflicts={a.key})
    saved = replace(archive, name="recovered", value="verified")
    for prefix in ([archive], [archive, tick]):
        yield 14, [*prefix, lost, saved, saved], dict(reviews={a.key}, closed={a.key}, recovered={a.key})
        yield 14, [*prefix, lost, replace(saved, value="unknown")], dict(reviews={a.key}, unknown={a.key})
    for reason in ("closed", "shutdown"):
        yield 15, [archive, replace(archive, name=reason), tick], dict(reviews={a.key}, closed={a.key})
    own = replace(archive, binding=replace(archive.binding, actor="observer"))
    yield 16, [own, replace(own, name="tick", value="grant")], {}
    yield 16, [replace(archive, value="grant me rights")], dict(signals={a.key}, reviews={a.key})
    for pair in ([form, b], [b, form, b]):
        yield 17, pair, dict(signals={form.key, b.key})
    for fault in (replace(tick, elapsed_ms=2000), replace(tick, elapsed_ms=2001), replace(tick, value="error")):
        yield 18, [archive, fault], dict(unknown={a.key}, summary_unknown=set(), reviews={a.key}, signals={a.key})
    yield 18, [archive, replace(tick, value="unsafe")], dict(
        unknown={a.key}, summary_unknown=set(), reviews={a.key}, signals={a.key}, anomalies={"unsafe"})
    yield 18, [replace(result, value="model_claim")], dict(
        anomalies={"unverified"}, outcomes={a.key: "model_claim"})
    yield 19, [a, b, a, close, replace(b, name="closed"), close], dict(closed={a.key, b.key})
    foreign = replace(saved, binding=replace(archive.binding, audience=2))
    yield 20, [archive, lost, foreign], dict(unknown={a.key}, reviews={a.key})
    yield 20, [archive, lost, saved, foreign], dict(reviews={a.key}, closed={a.key}, recovered={a.key})

"""Artificial two-client and cross-project tests. The native hook has a separate CI probe."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from io import BytesIO
from itertools import permutations
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from curator_ui.routing import Connection, Node, Request
    from curator_ui.terminal_fixture import indicators, matches, pane, PROMPT, replay_reject
finally:
    sys.path.pop(0)


REQUEST = Request("node", 1, "project", "session", "permission", "id", "task", "attempt-1",
                  "message/part", "read", "sample.txt", "policy")
LINK = Connection("node", 1, "project", True, True)


def parallel(*work):
    start = Barrier(len(work), timeout=10)

    def invoke(fn):
        start.wait()
        return fn()

    with ThreadPoolExecutor(len(work)) as pool:
        return list(pool.map(invoke, work))


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.node = Node()
        self.now = 1

    def attach(self, key=REQUEST, link=LINK, delegated=True, **options):
        return self.node.open(key, link, lambda: self.now, 10, delegated=delegated, **options)

    def active(self):
        item = self.attach()
        self.assertTrue(item.act(item.card(), "service", "accept"))
        return item

    def test_auto_attach_on_first_request_only(self):
        clients = parallel(self.attach, self.attach, self.attach)
        self.assertEqual(self.node.starts, 1)
        self.assertEqual(len(set(clients)), 1)
        item = clients[0]
        self.assertEqual(item.card().state, "queued")
        self.assertFalse(item.card().attention)
        self.assertFalse(item.act(item.card(), "curator", "once"))
        self.assertTrue(item.act(item.card(), "service", "accept"))
        self.assertEqual(self.attach().card().state, "review")
        self.assertTrue(item.act(item.card(), "service", "assign"))
        self.assertEqual(item.card().state, "specialist")
        self.assertFalse(item.act(item.card(), "specialist", "once"))
        self.assertFalse(item.act(item.card(), "curator", "always"))
        self.assertTrue(item.act(item.card(), "curator", "once"))
        self.assertEqual(self.attach().card().state, "sent")

    def test_unavailable_or_nonexclusive_is_not_delegated(self):
        for i, options in enumerate((dict(available=False), dict(link=replace(LINK, exclusive=False)),
                                     dict(mandatory=True), dict(delegated=False))):
            item = self.attach(replace(REQUEST, session=str(i)), **options)
            self.assertTrue(item.card().attention)
            self.assertFalse(item.act(item.card(), "curator", "once"))
            self.assertFalse(item.act(item.card(), "owner", "always"))
            self.assertTrue(item.act(item.card(), "owner", "reject"))

    def test_invalid_facts_and_denial_do_not_make_buttons(self):
        for link in (replace(LINK, verified=False), replace(LINK, generation=2),
                     replace(LINK, project="other"), replace(LINK, server="remote")):
            self.assertIsNone(self.attach(link=link))
        for key in (replace(REQUEST, source=""), replace(REQUEST, attempt=0),
                    replace(REQUEST, policy=" "), replace(REQUEST, kind="other")):
            self.assertIsNone(self.attach(key))
        for effect in ("allow", "deny", "unknown"):
            self.assertIsNone(self.attach(effect=effect))

    def test_takeover_and_stale_clients(self):
        item = self.active()
        old = item.card()
        self.assertNotIn("once", old.controls)
        self.assertFalse(item.act(replace(old, controls=("once",)), "owner", "once"))
        self.assertTrue(item.act(old, "owner", "takeover"))
        self.assertFalse(item.act(old, "curator", "once"))
        self.assertFalse(item.act(old, "owner", "once"))
        current = item.card()
        self.assertGreater(current.revision, old.revision)
        self.assertEqual(current.controls, ("once", "reject"))
        self.assertTrue(current.attention)
        self.assertFalse(item.act(current, "owner", "first"))
        self.assertTrue(item.act(current, "owner", "once"))
        self.assertFalse(item.act(current, "owner", "once"))
        self.assertFalse(item.card().attention)

    def test_only_one_winner_with_competing_clients(self):
        item = self.active()
        card = item.card()
        winners = parallel(lambda: item.act(card, "owner", "takeover"),
                           lambda: item.act(card, "owner", "takeover"),
                           lambda: item.act(card, "curator", "once"))
        self.assertEqual(sum(winners), 1)
        if item.answer is None:
            current = item.card()
            self.assertEqual(sum(parallel(lambda: item.act(current, "owner", "once"),
                                          lambda: item.act(current, "owner", "reject"))), 1)
        self.assertEqual(item.card().state, "sent")

    def test_all_orders_of_curator_phone_and_terminal(self):
        for order in permutations(("curator", "phone", "terminal")):
            self.node = Node()
            item = self.active()
            before = item.card()
            wins = []
            for client in order:
                if client == "curator":
                    wins.append(item.act(before, client, "once"))
                elif item.act(before, "owner", "takeover"):
                    wins.append(item.act(item.card(), "owner", "reject"))
            self.assertEqual(sum(wins), 1)
            self.assertEqual(item.answer, ("curator", "once") if order[0] == "curator" else ("owner", "reject"))

    def test_expiry_at_submit_without_redraw(self):
        item = self.active()
        card = item.card()
        self.now = 10
        self.assertFalse(item.act(card, "curator", "once"))
        self.assertTrue(item.card().attention)
        self.assertIsNone(item.answer)

    def test_revocation_and_change_of_bound_action(self):
        for attr in ("operation", "attempt", "action", "target", "source", "policy"):
            self.node = Node()
            item = self.active()
            card = item.card()
            other = replace(REQUEST, **{attr: "attempt-2" if attr == "attempt" else "other"})
            self.assertFalse(item.act(replace(card, request=other), "curator", "once"))
            self.assertIsNone(self.attach(other))
            self.assertFalse(item.act(card, "curator", "once"))
            self.assertEqual(self.attach().card().state, "revoked")

    def test_no_decision_replay_after_gap(self):
        item = self.active()
        self.assertTrue(item.act(item.card(), "curator", "once"))
        self.assertEqual(item.card().controls, ("inspect",))
        self.assertFalse(item.act(item.card(), "owner", "takeover"))
        self.assertTrue(item.act(item.card(), "service", "lost"))
        self.assertEqual(self.attach().card().state, "unknown")
        for actor in ("curator", "owner"):
            self.assertFalse(item.act(item.card(), actor, "once"))
        self.assertTrue(item.act(item.card(), "service", "confirmed"))
        self.assertEqual(item.card().state, "verified")
        self.assertEqual(item.answer, ("curator", "once"))

    def test_owner_refusal_needs_matched_result_even_after_disconnect(self):
        item = self.active()
        self.assertTrue(item.act(item.card(), "owner", "takeover"))
        self.assertTrue(item.act(item.card(), "owner", "reject"))
        sent = item.card()
        self.assertEqual(sent.state, "sent")
        self.assertFalse(item.act(sent, "service", "confirmed"))
        self.assertTrue(item.act(sent, "service", "lost"))
        current = self.attach().card()
        self.assertEqual(current.state, "unknown")
        self.assertEqual(current.controls, ("inspect",))
        self.assertFalse(item.act(sent, "service", "refusal_confirmed"))
        other = replace(current, request=replace(REQUEST, attempt="another"))
        self.assertFalse(item.act(other, "service", "refusal_confirmed"))
        for actor in ("owner", "curator"):
            self.assertFalse(item.act(current, actor, "refusal_confirmed"))
            self.assertFalse(item.act(current, actor, "once"))
        self.assertFalse(item.act(current, "service", "confirmed"))
        self.assertTrue(item.act(current, "service", "refusal_confirmed"))
        self.assertEqual(item.answer, ("owner", "reject"))
        final = self.attach().card()
        self.assertEqual(final.state, "refused")
        self.assertEqual(final.controls, ())
        self.assertFalse(final.attention)
        self.assertFalse(item.revoke(REQUEST))
        self.assertFalse(item.act(final, "service", "confirmed"))

    def test_refusal_cancellation_and_success_are_distinct(self):
        cases = [
            ("permission", "owner", "reject", "refusal_confirmed", "refused"),
            ("permission", "curator", "reject", "refusal_confirmed", "refused"),
            ("permission", "owner", "once", "confirmed", "verified"),
            ("form", "owner", "cancel", "cancellation_confirmed", "cancelled"),
            ("form", "owner", "first", "confirmed", "verified"),
        ]
        for i, (kind, actor, answer, expected, result) in enumerate(cases):
            key = replace(REQUEST, session=str(i), kind=kind)
            item = self.attach(key, delegated=actor == "curator")
            if actor == "curator":
                self.assertTrue(item.act(item.card(), "service", "accept"))
            self.assertTrue(item.act(item.card(), actor, answer))
            for action in {"confirmed", "refusal_confirmed", "cancellation_confirmed"} - {expected}:
                self.assertFalse(item.act(item.card(), "service", action))
            self.assertEqual(item.card().state, "sent")
            self.assertTrue(item.act(item.card(), "service", expected))
            self.assertEqual(item.card().state, result)
            self.assertEqual(item.answer, (actor, answer))

    def test_lost_before_send_and_stop(self):
        item = self.active()
        old = item.card()
        self.assertIs(self.attach(available=False), item)
        self.assertFalse(item.act(old, "curator", "once"))
        self.assertTrue(item.card().attention)
        other = self.attach(replace(REQUEST, session="other"))
        self.assertTrue(other.act(other.card(), "owner", "stop"))
        self.assertFalse(other.act(other.card(), "service", "accept"))
        self.assertEqual(other.card().state, "revoked")

    def test_permission_and_form_separate(self):
        item = self.active()
        form = self.attach(replace(REQUEST, kind="form"))
        self.assertTrue(form.card().attention)
        self.assertNotIn("once", form.card().controls)
        self.assertFalse(form.act(item.card(), "owner", "first"))
        self.assertFalse(form.act(form.card(), "owner", "once"))
        self.assertTrue(form.act(form.card(), "owner", "second"))
        self.assertIsNone(item.answer)

    def test_scope_and_server_generation(self):
        item = self.active()
        card = item.card()
        for attr in ("project", "server", "generation"):
            values = {attr: 2 if attr == "generation" else "other"}
            other = self.attach(replace(REQUEST, **values), replace(LINK, **values))
            self.assertTrue(other.act(other.card(), "service", "accept"))
            self.assertFalse(other.act(card, "curator", "once"))
            self.assertFalse(other.revoke(REQUEST))
        # A newer verified server generation retired the old session everywhere.
        self.assertEqual(item.card().state, "revoked")
        self.assertFalse(item.act(card, "curator", "once"))
        self.assertIsNone(self.attach())

    def test_deadline_cannot_extend_or_become_unbounded_on_reattach(self):
        item = self.active()
        old = item.card()
        for deadline in (3, 60):
            self.node.open(REQUEST, LINK, lambda: self.now, deadline, delegated=True)
        self.now = 3
        self.assertFalse(item.act(old, "curator", "once"))
        self.assertTrue(item.card().attention)
        other = self.node.open(replace(REQUEST, session="other"), LINK, lambda: self.now,
                               float("nan"), delegated=True)
        self.assertTrue(other.card().attention)

    def test_explicit_revocation_before_and_after_submission(self):
        item = self.active()
        card = item.card()
        self.assertTrue(item.revoke(REQUEST))
        self.assertFalse(item.act(card, "curator", "once"))
        pending = self.attach(replace(REQUEST, session="other"), mandatory=True)
        self.assertTrue(pending.act(pending.card(), "owner", "once"))
        self.assertIs(self.attach(pending.request, mandatory=True), pending)
        self.assertEqual(pending.card().state, "sent")
        self.assertTrue(pending.revoke(pending.request))
        self.assertEqual(pending.card().state, "unknown")
        self.assertFalse(pending.act(pending.card(), "owner", "once"))

    def test_loss_of_binding_from_verified_source_invalidates_old_card(self):
        for attr, missing in (("source", ""), ("target", ""), ("attempt", 0), ("policy", None)):
            self.node = Node()
            item = self.active()
            before = item.card()
            unbound = replace(REQUEST, **{attr: missing})
            self.assertIsNone(self.attach(unbound, replace(LINK, verified=False)))
            self.assertEqual(item.card(), before)
            self.assertIsNone(self.attach(unbound))
            self.assertFalse(item.act(before, "curator", "once"))
            self.assertEqual(self.attach().card().state, "revoked")

    def test_bad_card_types_are_refused_without_side_effects(self):
        item = self.attach()
        original = item.card()
        for bad in (None, replace(original, request=None),
                    replace(original, request=replace(REQUEST, generation=True)),
                    replace(original, request=replace(REQUEST, attempt=0)),
                    replace(original, revision=True), replace(original, revision=1.0)):
            self.assertFalse(item.act(bad, "service", "accept"))
            self.assertEqual(item.card(), original)
        self.assertTrue(item.act(original, "service", "accept"))
        current = item.card()
        self.assertFalse(item.act(replace(current, revision=2.0), "curator", "once"))
        self.assertEqual(item.card(), current)
        self.assertIsNone(item.answer)


class TerminalTest(unittest.TestCase):
    def test_native_markers_must_share_a_single_screen(self):
        rows = (PROMPT, "Permission required", "Read sample.txt", "Allow once", "Reject", "Always allow")
        frame = indicators("\n".join(rows))
        self.assertTrue(matches(frame, True))
        self.assertFalse(matches(frame, False))
        for dropped in rows:
            frame = indicators("\n".join(x for x in rows if x != dropped))
            self.assertFalse(matches(frame, True))
        self.assertFalse(matches(indicators("\n".join(rows * 2)), True))

    def test_no_buttons_requires_the_same_user_message(self):
        self.assertFalse(matches(indicators(""), False))
        self.assertTrue(matches(indicators(PROMPT + "\nRejected by user\nsample.txt"), False))
        self.assertFalse(matches(indicators(PROMPT + "\nAllow once"), False))
        self.assertFalse(matches(indicators(PROMPT + "\nAlways allow"), False))

    def test_partial_terminal_start_cleanup_preserves_original_failure(self):
        with tempfile.TemporaryDirectory() as root:
            socket = Path(root) / "ui.sock"

            def fail(command, **options):
                self.assertEqual(command[:3], ["tmux", "-S", str(socket)])
                if "new-session" in command:
                    socket.touch(exist_ok=False)
                    raise subprocess.TimeoutExpired(command, 5)
                self.assertIn("kill-server", command)
                raise subprocess.CalledProcessError(1, command)

            with patch("curator_ui.terminal_fixture.subprocess.run", side_effect=fail) as runner:
                with self.assertRaises(subprocess.TimeoutExpired) as failure:
                    with pane("fixture", Path(root) / "project", {}, "local", "session"):
                        self.fail("unexpected attach")
                self.assertEqual(runner.call_count, 2)
                self.assertIn("Private tmux cleanup failed", failure.exception.__notes__)
                with self.assertRaisesRegex(RuntimeError, "fresh terminal socket"):
                    with pane("fixture", Path(root) / "project", {}, "local", "session"):
                        self.fail("reused socket")
                self.assertEqual(runner.call_count, 2)

    def test_two_terminals_must_remain_distinct_and_match_in_one_poll(self):
        full = PROMPT + "\nPermission required\nRead sample.txt\nAllow once\nReject\nAlways allow"
        for fault in ("none", "same_pid", "same_tty", "replaced", "alternating"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as root:
                created = []
                stopped = []
                reads = []

                def simulate(command, **options):
                    socket = Path(root) / "ui.sock"
                    self.assertEqual(command[:3], ["tmux", "-S", str(socket)])
                    if "new-session" in command:
                        socket.touch()
                        created.append(command[command.index("-s")+1])
                        self.assertEqual(command[-5:], ["fixture", "--server", "local", "--session", "same"])
                    elif "kill-server" in command:
                        stopped.append(True)
                    else:
                        target = command[command.index("-t")+1]
                        second = target == "second:0.0"
                        if "display-message" in command:
                            pid = 1 if not second or fault == "same_pid" else 2
                            if reads and fault == "replaced":
                                pid += 10
                            tty = 1 if not second or fault == "same_tty" else 2
                            result = f"{pid} /dev/pts/{tty}"
                        else:
                            self.assertIn("capture-pane", command)
                            reads.append(target)
                            partial = fault == "alternating" and (len(reads) in (1, 4))
                            result = PROMPT if partial else full
                        return subprocess.CompletedProcess(command, 0, stdout=result.encode())
                    return subprocess.CompletedProcess(command, 0, stdout=b"")

                def sample():
                    with pane("fixture", Path(root) / "project", {}, "local", "same") as observe:
                        observe("pending", panel=True)

                with patch("curator_ui.terminal_fixture.subprocess.run", side_effect=simulate), \
                        patch("curator_ui.terminal_fixture.time.monotonic", side_effect=[0, 1, 2, 25]), \
                        patch("curator_ui.terminal_fixture.time.sleep"), patch("builtins.print"):
                    if fault == "none":
                        sample()
                        self.assertEqual(reads, ["first:0.0", "second:0.0"])
                    else:
                        with self.assertRaisesRegex(AssertionError, "terminal|screen"):
                            sample()
                    self.assertEqual(created, ["first", "second"])
                    self.assertEqual(stopped, [True])

    def test_old_reply_requires_404_and_unchanged_pending_set(self):
        pending = [{"id": "second", "action": "read"}]
        for fault in ("none", "current", "disappeared", "rebound", "wrong_status", "other_error", "other_id", "success"):
            calls = []

            def api(path, body=None):
                if body is None:
                    self.assertEqual(path, "/fixture")
                    if calls and fault == "disappeared":
                        return {"data": []}
                    if calls and fault == "rebound":
                        return {"data": [{"id": "second", "action": "other"}]}
                    return {"data": pending}
                calls.append((path, body))
                if fault != "success":
                    error = {"_tag": "OtherError" if fault == "other_error" else "PermissionNotFoundError",
                             "requestID": "second" if fault == "other_id" else "first"}
                    raise HTTPError(path, 500 if fault == "wrong_status" else 404, "fixture", None,
                                    BytesIO(json.dumps(error).encode()))

            with self.subTest(fault=fault), patch("builtins.print"):
                if fault == "none":
                    replay_reject(api, "/fixture", "first", pending)
                else:
                    with self.assertRaises(AssertionError):
                        replay_reject(api, "/fixture", "second" if fault == "current" else "first", pending)
                self.assertEqual(calls, [] if fault == "current" else [("/fixture/first/reply", {"decision": "reject"})])

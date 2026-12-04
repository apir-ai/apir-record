import base64
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile

from apir_record import chain_hash, load_json, merkle_root, read_bundle, sha256_hex, verify_anchor, verify_bundle, verify_set
from apir_record import cli

AGENT = "6d9e771a-091b-4409-981e-289a60ecbf4b"
OTHER_HEAD = "ab" * 32


def der(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def fake_token(root, gen_time="20261101000003Z", status=0):
    """A DER response shaped as read_tsa reads one, with no signature: the parser never checks one."""
    alg = der(0x30, der(0x06, bytes.fromhex("608648016503040201")) + der(0x05, b""))
    imprint = der(0x30, alg + der(0x04, hashlib.sha256(root.encode()).digest()))
    info = der(0x30, der(0x02, b"\x01") + der(0x06, b"\x2a\x03") + imprint + der(0x02, b"\x07")
               + der(0x18, gen_time.encode()))
    econtent = bytes([0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04]) \
        + der(0xA0, der(0x04, info))
    response = der(0x30, der(0x30, der(0x02, bytes([status]))) + der(0x30, econtent))
    return base64.b64encode(response).decode()


def chain(n=4, agent=AGENT):
    events, prev = [], None
    for i in range(1, n + 1):
        e = load_json(json.dumps({
            "agent_id": agent, "sequence_number": i, "event_type": "audit", "input_hash": None, "output_hash": None,
            "reasoning_summary": f"Run {i}", "prev_chain_hash": prev,
            "timestamp": f"2026-10-3{min(i, 1)}T0{i}:00:00.123456+00:00",
        }).encode()[:-1] + b', "data_accessed": {"trust_score_after": 88.00, "drift_score": 0.00}}')
        e["chain_hash"] = chain_hash(e)
        prev = e["chain_hash"]
        events.append(e)
    return events


def _dumps(value):
    return json.dumps(value, default=str)


def events_json(events, **over):
    head = {"format": "apir.evidence-bundle.v1", "bundle_id": "b-1", "org_id": "o-1", "filters": {},
            "event_count": len(events)}
    head.update(over)
    lines = []
    for e in events:
        rest = {k: v for k, v in e.items() if k != "data_accessed"}
        lines.append(_dumps(rest)[:-1] + ', "data_accessed": {"trust_score_after": 88.00, "drift_score": 0.00}}')
    return (json.dumps(head)[:-1] + ', "events": [' + ",\n".join(lines) + "]}").encode()


def build(events=None, stamp_seq=3, token=None, drop_anchors=False, anchored_at="2026-11-01T00:00:08.327245+00:00"):
    events = chain() if events is None else events
    head = next(e for e in events if e["sequence_number"] == stamp_seq)["chain_hash"]
    heads = [head, OTHER_HEAD]
    root = merkle_root(heads)
    files = {"events.json": events_json(events), "report.pdf": b"%PDF-1.4 a report", "custody.json": b'{"entries": []}'}
    if not drop_anchors:
        files["anchors.json"] = json.dumps({"format": "apir.evidence-anchors.v1", "anchors": [{
            "merkle_root": root, "anchored_at": anchored_at, "tsa_url": "https://freetsa.org/tsr",
            "tsa_certificates": {"tsa_crt": "https://freetsa.org/files/tsa.crt",
                                 "ca_pem": "https://freetsa.org/files/cacert.pem"},
            "tsa_response_der_b64": token or fake_token(root), "heads": heads,
            "covers": [{"agent_id": AGENT, "chain_hash": head}],
        }]}).encode()
    return seal(files, len(events))


def seal(files, event_count):
    listed = {n: {"sha256": hashlib.sha256(d).hexdigest(), "bytes": len(d)} for n, d in files.items()}
    core = {"format": "apir.evidence-manifest.v1", "bundle_id": "b-1", "event_count": event_count, "files": listed}
    payload = json.dumps(core, separators=(",", ":"), ensure_ascii=False)
    manifest = dict(core, manifest_hash=sha256_hex(payload), signature="ab", signature_alg="HMAC-SHA256", verify_hint="x")
    out = dict(files)
    out["manifest.json"] = json.dumps(manifest).encode()
    return out


def reseal(files, event_count=4):
    return seal({k: v for k, v in files.items() if k != "manifest.json"}, event_count)


def failed(r):
    return [s["text"] for s in r["steps"] if s["ok"] is False]


class Passing(unittest.TestCase):
    def test_a_whole_bundle_checks(self):
        r = verify_bundle(build())
        self.assertTrue(r["ok"], failed(r))
        self.assertTrue(r["anchored"])
        self.assertFalse(r["signature_checked"])
        self.assertFalse(r["hmac_checked"])
        self.assertEqual(r["chains"][0]["entries"], 4)
        self.assertEqual(r["chains"][0]["stamped_entries"], 3)
        self.assertEqual(r["chains"][0]["later_entries"], 1)
        self.assertEqual(r["gen_times"], ["2026-11-01T00:00:03.000Z"])

    def test_later_entries_are_named_not_hidden(self):
        r = verify_bundle(build())
        notes = [s["text"] for s in r["steps"] if s["kind"] == "note"]
        self.assertTrue(any("1 later entries are not under a stamp" in n for n in notes), notes)

    def test_old_audit_entries_are_explained(self):
        r = verify_bundle(build())
        self.assertTrue(r["ok"], failed(r))
        self.assertTrue(any("4 audit entries" in s["text"] and "not a rating" in s["text"] for s in r["steps"]))

    def test_new_audit_entries_need_no_explanation(self):
        events = chain()
        prev = None
        for e in events:
            e["data_accessed"] = load_json(b'{"monitor_reading": 88.00}')
            e["prev_chain_hash"] = prev
            e["chain_hash"] = chain_hash(e)
            prev = e["chain_hash"]
        head = {"format": "apir.evidence-bundle.v1", "bundle_id": "b-1", "filters": {}, "event_count": 4}
        lines = [_dumps({k: v for k, v in e.items() if k != "data_accessed"})[:-1]
                 + ', "data_accessed": {"monitor_reading": 88.00}}' for e in events]
        raw = (json.dumps(head)[:-1] + ', "events": [' + ",\n".join(lines) + "]}").encode()
        r = verify_bundle(seal({"events.json": raw}, 4))
        self.assertTrue(r["ok"], failed(r))
        self.assertFalse(any("hourly monitor" in s["text"] for s in r["steps"]))

    def test_entries_written_by_a_recorder_are_named(self):
        events, prev = [], None
        for i in range(1, 4):
            e = load_json(json.dumps({
                "agent_id": AGENT, "sequence_number": i, "event_type": "tool_call", "input_hash": "aa" * 32,
                "output_hash": "bb" * 32, "reasoning_summary": f"POST /v1/chat/completions answered 200 in {i} ms.",
                "prev_chain_hash": prev, "timestamp": f"2026-10-31T0{i}:00:00.123456+00:00",
                "data_accessed": {"recorder": {"name": "apir-record", "version": "0.4.0", "mode": "proxy"},
                                  "call": {"status": 200, "ms": i}}}).encode())
            e["chain_hash"] = prev = chain_hash(e)
            events.append(e)
        files = build(events=events, stamp_seq=3)
        head = {"format": "apir.evidence-bundle.v1", "bundle_id": "b-1", "org_id": "o-1", "filters": {}, "event_count": 3}
        mine = (json.dumps(head)[:-1] + ', "events": ' + json.dumps(events) + "}").encode()
        r = verify_bundle(reseal(dict(files, **{"events.json": mine}), 3))
        self.assertTrue(r["ok"], failed(r))
        notes = [s["text"] for s in r["steps"] if s["kind"] == "note"]
        self.assertTrue(any("3 entries were written by a recorder" in n and "went around the recorder" in n for n in notes), notes)

    def test_numbers_keep_their_written_form(self):
        # 88.00 printed by the database hashes differently from 88: the reason the export must not pass through JS.
        files = build()
        self.assertIn(b"88.00", files["events.json"])
        rewritten = files["events.json"].replace(b"88.00", b"88")
        r = verify_bundle(reseal(dict(files, **{"events.json": rewritten})))
        self.assertFalse(r["ok"])
        self.assertTrue(any("hash to their recorded chain hashes" in t for t in failed(r)))


class Tampering(unittest.TestCase):
    def test_a_changed_file_fails(self):
        files = build()
        files["report.pdf"] = b"%PDF-1.4 another report"
        r = verify_bundle(files)
        self.assertFalse(r["ok"])
        self.assertTrue(any("report.pdf" in t for t in failed(r)))

    def test_a_changed_manifest_fails(self):
        files = build()
        m = json.loads(files["manifest.json"])
        m["event_count"] = 3
        files["manifest.json"] = json.dumps(m).encode()
        self.assertFalse(verify_bundle(files)["ok"])

    def test_a_changed_entry_fails_even_when_every_file_hash_is_redone(self):
        files = build()
        changed = files["events.json"].replace(b"Run 2", b"Run X")
        r = verify_bundle(reseal(dict(files, **{"events.json": changed})))
        self.assertFalse(r["ok"])
        self.assertTrue(any("hash to their recorded chain hashes" in t for t in failed(r)))

    def test_a_removed_entry_fails(self):
        events = chain()
        files = build(events=[e for e in events if e["sequence_number"] != 2], stamp_seq=3)
        r = verify_bundle(files)
        self.assertFalse(r["ok"])
        self.assertTrue(any("names the one before it" in t for t in failed(r)))

    def test_a_token_for_another_root_fails(self):
        r = verify_bundle(build(token=fake_token("another root")))
        self.assertFalse(r["ok"])
        self.assertTrue(any("names exactly this root" in t for t in failed(r)))

    def test_a_refused_token_fails(self):
        events = chain()
        root = merkle_root([events[2]["chain_hash"], OTHER_HEAD])
        self.assertFalse(verify_bundle(build(events=events, token=fake_token(root, status=2)))["ok"])

    def test_a_receipt_date_far_from_the_authoritys_fails(self):
        r = verify_bundle(build(anchored_at="2026-06-01T00:00:00+00:00"))
        self.assertFalse(r["ok"])
        self.assertTrue(any("agrees with the authority's own date" in t for t in failed(r)))

    def test_a_head_not_in_the_bundle_fails(self):
        files = build()
        a = json.loads(files["anchors.json"])
        a["anchors"][0]["covers"][0]["chain_hash"] = OTHER_HEAD
        r = verify_bundle(reseal(dict(files, **{"anchors.json": json.dumps(a).encode()})))
        self.assertFalse(r["ok"])

    def test_an_entry_dated_after_the_stamp_fails(self):
        events = chain()
        root = merkle_root([events[2]["chain_hash"], OTHER_HEAD])
        self.assertFalse(verify_bundle(build(events=events, token=fake_token(root, "20260101000003Z"),
                                             anchored_at="2026-01-01T00:00:08+00:00"))["ok"])


class Undated(unittest.TestCase):
    def test_no_anchors_file_checks_but_is_not_dated(self):
        r = verify_bundle(build(drop_anchors=True))
        self.assertTrue(r["ok"], failed(r))
        self.assertFalse(r["anchored"])
        self.assertTrue(any("carries no timestamp tokens" in s["text"] for s in r["steps"]))

    def test_a_bundle_that_holds_part_of_the_record_says_so(self):
        events = chain(6)[2:]  # entries 3 to 6: a chain's newest entries, as a large export gives them
        files = build(events=events, stamp_seq=5)
        said = files["events.json"].replace(b'"filters": {}', b'"filters": {}, "coverage": {"complete": false, '
                                            b'"entries_on_record": 6, "rule": "The newest 4 entries of each chain, ending at its head."}')
        r = verify_bundle(reseal(dict(files, **{"events.json": said}), 4))
        self.assertTrue(r["ok"], failed(r))
        notes = [s["text"] for s in r["steps"] if s["kind"] == "note"]
        self.assertTrue(any("holds 4 of the 6 entries" in n and "newest 4 entries of each chain" in n for n in notes), notes)
        self.assertTrue(any("all 4 entries, 3 to 6" in s["text"] for s in r["steps"]))

    def test_a_whole_bundle_needs_no_such_note(self):
        files = build()
        said = files["events.json"].replace(b'"filters": {}', b'"filters": {}, "coverage": {"complete": true, '
                                            b'"entries_on_record": 4, "rule": "Every entry on record for this agent at export."}')
        r = verify_bundle(reseal(dict(files, **{"events.json": said})))
        self.assertTrue(r["ok"], failed(r))
        self.assertFalse(any("left out" in s["text"] or "does not say whether" in s["text"] for s in r["steps"]))

    def test_an_older_bundle_is_told_apart(self):
        r = verify_bundle(build())
        self.assertTrue(r["ok"], failed(r))
        self.assertTrue(any("does not say whether it holds every entry" in s["text"] for s in r["steps"]))

    def test_a_filtered_export_does_not_claim_the_links(self):
        events = [e for e in chain() if e["sequence_number"] != 2]
        files = build(events=events, drop_anchors=True)
        filtered = files["events.json"].replace(b'"filters": {}', b'"filters": {"event_types": ["audit"]}')
        r = verify_bundle(reseal(dict(files, **{"events.json": filtered}), 3))
        self.assertTrue(r["ok"], failed(r))
        self.assertTrue(any("exported by event type" in s["text"] for s in r["steps"]))
        self.assertFalse(any("names the one before it" in s["text"] for s in r["steps"]))


class Anchor(unittest.TestCase):
    def block(self):
        head = "cd" * 32
        heads = [head, OTHER_HEAD]
        root = merkle_root(heads)
        return {"merkle_root": root, "anchored_at": "2026-11-01T00:00:08+00:00", "head_chain_hash": head, "heads": heads,
                "tsa_response_der_b64": fake_token(root)}

    def test_checks(self):
        r = verify_anchor(self.block())
        self.assertTrue(r["ok"])
        self.assertEqual(r["gen_time"], "2026-11-01T00:00:03.000Z")

    def test_reads_the_whole_answer(self):
        self.assertTrue(verify_anchor({"verified": True, "anchor": self.block()})["ok"])

    def test_a_head_outside_the_stamp_fails(self):
        b = self.block()
        b["head_chain_hash"] = "ef" * 32
        self.assertFalse(verify_anchor(b)["ok"])

    def test_nothing_to_check_fails(self):
        self.assertFalse(verify_anchor(None)["ok"])
        self.assertFalse(verify_anchor({"anchor": None})["ok"])


class Commands(unittest.TestCase):
    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def zipped(self, files, folder):
        path = os.path.join(folder, "bundle.zip")
        with zipfile.ZipFile(path, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
        return path

    def test_verify_bundle_passes_and_says_what_it_did_not_check(self):
        with tempfile.TemporaryDirectory() as d:
            code, out = self.run_cli("verify-bundle", self.zipped(build(), d), "--tsr-out", d)
            self.assertEqual(code, 0, out)
            self.assertIn("CHECKS without APIR", out)
            self.assertIn("3 of 4 entries", out)
            self.assertIn("NOT RUN  The authority's signature", out)
            self.assertIn("NOT RUN  The manifest's HMAC", out)
            self.assertIn("It does not show that the report was complete", out)
            self.assertTrue(os.path.exists(os.path.join(d, "anchor-1.tsr")))
            self.assertTrue(os.path.exists(os.path.join(d, "anchor-1-root.txt")))
            self.assertEqual(read_bundle(os.path.join(d, "bundle.zip"))["report.pdf"], b"%PDF-1.4 a report")

    def test_verify_bundle_exits_1_on_a_bad_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            files = build()
            files["report.pdf"] = b"changed"
            code, out = self.run_cli("verify-bundle", self.zipped(files, d))
            self.assertEqual(code, 1)
            self.assertIn("DOES NOT CHECK", out)

    def test_require_anchor_fails_an_undated_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.zipped(build(drop_anchors=True), d)
            self.assertEqual(self.run_cli("verify-bundle", path)[0], 0)
            self.assertEqual(self.run_cli("verify-bundle", path, "--require-anchor")[0], 1)

    def test_verify_anchor_reads_a_saved_answer(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "answer.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"verified": True, "anchor": Anchor().block()}, f)
            code, out = self.run_cli("verify-anchor", path)
            self.assertEqual(code, 0, out)
            self.assertIn("stood at this head", out)


SECOND = "0f1e2d3c-4b5a-4000-8000-000000000001"
PLAN = [
    {"part": 1, "entries": 3, "ranges": [{"agent_id": AGENT, "seq_from": 1, "seq_to": 3}]},
    {"part": 2, "entries": 7, "ranges": [{"agent_id": SECOND, "seq_from": 1, "seq_to": 4},
                                         {"agent_id": AGENT, "seq_from": 4, "seq_to": 6}]},
]


def set_part(k, events, stamp_seq, set_id="s-1"):
    """One part of a two-part set, as the export writes it: the whole plan rides in coverage.set."""
    files = build(events=events, stamp_seq=stamp_seq)
    block = {"complete": False, "entries_on_record": 10, "rule": f"Part {k} of 2 of export set {set_id}.",
             "set": {"format": "apir.evidence-set.v1", "set_id": set_id, "part": k, "of": 2,
                     "planned_at": "2026-12-04T01:00:00.000Z", "entries_in_set": 10, "chains_in_set": 2,
                     "part_max": 7, "scope": "fleet", "parts": PLAN}}
    said = files["events.json"].replace(b'"filters": {}', b'"filters": {}, "coverage": ' + json.dumps(block).encode())
    return reseal(dict(files, **{"events.json": said}), len(events))


def set_parts(tail=None, first=None, set_id_2="s-1"):
    """AGENT's six entries cut 1 to 3 and 4 to 6, and SECOND's four whole beside the later range."""
    a, b = chain(6), chain(4, agent=SECOND)
    return (set_part(1, a[:3] if first is None else first, 2),
            set_part(2, (a[3:] if tail is None else tail) + b, 5, set_id_2))


class ExportSet(unittest.TestCase):
    def check(self, *parts):
        return verify_set([verify_bundle(p) for p in parts], [f"part-{i}.zip" for i in range(1, len(parts) + 1)])

    def test_two_parts_make_one_whole_record(self):
        one, two = set_parts()
        s = self.check(two, one)  # the order the files are given in does not matter
        self.assertTrue(s["ok"], failed(s))
        self.assertEqual((s["entries"], s["chains"], s["joins"], s["of"]), (10, 2, 1, 2))
        self.assertTrue(any("1 cut of a chain between two parts" in x["text"] for x in s["steps"]))
        self.assertTrue(any("APIR's statement of what was on record" in x["text"] for x in s["steps"]))

    def test_a_part_checked_alone_says_it_is_one_part(self):
        r = verify_bundle(set_parts()[0])
        self.assertTrue(r["ok"], failed(r))
        self.assertEqual(r["set"]["part"], 1)
        self.assertTrue(any("one part of an export set" in x["text"] and "Only this part is checked here" in x["text"]
                            for x in r["steps"]))

    def test_a_missing_part_fails(self):
        s = self.check(set_parts()[0])
        self.assertFalse(s["ok"])
        self.assertTrue(any(x["ok"] is False and "not given: part 2" in str(x["detail"]) for x in s["steps"]))

    def test_the_same_part_twice_fails(self):
        one, _ = set_parts()
        s = self.check(one, one)
        self.assertFalse(s["ok"])
        self.assertTrue(any("not given: part 2" in str(x["detail"]) for x in s["steps"]))

    def test_a_cut_that_does_not_join_fails(self):
        # Entries 4 to 6 of another history: each hashes and links inside its own file, and entry 4 names a
        # hash that is not entry 3's. Each file passes alone; only the set shows it.
        tail, prev = [], "cd" * 32
        for e in chain(6)[3:]:
            e = dict(e, prev_chain_hash=prev)
            e["chain_hash"] = prev = chain_hash(e)
            tail.append(e)
        one, two = set_parts(tail=tail)
        self.assertTrue(verify_bundle(two)["ok"])
        s = self.check(one, two)
        self.assertFalse(s["ok"])
        self.assertTrue(any(x["ok"] is False and "does not join" in str(x["detail"]) for x in s["steps"]))

    def test_a_part_of_another_set_fails(self):
        one, two = set_parts(set_id_2="s-2")
        s = self.check(one, two)
        self.assertFalse(s["ok"])
        self.assertTrue(any("different sets" in str(x["detail"]) for x in s["steps"]))

    def test_a_part_short_of_its_planned_entries_fails(self):
        one, two = set_parts(first=chain(6)[:2])
        s = self.check(one, two)
        self.assertFalse(s["ok"])
        self.assertTrue(any(x["ok"] is False and "holds exactly the entries planned for part 1" in x["text"]
                            for x in s["steps"]))

    def test_a_bundle_that_is_no_part_fails(self):
        s = self.check(set_parts()[0], build())
        self.assertFalse(s["ok"])
        self.assertTrue(any("Not every file says it is part of an export set" in x["text"] for x in s["steps"]))

    def test_the_command_checks_a_set_and_exits_1_without_a_part(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for i, files in enumerate(set_parts(), 1):
                paths.append(os.path.join(d, f"part-{i}.zip"))
                with zipfile.ZipFile(paths[-1], "w") as z:
                    for name, data in files.items():
                        z.writestr(name, data)
            with contextlib.redirect_stdout(out):
                whole = cli.main(["verify-set", *paths])
                dated = cli.main(["verify-set", *paths, "--require-anchor"])
                short = cli.main(["verify-set", paths[0]])
        text = out.getvalue()
        self.assertEqual((whole, dated, short), (0, 1, 1), text)
        self.assertIn("The 2 parts hold 10 entries on 2 chains", text)
        self.assertIn("NOT RUN  The manifest's HMAC", text)
        self.assertIn("DOES NOT CHECK AS A SET", text)


if __name__ == "__main__":
    unittest.main()

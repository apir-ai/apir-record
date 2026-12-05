import contextlib
import http.client
import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from apir_record import EventsClient, Recorder, RecordingProxy, cli, sha256_hex
from apir_record.recorder import base_url_hint, call_facts
from test_events import AGENT, FakeAPIR

SECRET_PROMPT = "Refund Maria Hernandez 480 dollars for order 4521"
PROVIDER_KEY = "sk-provider-key-that-must-not-leave"

JSON_ANSWER = json.dumps({"id": "cmpl-1", "model": "gpt-test-2026-01", "choices": [{"message": {"content": "Refund approved."}}],
                          "usage": {"prompt_tokens": 812, "completion_tokens": 164}}).encode()
OPENAI_STREAM = [
    b'data: {"id":"c1","model":"gpt-test-2026-01","choices":[{"delta":{"content":"Refund "}}]}\n\n',
    b'data: {"id":"c1","model":"gpt-test-2026-01","choices":[{"delta":{"content":"approved."}}]}\n\n',
    b'data: {"id":"c1","model":"gpt-test-2026-01","choices":[],"usage":{"prompt_tokens":40,"completion_tokens":7}}\n\n',
    b"data: [DONE]\n\n",
]
ANTHROPIC_STREAM = [
    b'event: message_start\ndata: {"type":"message_start","message":{"model":"claude-test","usage":{"input_tokens":25,"output_tokens":1}}}\n\n',
    b'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"Done."}}\n\n',
    b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}\n\n',
    b'event: message_stop\ndata: {"type":"message_stop"}\n\n',
]


class FakeUpstream:
    """A local stand-in for a model or tool API: answers JSON, or a slow event stream, and keeps what it was sent."""

    def __init__(self):
        self.requests = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _take(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                fake.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body})
                return body

            def _stream(self, chunks):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                for c in chunks:
                    self.wfile.write(c)
                    self.wfile.flush()
                    time.sleep(0.01)

            def do_POST(self):
                body = self._take()
                asked = json.loads(body) if body else {}
                if self.path.startswith("/v1/messages"):
                    return self._stream(ANTHROPIC_STREAM)
                if asked.get("stream"):
                    return self._stream(OPENAI_STREAM)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(JSON_ANSWER)))
                self.end_headers()
                self.wfile.write(JSON_ANSWER)

            def do_GET(self):
                self._take()
                raw = b'[{"note":"called back"}]'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def call(proxy, path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"http://127.0.0.1:{proxy.port}{path}", data=data, method=method or ("POST" if data else "GET"),
                                 headers={"Authorization": f"Bearer {PROVIDER_KEY}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as res:
        return res.status, res.read(), data


@contextlib.contextmanager
def recording(upstream_url, apir_url, **proxy_args):
    recorder = Recorder(EventsClient(AGENT, "apir-key", url=apir_url, timeout=2), flush_every=0.05, retry_wait=0.05,
                        **{k: proxy_args.pop(k) for k in list(proxy_args) if k in ("missed_file", "event_type")})
    proxy = RecordingProxy(upstream_url, recorder, port=0, **proxy_args)
    proxy.start()
    try:
        yield proxy, recorder
    finally:
        proxy.close()


class Forwarding(unittest.TestCase):
    def test_a_call_is_forwarded_untouched_and_recorded_as_hashes(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url) as (proxy, recorder):
            status, answer, sent = call(proxy, "/v1/chat/completions", {"model": "gpt-test", "messages": [{"role": "user", "content": SECRET_PROMPT}]})
            self.assertTrue(recorder.flush(5))
        self.assertEqual((status, answer), (200, JSON_ANSWER))
        self.assertEqual(up.requests[0]["body"], sent)
        self.assertEqual(up.requests[0]["headers"]["Authorization"], f"Bearer {PROVIDER_KEY}")
        self.assertEqual(up.requests[0]["headers"]["Accept-Encoding"], "identity")
        self.assertEqual(len(apir.requests), 1)
        wire = apir.requests[0]
        self.assertEqual(wire["headers"]["Authorization"], "Bearer apir-key")
        event = wire["body"]["events"][0]
        self.assertEqual(event["type"], "tool_call")
        self.assertEqual(event["input_hash"], sha256_hex(sent))
        self.assertEqual(event["output_hash"], sha256_hex(JSON_ANSWER))
        c = event["data"]["call"]
        self.assertEqual((c["method"], c["path"], c["status"]), ("POST", "/v1/chat/completions", 200))
        self.assertEqual((c["model"], c["model_requested"], c["input_tokens"], c["output_tokens"]), ("gpt-test-2026-01", "gpt-test", 812, 164))
        self.assertEqual((c["request_bytes"], c["response_bytes"]), (len(sent), len(JSON_ANSWER)))
        self.assertEqual(event["data"]["recorder"]["name"], "apir-record")
        everything = json.dumps(wire)
        for private in ("Maria", "Hernandez", "4521", "Refund approved", PROVIDER_KEY):
            self.assertNotIn(private, everything)
        self.assertIn("answered 200", event["summary"])
        self.assertEqual(recorder.stats()["recorded"], 1)

    def test_a_stream_arrives_whole_and_its_tokens_are_counted(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url) as (proxy, recorder):
            status, answer, sent = call(proxy, "/v1/chat/completions", {"model": "gpt-test", "stream": True, "messages": []})
            self.assertTrue(recorder.flush(5))
        whole = b"".join(OPENAI_STREAM)
        self.assertEqual(answer, whole)
        event = apir.requests[0]["body"]["events"][0]
        self.assertEqual(event["output_hash"], sha256_hex(whole))
        c = event["data"]["call"]
        self.assertTrue(c["stream"])
        self.assertEqual((c["model"], c["input_tokens"], c["output_tokens"]), ("gpt-test-2026-01", 40, 7))
        self.assertNotIn("approved", json.dumps(event))

    def test_the_other_stream_shape_is_read_too(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url) as (proxy, recorder):
            _, answer, _ = call(proxy, "/v1/messages", {"model": "claude-test", "stream": True, "messages": []})
            self.assertTrue(recorder.flush(5))
        self.assertEqual(answer, b"".join(ANTHROPIC_STREAM))
        c = apir.requests[0]["body"]["events"][0]["data"]["call"]
        self.assertEqual((c["model"], c["input_tokens"], c["output_tokens"]), ("claude-test", 25, 12))

    def test_the_query_string_is_never_recorded_and_a_path_can_be_cut_short(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url, path_depth=1) as (proxy, recorder):
            status, _, _ = call(proxy, "/customers/4521/notes?email=maria@example.com")
            self.assertTrue(recorder.flush(5))
        self.assertEqual(status, 200)
        self.assertEqual(up.requests[0]["path"], "/customers/4521/notes?email=maria@example.com")
        event = apir.requests[0]["body"]["events"][0]
        self.assertEqual(event["data"]["call"]["path"], "/customers")
        self.assertIsNone(event["input_hash"])
        for private in ("4521", "maria", "email"):
            self.assertNotIn(private, json.dumps(event))

    def test_a_tool_call_over_mcp_is_named_from_its_headers(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url) as (proxy, recorder):
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                               "params": {"name": "refund_customer", "arguments": {"customer": "Maria Hernandez"}}}).encode()
            req = urllib.request.Request(f"http://127.0.0.1:{proxy.port}/mcp", data=body, method="POST", headers={
                "Content-Type": "application/json", "Mcp-Method": "tools/call", "Mcp-Name": "refund_customer"})
            with urllib.request.urlopen(req, timeout=10) as res:
                res.read()
            self.assertTrue(recorder.flush(5))
        event = apir.requests[0]["body"]["events"][0]
        c = event["data"]["call"]
        self.assertEqual((c["mcp_method"], c["mcp_name"]), ("tools/call", "refund_customer"))
        self.assertIn("MCP tools/call refund_customer.", event["summary"])
        self.assertEqual(event["input_hash"], sha256_hex(body))
        self.assertNotIn("Maria", json.dumps(event))

    def test_the_health_page_is_the_recorders_own(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url) as (proxy, recorder):
            _, raw, _ = call(proxy, "/_apir/health")
        self.assertEqual(json.loads(raw)["recorder"]["seen"], 0)
        self.assertEqual(up.requests, [])


def raw_call(proxy, path, headers, body=None):
    """One request with exactly these headers, so a Host or an Origin can be set the way a web page's would be."""
    data = json.dumps(body).encode() if body is not None else None
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    try:
        conn.putrequest("POST" if data is not None else "GET", path, skip_host=True, skip_accept_encoding=True)
        for name, value in headers.items():
            conn.putheader(name, value)
        if data is not None:
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        res = conn.getresponse()
        return res.status, res.read()
    finally:
        conn.close()


class WhoMayCall(unittest.TestCase):
    def test_a_web_page_cannot_put_entries_on_the_record(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url) as (proxy, recorder):
            here = f"127.0.0.1:{proxy.port}"
            for sent_by_a_page in ({"Host": here, "Origin": "https://elsewhere.example"},
                                   {"Host": here, "Sec-Fetch-Site": "cross-site"},
                                   {"Host": f"elsewhere.example:{proxy.port}"},  # a name pointed at this machine
                                   {}):                                           # no Host at all
                with mock.patch("sys.stderr", io.StringIO()):
                    status, raw = raw_call(proxy, "/v1/chat/completions", sent_by_a_page, {"model": "m"})
                self.assertEqual(status, 403, sent_by_a_page)
                self.assertIn("refused", json.loads(raw)["error"])
            recorder.flush()
            status, raw = raw_call(proxy, "/_apir/health", {"Host": f"localhost:{proxy.port}"})
        health = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertEqual(health["blocked"], 4)
        self.assertEqual(health["recorder"]["seen"], 0)
        self.assertEqual(up.requests, [])    # nothing was forwarded
        self.assertEqual(apir.requests, [])  # and nothing went on the record

    def test_the_agents_own_process_is_taken_by_any_local_name(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url) as (proxy, recorder):
            for host in (f"127.0.0.1:{proxy.port}", f"localhost:{proxy.port}", f"LOCALHOST:{proxy.port}", f"[::1]:{proxy.port}"):
                status, _ = raw_call(proxy, "/v1/chat/completions", {"Host": host}, {"model": "m"})
                self.assertEqual(status, 200, host)
            status, _ = raw_call(proxy, "/v1/models", {"Host": f"127.0.0.1:{proxy.port}", "Sec-Fetch-Site": "none"})
            self.assertEqual(status, 200)
        self.assertEqual(len(up.requests), 5)

    def test_a_name_the_owner_allowed_is_taken_and_no_other(self):
        with FakeUpstream() as up, FakeAPIR() as apir, recording(up.url, apir.url, allow_hosts=["Recorder"]) as (proxy, recorder):
            status, _ = raw_call(proxy, "/v1/chat/completions", {"Host": f"recorder:{proxy.port}"}, {"model": "m"})
            self.assertEqual(status, 200)
            with mock.patch("sys.stderr", io.StringIO()):
                status, _ = raw_call(proxy, "/v1/chat/completions", {"Host": f"recorder.elsewhere.example:{proxy.port}"}, {"model": "m"})
            self.assertEqual(status, 403)
        self.assertEqual(len(up.requests), 1)


class WhenThingsFail(unittest.TestCase):
    def test_the_agent_carries_on_when_apir_cannot_be_reached(self):
        with FakeUpstream() as up, tempfile.TemporaryDirectory() as d:
            missed = os.path.join(d, "missed.jsonl")
            with recording(up.url, f"http://127.0.0.1:{closed_port()}/api/v1/events", missed_file=missed) as (proxy, recorder):
                status, answer, _ = call(proxy, "/v1/chat/completions", {"model": "gpt-test", "messages": []})
                self.assertTrue(recorder.flush(10))
                st = recorder.stats()
            self.assertEqual((status, answer), (200, JSON_ANSWER))
            self.assertEqual((st["seen"], st["recorded"], st["unanswered"]), (1, 0, 1))
            with open(missed, encoding="utf-8") as f:
                line = json.loads(f.readline())
            self.assertEqual(line["why"], "unanswered")
            self.assertEqual(line["entry"]["output_hash"], sha256_hex(JSON_ANSWER))

    def test_the_record_says_where_its_own_holes_are(self):
        with FakeUpstream() as up, FakeAPIR(answers=[(500, {"error": "down"})]) as apir, recording(up.url, apir.url) as (proxy, recorder):
            call(proxy, "/v1/chat/completions", {"model": "gpt-test", "messages": []})
            self.assertTrue(recorder.flush(5))
            self.assertEqual(recorder.stats()["refused"], 1)
            call(proxy, "/v1/chat/completions", {"model": "gpt-test", "messages": []})
            self.assertTrue(recorder.flush(5))
            st = recorder.stats()
        self.assertEqual((st["seen"], st["recorded"], st["refused"]), (2, 1, 1))
        notice, entry = apir.requests[1]["body"]["events"]
        self.assertEqual(notice["type"], "error")
        self.assertIn("1 call(s)", notice["summary"])
        self.assertIn("refused by APIR", notice["summary"])
        self.assertEqual(notice["data"]["gap"]["refused"], 1)
        self.assertEqual(entry["type"], "tool_call")

    def test_too_fast_is_waited_out_and_sent_once(self):
        with FakeUpstream() as up, FakeAPIR(answers=[(429, {"error": "slow down"})]) as apir, recording(up.url, apir.url) as (proxy, recorder):
            call(proxy, "/v1/chat/completions", {"model": "gpt-test", "messages": []})
            self.assertTrue(recorder.flush(5))
            st = recorder.stats()
        self.assertEqual((st["recorded"], st["refused"]), (1, 0))
        self.assertEqual(len(apir.requests), 2)
        self.assertEqual(len(apir.requests[1]["body"]["events"]), 1)

    def test_an_upstream_that_cannot_be_reached_is_a_502_and_an_entry(self):
        with FakeAPIR() as apir, recording(f"http://127.0.0.1:{closed_port()}", apir.url) as (proxy, recorder):
            with self.assertRaises(urllib.error.HTTPError) as caught:
                call(proxy, "/v1/chat/completions", {"model": "gpt-test", "messages": []})
            self.assertEqual(caught.exception.code, 502)
            caught.exception.close()
            self.assertTrue(recorder.flush(5))
        event = apir.requests[0]["body"]["events"][0]
        self.assertEqual(event["type"], "error")
        self.assertIsNone(event["data"]["call"]["status"])
        self.assertIn("did not answer", event["summary"])


class DryRunAndHelpers(unittest.TestCase):
    def test_a_dry_run_sends_nothing_and_shows_every_entry(self):
        seen = []
        recorder = Recorder(None, dry_run=True, on_entry=seen.append, flush_every=0.05)
        with FakeUpstream() as up:
            proxy = RecordingProxy(up.url, recorder, port=0)
            proxy.start()
            try:
                _, _, sent = call(proxy, "/v1/chat/completions", {"model": "gpt-test", "messages": []})
                self.assertTrue(recorder.flush(5))
            finally:
                proxy.close()
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["input_hash"], sha256_hex(sent))

    def test_a_recorder_needs_somewhere_to_write(self):
        with self.assertRaises(ValueError):
            Recorder(None)
        with self.assertRaises(ValueError):
            Recorder(None, dry_run=True, event_type="made_up")

    def test_facts_are_read_from_the_common_shapes_and_nothing_else_is_kept(self):
        self.assertEqual(call_facts({"model": "m", "usage": {"prompt_tokens": 3, "completion_tokens": 4}, "choices": ["secret"]}),
                         {"model": "m", "input_tokens": 3, "output_tokens": 4})
        self.assertEqual(call_facts({"response": {"model": "r", "usage": {"input_tokens": 9, "output_tokens": 2}}}),
                         {"model": "r", "input_tokens": 9, "output_tokens": 2})
        self.assertEqual(call_facts(["not", "an", "object"]), {})
        self.assertEqual(call_facts({"usage": {"input_tokens": True, "output_tokens": -1}}), {})

    def test_the_setting_to_change_is_named_for_the_common_sdks(self):
        self.assertEqual(base_url_hint("https://api.openai.com", "127.0.0.1", 8787), ["OPENAI_BASE_URL=http://127.0.0.1:8787/v1"])
        self.assertEqual(base_url_hint("https://api.anthropic.com", "127.0.0.1", 8787), ["ANTHROPIC_BASE_URL=http://127.0.0.1:8787"])
        self.assertEqual(base_url_hint("https://generativelanguage.googleapis.com", "127.0.0.1", 8787), ["GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:8787"])
        self.assertIn("http://127.0.0.1:9000/api", base_url_hint("https://openrouter.ai/api", "127.0.0.1", 9000)[0])

    def test_the_command_needs_a_key_unless_it_is_a_dry_run(self):
        err = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=False), contextlib.redirect_stderr(err):
            os.environ.pop("APIR_API_KEY", None)
            code = cli.main(["proxy", "--upstream", "https://api.openai.com", "--agent", AGENT])
        self.assertEqual(code, 2)
        self.assertIn("APIR_API_KEY", err.getvalue())
        self.assertIn("--dry-run", err.getvalue())


if __name__ == "__main__":
    unittest.main()

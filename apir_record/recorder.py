"""Record an agent's API calls on its APIR log book, automatically.

Until this module an agent's owner wrote a line of code for every action they
wanted on the record. The recorder writes the record instead. It is a small
HTTP proxy you run beside your agent, on your own machine or in your own
container. You point the agent's SDK at it with one setting (the base URL), and
every call the agent makes through it becomes one entry on the agent's log
book::

    APIR_API_KEY=... apir-record proxy --agent <agent id> --upstream https://api.openai.com
    OPENAI_BASE_URL=http://127.0.0.1:8787/v1 python your_agent.py

What leaves your machine, for each call: the SHA-256 of the request body, the
SHA-256 of the response body, both sizes, the method, the host and the path
(never the query string), the status, the time it took, where the body says
so the model's name and the token counts, and for a tool call over MCP the
method and the tool's name from its two MCP headers. What never leaves: the
request, the response, any other header, any key. Run it with ``--dry-run`` first and it prints
each entry instead of sending it, so you can read exactly what would go.

What a recorder entry shows, and what it does not. It shows that a call with
that request and that answer passed through the recorder at that time, and the
hash chain and the outside timestamp then show the entry was not changed later.
It is written by software the agent's owner runs, so it cannot show a call that
went around the recorder, and APIR never saw the content: whoever holds the
bytes can prove they match the hashes, nobody else can read them.

The recorder never stands between the agent and its answer. The call is
forwarded first and recorded after, on a background thread. If APIR cannot be
reached the agent carries on, the missed entries are counted (and written to a
file if you name one), and the next entry that does get through is preceded by a
notice saying how many calls are missing and between which times. The record
says where its own holes are.
"""
from __future__ import annotations

import atexit
import datetime
import hashlib
import http.client
import json
import queue
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Iterable, Mapping

from . import __version__
from .events import MAX_BATCH, APIRError, EventsClient, make_event

__all__ = ["Recorder", "RecordingProxy", "base_url_hint", "call_facts"]

#: Headers that belong to one hop and are never forwarded.
_HOP = frozenset(("connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection",
                  "te", "trailer", "transfer-encoding", "upgrade"))
#: The most of a JSON body that is parsed for the model's name and the token counts.
_PARSE_LIMIT = 4 * 1024 * 1024
_HEALTH_PATH = "/_apir/health"


def _now_iso(t: "float | None" = None) -> str:
    d = datetime.datetime.fromtimestamp(time.time() if t is None else t, datetime.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


def _int(value: Any) -> "int | None":
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def call_facts(obj: Any, facts: "dict | None" = None) -> dict:
    """Pick the model's name and the token counts out of one JSON object of a model API.

    Reads the shapes the common APIs use: ``model`` and ``usage`` at the top
    level or under ``message`` or ``response``; ``prompt_tokens`` or
    ``input_tokens``; ``completion_tokens`` or ``output_tokens``. A stream
    reports counts as it goes, so the largest seen is kept. Anything else in
    the object is ignored and nothing of it is kept.
    """
    facts = {} if facts is None else facts
    if not isinstance(obj, Mapping):
        return facts
    for holder in (obj, obj.get("message"), obj.get("response")):
        if not isinstance(holder, Mapping):
            continue
        model = holder.get("model")
        if isinstance(model, str) and model and "model" not in facts:
            facts["model"] = model[:120]
        usage = holder.get("usage")
        if isinstance(usage, Mapping):
            for name, keys in (("input_tokens", ("input_tokens", "prompt_tokens")),
                               ("output_tokens", ("output_tokens", "completion_tokens"))):
                for key in keys:
                    n = _int(usage.get(key))
                    if n is not None and n >= facts.get(name, -1):
                        facts[name] = n
    return facts


class _StreamFacts:
    """Reads a server-sent-event stream a line at a time and keeps only the facts of the call."""

    def __init__(self) -> None:
        self.facts: dict = {}
        self._rest = b""

    def feed(self, chunk: bytes) -> None:
        data = self._rest + chunk
        lines = data.split(b"\n")
        self._rest = lines.pop()[-_PARSE_LIMIT:]
        for line in lines:
            line = line.strip()
            if not line.startswith(b"data:"):
                continue
            payload = line[5:].strip()
            if not payload.startswith(b"{") or len(payload) > _PARSE_LIMIT:
                continue
            try:
                call_facts(json.loads(payload.decode("utf-8")), self.facts)
            except (ValueError, UnicodeDecodeError):
                continue


class Recorder:
    """Puts finished API calls on an agent's log book, in the background.

    ``client`` is the :class:`EventsClient` of the agent. ``event_type`` is the
    type each call is recorded as: ``tool_call`` by default, which the trust
    genome counts as conduct. ``missed_file`` names a file that every entry
    which did not reach APIR is appended to, one JSON object a line.
    ``dry_run`` sends nothing and hands each entry to ``on_entry`` instead.
    """

    def __init__(self, client: "EventsClient | None", *, event_type: str = "tool_call", mode: str = "proxy",
                 flush_every: float = 1.0, max_queue: int = 5000, missed_file: "str | None" = None,
                 dry_run: bool = False, on_entry: "Callable[[dict], None] | None" = None,
                 retry_wait: float = 5.0) -> None:
        if client is None and not dry_run:
            raise ValueError("A Recorder needs an EventsClient, unless dry_run is set.")
        make_event(event_type, "x")  # refuses a type the endpoint does not take
        self.client = client
        self.event_type = event_type
        self.mode = mode
        self.flush_every = flush_every
        self.missed_file = missed_file
        self.dry_run = dry_run
        self.on_entry = on_entry
        self.retry_wait = retry_wait
        self._queue: "queue.Queue[dict]" = queue.Queue(max_queue)
        self._lock = threading.Lock()
        self._stats = {"seen": 0, "recorded": 0, "dropped": 0, "refused": 0, "unanswered": 0}
        self._gap: "dict | None" = None
        self._pending = 0
        self._stop = threading.Event()
        self._idle = threading.Event()
        self._idle.set()
        self._thread = threading.Thread(target=self._run, name="apir-recorder", daemon=True)
        self._thread.start()
        atexit.register(self.close)

    # ---- what the caller uses ----
    def record_call(self, *, method: str, host: str, path: str, status: "int | None", request_hash: "str | None",
                    response_hash: "str | None", request_bytes: int, response_bytes: int, started: float,
                    duration_ms: int, facts: "Mapping | None" = None, stream: bool = False,
                    incomplete: "str | None" = None, error: "str | None" = None) -> None:
        """Queue one call. Never blocks and never raises: a full queue drops the entry and counts it."""
        try:
            event = self._event(method=method, host=host, path=path, status=status, request_hash=request_hash,
                                response_hash=response_hash, request_bytes=request_bytes,
                                response_bytes=response_bytes, started=started, duration_ms=duration_ms,
                                facts=dict(facts or {}), stream=stream, incomplete=incomplete, error=error)
        except (ValueError, TypeError) as err:  # an entry the endpoint would refuse is counted, not sent
            self._count("refused", 1, started, {"error": str(err)})
            return
        with self._lock:
            self._stats["seen"] += 1
            self._pending += 1
            self._idle.clear()
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            self._settled(1)
            self._count("dropped", 1, started, event)

    def stats(self) -> dict:
        """How many calls were seen, recorded, dropped (queue full), refused by APIR, or sent with no answer."""
        with self._lock:
            return dict(self._stats, waiting=self._queue.qsize())

    def flush(self, timeout: float = 15.0) -> bool:
        """Wait until everything queued so far has been sent or counted. False if it took longer than ``timeout``."""
        return self._idle.wait(timeout)

    def close(self, timeout: float = 15.0) -> None:
        """Send what is waiting, then stop the background thread."""
        if self._stop.is_set():
            return
        self.flush(timeout)
        self._stop.set()
        self._thread.join(timeout)

    # ---- inside ----
    def _event(self, *, method: str, host: str, path: str, status: "int | None", request_hash: "str | None",
               response_hash: "str | None", request_bytes: int, response_bytes: int, started: float,
               duration_ms: int, facts: dict, stream: bool, incomplete: "str | None", error: "str | None") -> dict:
        path = (path.split("?", 1)[0] or "/")[:300]
        call: dict = {"method": method.upper()[:10], "host": host[:200], "path": path, "status": status,
                      "started_at": _now_iso(started), "ms": int(duration_ms),
                      "request_bytes": int(request_bytes), "response_bytes": int(response_bytes)}
        if stream:
            call["stream"] = True
        if incomplete:
            call["incomplete"] = True
        for key in ("model", "model_requested", "input_tokens", "output_tokens", "mcp_method", "mcp_name"):
            if facts.get(key) is not None:
                call[key] = facts[key]
        if error:
            call["error"] = error[:300]
        answered = f"answered {status}" if status is not None else "did not answer"
        summary = f"{call['method']} {path} at {host} {answered} in {int(duration_ms)} ms."
        model = call.get("model") or call.get("model_requested")
        if model:
            summary += f" Model {model}."
        if call.get("mcp_method"):
            summary += f" MCP {call['mcp_method']}" + (f" {call['mcp_name']}." if call.get("mcp_name") else ".")
        if "input_tokens" in call or "output_tokens" in call:
            summary += f" Tokens: {call.get('input_tokens', 'not stated')} in, {call.get('output_tokens', 'not stated')} out."
        if incomplete:
            summary += f" {incomplete[:200]}"
        if error:
            summary += f" {error[:200]}"
        summary += f" Recorded by apir-record {__version__} ({self.mode})."
        return make_event("error" if status is None else self.event_type, summary[:1000],
                          input_hash=request_hash, output_hash=response_hash,
                          data={"recorder": {"name": "apir-record", "version": __version__, "mode": self.mode},
                                "call": call})

    def _settled(self, n: int) -> None:
        with self._lock:
            self._pending = max(0, self._pending - n)
            if self._pending == 0:
                self._idle.set()

    def _count(self, what: str, n: int, at: float, entry: "dict | None" = None) -> None:
        with self._lock:
            self._stats[what] += n
            gap = self._gap or {"from": _now_iso(at), "to": _now_iso(at), "dropped": 0, "refused": 0, "unanswered": 0}
            gap["to"] = _now_iso()
            gap[what] += n
            self._gap = gap
        if self.missed_file and entry is not None:
            try:
                with open(self.missed_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"why": what, "at": _now_iso(), "entry": entry}, ensure_ascii=False) + "\n")
            except OSError:
                pass

    def _restore_gap(self, old: dict) -> None:
        with self._lock:
            now = self._gap
            if now is None:
                self._gap = old
                return
            now["from"] = min(now["from"], old["from"])
            for k in ("dropped", "refused", "unanswered"):
                now[k] += old[k]

    def _gap_notice(self, gap: "dict | None") -> "dict | None":
        if not gap:
            return None
        missing = gap["dropped"] + gap["refused"] + gap["unanswered"]
        parts = []
        if gap["dropped"]:
            parts.append(f"{gap['dropped']} not sent because the recorder's queue was full")
        if gap["refused"]:
            parts.append(f"{gap['refused']} refused by APIR")
        if gap["unanswered"]:
            parts.append(f"{gap['unanswered']} sent with no answer, so they may or may not be above this entry")
        return make_event(
            "error",
            f"Recorder notice: {missing} call(s) between {gap['from']} and {gap['to']} are not confirmed on this "
            f"record ({'; '.join(parts)}). Recorded by apir-record {__version__} ({self.mode}).",
            data={"recorder": {"name": "apir-record", "version": __version__, "mode": self.mode}, "gap": gap})

    def _run(self) -> None:
        while True:
            batch: list = []
            try:
                batch.append(self._queue.get(timeout=self.flush_every))
            except queue.Empty:
                if self._stop.is_set():
                    return
                continue
            while len(batch) < MAX_BATCH - 1:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                self._send(batch)
            finally:
                self._settled(len(batch))

    def _send(self, batch: list) -> None:
        if self.dry_run:
            for e in batch:
                if self.on_entry:
                    self.on_entry(e)
            with self._lock:
                self._stats["recorded"] += len(batch)
            return
        with self._lock:
            old_gap, self._gap = self._gap, None
        notice = self._gap_notice(old_gap)
        events = ([notice] if notice else []) + batch
        offset = 1 if notice else 0
        for attempt in range(3):
            try:
                self.client.send(events)
                with self._lock:
                    self._stats["recorded"] += len(batch)
                for e in batch:
                    if self.on_entry:
                        self.on_entry(e)
                return
            except APIRError as err:
                if old_gap and err.recorded < 1 and not (err.status == 429 and attempt < 2):
                    self._restore_gap(old_gap)  # the notice did not get on the record: keep what it said
                done = max(0, err.recorded - offset)  # entries of this batch that are on the record
                with self._lock:
                    self._stats["recorded"] += min(done, len(batch))
                if err.status is None:
                    # No answer: these may or may not be on the record. Sending them again could record them twice.
                    for e in batch[done:]:
                        self._count("unanswered", 1, time.time(), e)
                    return
                if err.status == 429 and attempt < 2:
                    # Refused whole for being too fast: nothing of this request is on the record, so it is safe to resend.
                    if self._stop.wait(self.retry_wait):
                        break
                    continue
                for e in batch[done:]:
                    self._count("refused", 1, time.time(), dict(e, refused_with=f"{err.status}: {err}"[:300]))
                return
            except Exception as err:  # the recorder must never take the agent down
                if old_gap:
                    self._restore_gap(old_gap)
                for e in batch:
                    self._count("refused", 1, time.time(), dict(e, refused_with=repr(err)[:300]))
                return
        if old_gap:
            self._restore_gap(old_gap)
        for e in batch:
            self._count("refused", 1, time.time(), dict(e, refused_with="stopped while waiting to resend"))


def base_url_hint(upstream: str, host: str, port: int) -> "list[str]":
    """The setting that points a common SDK at the recorder, for the upstream it forwards to."""
    u = urllib.parse.urlsplit(upstream)
    here = f"http://{host}:{port}"
    name = (u.hostname or "").lower()
    if name.endswith("openai.com"):
        return [f"OPENAI_BASE_URL={here}/v1"]
    if name.endswith("anthropic.com"):
        return [f"ANTHROPIC_BASE_URL={here}"]
    if name == "generativelanguage.googleapis.com":
        return [f"GOOGLE_GEMINI_BASE_URL={here}"]
    return [f"Set your client's base URL to {here}{u.path.rstrip('/')} in place of {upstream.rstrip('/')}"]


def _host_name(value: str) -> str:
    """The name in a Host header or an address, lowercased, without its port or brackets."""
    v = value.strip().lower()
    if v.startswith("["):  # [::1]:8787
        return v[1:v.index("]")] if "]" in v else v[1:]
    if v.count(":") == 1:  # name:port or 127.0.0.1:port
        return v.split(":", 1)[0]
    return v  # a bare name, or a bare IPv6 address


class RecordingProxy:
    """A local HTTP proxy that forwards every request to ``upstream`` and records each call.

    ``upstream`` is the API's address, for example ``https://api.openai.com``.
    A path in it is kept as a prefix. ``host`` should stay ``127.0.0.1``: the
    proxy speaks plain HTTP and forwards whatever credentials a caller sends.
    ``path_depth`` keeps only that many leading parts of each path on the
    record (``/customers/4521/notes`` at depth 1 is ``/customers``), for an API
    whose paths carry names or numbers of people. The query string is never
    recorded at any depth.

    The proxy takes a request only when its ``Host`` header names this machine
    (``127.0.0.1``, ``localhost``, ``::1``, the address it listens on, or a
    name in ``allow_hosts``) and no browser sent it (no ``Origin`` header, no
    cross-site ``Sec-Fetch-Site``). Anything else is answered 403, is not
    forwarded and is not recorded, so a web page open on the same machine
    cannot put entries on the agent's record. It does not stop another program
    run by the same user on the same machine.
    """

    def __init__(self, upstream: str, recorder: Recorder, *, host: str = "127.0.0.1", port: int = 8787,
                 timeout: float = 600.0, path_depth: "int | None" = None,
                 allow_hosts: "Iterable[str] | None" = None) -> None:
        u = urllib.parse.urlsplit(upstream)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError("upstream must be an http or https address, for example https://api.openai.com")
        # Who may call the recorder. A request is taken only when its Host header names this machine (or a name
        # the owner allowed) and it was not sent by a web page. Without this, a page open in a browser on the
        # same machine could push requests through the recorder and put entries on the agent's record that the
        # agent never made, and a page whose name is re-pointed at 127.0.0.1 could read what comes back.
        names = {"127.0.0.1", "localhost", "::1"}
        if host and host not in ("0.0.0.0", "::"):
            names.add(_host_name(host))
        names.update(_host_name(n) for n in (allow_hosts or ()) if n and n.strip())
        self.allowed_hosts = frozenset(names)
        self.blocked = 0
        self.upstream = upstream.rstrip("/")
        self.scheme = u.scheme
        self.up_host = u.hostname
        self.up_port = u.port or (443 if u.scheme == "https" else 80)
        self.up_netloc = u.netloc
        self.prefix = u.path.rstrip("/")
        self.recorder = recorder
        self.timeout = timeout
        self.path_depth = path_depth
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:  # the access log would print paths; the record is the log
                pass

            def _any(self) -> None:
                proxy._handle(self)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _any

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.server.daemon_threads = True
        self.host, self.port = self.server.server_address[0], self.server.server_address[1]

    def serve_forever(self) -> None:
        self.server.serve_forever()

    def start(self) -> threading.Thread:
        t = threading.Thread(target=self.server.serve_forever, name="apir-proxy", daemon=True)
        t.start()
        return t

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.recorder.close()

    def _shown_path(self, path: str) -> str:
        path = path.split("?", 1)[0] or "/"
        if self.path_depth is None:
            return path
        parts = [p for p in path.split("/") if p][:max(0, self.path_depth)]
        return "/" + "/".join(parts)

    def _refusal(self, h: BaseHTTPRequestHandler) -> "str | None":
        """Why this request is not taken, or None when it is. Nothing refused is forwarded or recorded."""
        if _host_name(h.headers.get("Host") or "") not in self.allowed_hosts:
            return ("apir-record proxy refused this request: its Host header names an address the recorder was not "
                    "started for. Call the recorder at the address it printed when it started, or start it with "
                    "--allow-host <name> if the agent reaches it by another name.")
        site = (h.headers.get("Sec-Fetch-Site") or "none").strip().lower()
        if h.headers.get("Origin") or site not in ("none", "same-origin"):
            return ("apir-record proxy refused this request: it was sent by a web page. The recorder takes calls "
                    "from the agent's own process, not from a browser.")
        return None

    # ---- one request ----
    def _handle(self, h: BaseHTTPRequestHandler) -> None:
        why = self._refusal(h)
        if why:
            self.blocked += 1
            if self.blocked == 1:
                sys.stderr.write(why + " Later refusals are counted at /_apir/health and not printed.\n")
            self._answer(h, 403, {"error": why})
            return
        if h.path == _HEALTH_PATH:
            self._answer(h, 200, {"ok": True, "upstream": self.upstream, "blocked": self.blocked,
                                  "recorder": self.recorder.stats()})
            return
        started = time.time()
        try:
            body = self._read_body(h)
        except (ValueError, OSError):
            self._answer(h, 400, {"error": "apir-record proxy could not read the request body."})
            return
        request_hash = hashlib.sha256(body).hexdigest() if body else None
        facts: dict = {}
        if body and len(body) <= _PARSE_LIMIT and body[:1] in (b"{", b" ", b"\n"):
            try:
                asked = json.loads(body.decode("utf-8"))
                if isinstance(asked, Mapping):
                    if isinstance(asked.get("model"), str) and asked["model"]:
                        facts["model_requested"] = asked["model"][:120]
            except (ValueError, UnicodeDecodeError):
                pass

        # A tool call over MCP names its method and its tool in two headers, put there so that software in
        # between can see them without reading the body (Streamable HTTP transport, specification 2026-07-28).
        for header, key in (("Mcp-Method", "mcp_method"), ("Mcp-Name", "mcp_name")):
            value = h.headers.get(header)
            if value:
                facts[key] = value.strip()[:120]

        headers = {k: v for k, v in h.headers.items() if k.lower() not in _HOP and k.lower() not in ("host", "content-length", "accept-encoding")}
        headers["Host"] = self.up_netloc
        headers["Accept-Encoding"] = "identity"  # so the bytes hashed are the bytes of the answer itself
        if body or h.command in ("POST", "PUT", "PATCH"):
            headers["Content-Length"] = str(len(body))
        conn_cls = http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(self.up_host, self.up_port, timeout=self.timeout)
        try:
            conn.request(h.command, self.prefix + h.path, body=body or None, headers=headers)
            resp = conn.getresponse()
        except Exception as err:
            conn.close()
            ms = int((time.time() - started) * 1000)
            self.recorder.record_call(method=h.command, host=self.up_host, path=self._shown_path(h.path), status=None,
                                      request_hash=request_hash, response_hash=None, request_bytes=len(body),
                                      response_bytes=0, started=started, duration_ms=ms, facts=facts,
                                      error=f"The upstream could not be reached: {err.__class__.__name__}.")
            self._answer(h, 502, {"error": f"apir-record proxy could not reach {self.upstream}: {err}"})
            return

        digest = hashlib.sha256()
        size = 0
        incomplete: "str | None" = None
        content_type = (resp.getheader("Content-Type") or "").lower()
        encoded = (resp.getheader("Content-Encoding") or "identity").lower() not in ("identity", "")
        is_stream = "text/event-stream" in content_type
        stream_facts = _StreamFacts() if is_stream and not encoded else None
        kept = bytearray() if (not is_stream and not encoded and "json" in content_type) else None
        try:
            h.send_response_only(resp.status, resp.reason)
            length = resp.getheader("Content-Length")
            for k, v in resp.getheaders():
                if k.lower() in _HOP or k.lower() == "content-length":
                    continue
                h.send_header(k, v)
            if length is not None:
                h.send_header("Content-Length", length)
            h.send_header("Connection", "close")
            h.end_headers()
        except OSError:
            incomplete = "The caller closed the connection before the answer began."
        while incomplete is None and h.command != "HEAD":
            try:
                chunk = resp.read1(65536)
            except (http.client.HTTPException, OSError) as err:
                incomplete = f"The upstream ended the answer early ({err.__class__.__name__})."
                break
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            if stream_facts is not None:
                stream_facts.feed(chunk)
            elif kept is not None and size <= _PARSE_LIMIT:
                kept.extend(chunk)
            try:
                h.wfile.write(chunk)
                h.wfile.flush()
            except OSError:
                incomplete = "The caller closed the connection before the answer ended."
        conn.close()
        h.close_connection = True

        if stream_facts is not None:
            facts.update(stream_facts.facts)
        elif kept is not None and size <= _PARSE_LIMIT:
            try:
                call_facts(json.loads(bytes(kept).decode("utf-8")), facts)
            except (ValueError, UnicodeDecodeError):
                pass
        self.recorder.record_call(method=h.command, host=self.up_host, path=self._shown_path(h.path), status=resp.status,
                                  request_hash=request_hash, response_hash=digest.hexdigest() if size else None,
                                  request_bytes=len(body), response_bytes=size, started=started,
                                  duration_ms=int((time.time() - started) * 1000), facts=facts, stream=is_stream,
                                  incomplete=incomplete)

    @staticmethod
    def _read_body(h: BaseHTTPRequestHandler) -> bytes:
        if (h.headers.get("Transfer-Encoding") or "").lower() == "chunked":
            out = bytearray()
            while True:
                line = h.rfile.readline(65537).strip()
                n = int(line.split(b";", 1)[0] or b"0", 16)
                if n == 0:
                    while h.rfile.readline(65537).strip():
                        pass
                    return bytes(out)
                out.extend(h.rfile.read(n))
                h.rfile.readline(3)
        n = int(h.headers.get("Content-Length") or 0)
        return h.rfile.read(n) if n > 0 else b""

    @staticmethod
    def _answer(h: BaseHTTPRequestHandler, status: int, obj: dict) -> None:
        raw = json.dumps(obj).encode("utf-8")
        try:
            h.send_response_only(status)
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(raw)))
            h.send_header("Connection", "close")
            h.end_headers()
            if h.command != "HEAD":
                h.wfile.write(raw)
        except OSError:
            pass
        h.close_connection = True


def _print_entry(entry: dict) -> None:
    sys.stdout.write(json.dumps(entry, ensure_ascii=False) + "\n")
    sys.stdout.flush()

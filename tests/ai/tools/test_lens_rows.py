"""Tests for sandroid.ai.tools.lens_rows (the AI row highlight tools).

Rows come from a temporary session flow log (the no-lens fallback), from fake
lens row sources, or from a fake monitor controller. The classifier's model is
a scripted fake client behind a real gateway; nothing touches a device or the
network.
"""

from __future__ import annotations

import json
import re
import threading
import time

import pytest

from sandroid.ai import agents, loop
from sandroid.ai.agents import Gateway, GatewayClient
from sandroid.ai.client import StreamChunk, StreamError, Usage
from sandroid.ai.loop import RunContext
from sandroid.ai.tools import lens_rows
from sandroid.ai.tools.registry import RiskTier, ToolError, get_tool_registry
from sandroid.ai.tools.toolsets import LONG_TIMEOUT_S, TOOLSET_TABLE
from sandroid.services import mitmproxy_flow_log
from sandroid.services import row_highlights as rh

# -- fixtures ---------------------------------------------------------------------------


def _record(seq, fid, method, host, path, status, **extra):
    rec = {
        "seq": seq,
        "id": fid,
        "ts_start": 1000.0 + seq,
        "ts_end": 1000.5 + seq,
        "method": method,
        "host": host,
        "path": path,
        "status_code": status,
        "error": None,
        "request_bytes": extra.pop("request_bytes", 10),
        "response_bytes": extra.pop("response_bytes", 100),
        "app": extra.pop("app", "com.example"),
        "request_content_type": extra.pop("req_type", None),
        "response_content_type": extra.pop("resp_type", None),
    }
    rec.update(extra)
    return rec


def _body(content, encoding="utf-8", size=None):
    return {
        "content": content,
        "encoding": encoding,
        "truncated": False,
        "size_bytes": size if size is not None else len(content),
        "bytes_read": len(content),
    }


@pytest.fixture
def flow_dir(tmp_path, monkeypatch):
    d = tmp_path / "mitm_flows"
    (d / "details").mkdir(parents=True)
    records = [
        _record(
            1,
            "a1",
            "POST",
            "api.example.com",
            "/v1/track?imei=3567",
            200,
            req_type="application/json",
            resp_type="application/json",
            request_bytes=300,
        ),
        _record(
            2,
            "a2",
            "GET",
            "cdn.example.org",
            "/img.png",
            200,
            resp_type="image/png",
            response_bytes=34000,
        ),
        _record(
            3,
            "a3",
            "POST",
            "other.net",
            "/login",
            401,
            req_type="application/x-www-form-urlencoded",
            app="com.other",
        ),
        _record(4, "tls-4", "TLS", "pinned.example.com", "", None, kind="tls"),
    ]
    with open(d / "flows.jsonl", "w") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")
    details = {
        "a1": {
            "id": "a1",
            "request_headers": [
                ["Authorization", "Bearer s3cr3t"],
                ["Content-Type", "application/json"],
            ],
            "response_headers": [["Content-Type", "application/json"]],
            "request_body": _body(json.dumps({"email": "alice@example.com"})),
            "response_body": _body('{"ok": true}'),
        },
        "a2": {
            "id": "a2",
            "request_headers": [["Accept", "image/*"]],
            "response_headers": [["Content-Type", "image/png"]],
            "request_body": _body(""),
            "response_body": _body("iVBORw0KGgo=", "base64", 34000),
        },
        "a3": {
            "id": "a3",
            "request_headers": [["Content-Type", "application/x-www-form-urlencoded"]],
            "response_headers": [],
            "request_body": _body("user=bob&pass=hunter2"),
            "response_body": _body("denied"),
        },
    }
    for fid, detail in details.items():
        (d / "details" / f"{fid}.json").write_text(json.dumps(detail))
    monkeypatch.setattr(mitmproxy_flow_log, "resolve_flow_dir", lambda: d)
    mitmproxy_flow_log._CURSOR_CACHE.clear()
    return d


@pytest.fixture
def store(tmp_path, monkeypatch):
    """A fresh singleton store bound to a temp session folder."""
    session = tmp_path / "session"
    monkeypatch.setattr("sandroid.ai.results.session_root", lambda: session)
    monkeypatch.setattr("sandroid.core.timeline.emit", lambda *a, **k: None)
    rh.reset_for_tests()
    instance = rh.get_row_highlights()
    yield instance
    rh.reset_for_tests()


def _as_subagent():
    return loop._current_run_context.set(RunContext(agent_id="a-re-abcdef"))


# -- table / exposure ---------------------------------------------------------------------


def test_toolset_entries_and_risk():
    for name in ("find_rows", "classify_rows", "highlight_rows", "clear_highlights"):
        assert TOOLSET_TABLE[name].core is True
        assert TOOLSET_TABLE[name].toolset == "lenses"
    assert TOOLSET_TABLE["get_rows"].core is False
    assert TOOLSET_TABLE["classify_rows"].timeout_s >= LONG_TIMEOUT_S
    reg = get_tool_registry()
    for name in (
        "find_rows",
        "classify_rows",
        "highlight_rows",
        "clear_highlights",
        "get_rows",
    ):
        spec = reg.get_spec(name)
        assert spec.risk == RiskTier.READ_ONLY
        assert not spec.resources


def test_orchestrator_only_tools_are_hidden_from_subagents():
    reg = get_tool_registry()
    names = {s.name for s in reg.specs() if agents.RESEARCHER.allows(s)}
    assert {"find_rows", "get_rows"} <= names
    assert not names & {"classify_rows", "highlight_rows", "clear_highlights"}
    assert {"classify_rows", "highlight_rows", "clear_highlights"} <= (
        agents.ORCHESTRATOR_ONLY_TOOL_NAMES
    )


def test_mutating_tools_refuse_in_a_subagent(store, flow_dir):
    token = _as_subagent()
    try:
        for call in (
            lambda: lens_rows.highlight_rows("network", keys=["a1"], label="x"),
            lambda: lens_rows.clear_highlights(),
            lambda: lens_rows.classify_rows("network", "pii"),
            lambda: lens_rows.find_rows(
                "network", {"method": ["POST"]}, apply="filter"
            ),
        ):
            with pytest.raises(ToolError) as err:
                call()
            assert err.value.code == "denied"
        # Reading is fine.
        assert lens_rows.find_rows("network", {"method": ["POST"]})["matched"] == 2
    finally:
        loop._current_run_context.reset(token)
    assert store.sets() == []


# -- find_rows: where predicates ------------------------------------------------------------


@pytest.mark.parametrize(
    ("where", "expected"),
    [
        ({"method": ["post"]}, ["a1", "a3"]),
        ({"method": "GET"}, ["a2"]),
        ({"host_glob": ["*.example.com"]}, ["a1", "TLS4"]),
        ({"path_glob": ["/v1/*"]}, ["a1"]),
        ({"path_glob": ["img.png"]}, ["a2"]),
        ({"url_regex": r"track\?imei=\d+"}, ["a1"]),
        ({"status": "4xx"}, ["a3"]),
        ({"status": [200]}, ["a1", "a2"]),
        ({"content_type_glob": "*json*"}, ["a1"]),
        ({"app": "com.other"}, ["a3"]),
        ({"min_bytes": 1000}, ["a2"]),
        ({"max_bytes": 110}, ["a3", "TLS4"]),
        ({"kind": "flow"}, ["a1", "a2", "a3"]),
        ({"kind": "tls"}, ["TLS4"]),
        ({"text": "handshake failed"}, ["TLS4"]),
        ({"text": "OTHER.NET"}, ["a3"]),
        ({"body_contains": "alice@"}, ["a1"]),
        ({"body_contains": "hunter2", "method": ["POST"]}, ["a3"]),
        ({"header_contains": "authorization"}, ["a1"]),
        ({"body_contains": r"pass=\w+", "regex": True}, ["a3"]),
    ],
)
def test_find_rows_network_predicates(store, flow_dir, where, expected):
    # The TLS record id tls-4 is namespaced by its flow dir (tls_row_key).
    expected = [
        rh.tls_row_key(flow_dir, "tls-4") if k == "TLS4" else k for k in expected
    ]
    result = lens_rows.find_rows("network", where)
    assert result["source"] == "flow_log"
    assert result["shown_basis"] == lens_rows.SHOWN_BASIS_FALLBACK
    assert result["keys"] == expected
    assert result["scanned"] == 4  # the TLS failure row is a row (tls-4)
    assert result["matched"] == len(expected)
    assert result["scope"] == "shown"
    assert result["hidden_by_lens_filters"] == 0
    assert f"{len(expected)} of 4 network rows" in result["summary"]
    assert "highlight_id" not in result


def test_find_rows_rejects_unknown_fields_and_bad_regex(store, flow_dir):
    with pytest.raises(ToolError) as err:
        lens_rows.find_rows("network", {"verb": "POST"})
    assert err.value.code == "invalid_arguments"
    with pytest.raises(ToolError):
        lens_rows.find_rows("network", {"url_regex": "("})
    with pytest.raises(ToolError):
        lens_rows.find_rows("files", {"method": ["GET"]})
    with pytest.raises(ToolError):
        lens_rows.find_rows("timeline", {})


def test_find_rows_apply_creates_extends_and_filters(store, flow_dir):
    result = lens_rows.find_rows(
        "network", {"method": ["POST"]}, apply="highlight", label="POST requests"
    )
    hid = result["highlight_id"]
    hs = store.get(hid)
    assert hs.origin == "structural"
    assert hs.label == "POST requests"
    assert set(hs.reasons) == {"a1", "a3"}
    assert hs.basis["through_seq"] == 4
    assert store.filter_set("network") is None
    assert "Highlighted 2 of 4" in result["summary"]
    more = lens_rows.find_rows(
        "network", {"method": ["GET"]}, apply="filter", highlight_id=hid
    )
    assert more["highlight_id"] == hid
    assert set(store.keys(hid)) == {"a1", "a3", "a2"}
    assert store.filter_set("network") == hid
    # Session persistence: <session>/ai/highlights.json
    path = store.path
    assert path is not None
    assert store.flush()
    assert path.is_file()
    nothing = lens_rows.find_rows("network", {"method": ["PUT"]}, apply="highlight")
    assert nothing["highlight_id"] is None
    assert len(store.sets("network")) == 1


def test_find_rows_reports_full_limit_error(store, flow_dir):
    for i in range(rh.MAX_SETS_PER_LENS):
        store.create("network", f"s{i}")
    with pytest.raises(ToolError) as err:
        lens_rows.find_rows("network", {"method": ["GET"]}, apply="highlight")
    assert err.value.code == "invalid_arguments"
    assert "clear_highlights" in err.value.hint


# -- lens row sources --------------------------------------------------------------------------


def test_lens_source_wins_and_counts_hidden_rows(store, flow_dir):
    rows = [
        {"key": "f1", "flow_id": "a1", "shown": True, "method": "POST", "host": "h"},
        {"key": "f3", "flow_id": "a3", "shown": False, "method": "POST", "host": "h"},
        {
            "key": "t1",
            "flow_id": None,
            "shown": True,
            "method": "TLS",
            "kind": "tls",
            "host": "h",
            "time": time.time(),
        },
    ]
    store.register_row_source("network", lambda: rows, None)
    result = lens_rows.find_rows("network", {"method": ["POST"]})
    assert result["source"] == "lens"
    # Flow ids of the shown rows; the hidden one is counted, not listed.
    assert result["keys"] == ["a1"]
    assert result["scanned"] == 1
    assert result["hidden_by_lens_filters"] == 1
    assert "scope='all'" in result["hidden_hint"]
    # The stdout-only TLS row has no key yet: counted, never listed.
    assert result["not_in_flow_log_yet"] == 1
    every = lens_rows.find_rows("network", {"method": ["POST"]}, scope="all")
    assert every["keys"] == ["a1", "a3"]
    assert every["hidden_by_lens_filters"] == 1
    with pytest.raises(ToolError):
        lens_rows.find_rows("network", {}, scope="visible")
    # Bodies are still read through the flow log by flow id.
    assert lens_rows.find_rows("network", {"body_contains": "alice"})["keys"] == ["a1"]


FILE_ROWS = [
    {
        "key": "/data/user/0/com.x/shared_prefs/p.xml",
        "path": "/data/user/0/com.x/shared_prefs/p.xml",
        "shown": True,
        "ops": "CM",
        "count": 5,
        "processes": ["com.x"],
        "watched": True,
        "app": "com.x",
        "review_kind": None,
    },
    {
        "key": "/data/data/com.x/databases/c.db",
        "path": "/data/data/com.x/databases/c.db",
        "shown": False,
        "ops": "D",
        "count": 1,
        "processes": ["android.process.acore"],
        "watched": False,
        "app": "com.x",
        "review_kind": "deleted",
    },
    {
        "key": "/data/data/com.x/cache/",
        "path": "/data/data/com.x/cache/",
        "shown": True,
    },
    {"key": "★ idle", "path": "★ idle", "shown": True},
]


@pytest.mark.parametrize(
    ("where", "expected"),
    [
        ({"path_glob": ["*.xml"]}, ["/data/data/com.x/shared_prefs/p.xml"]),
        ({"path_glob": ["databases/*"]}, ["/data/data/com.x/databases/c.db"]),
        ({"ops": "d"}, ["/data/data/com.x/databases/c.db"]),
        ({"process": "acore"}, ["/data/data/com.x/databases/c.db"]),
        ({"watched": True}, ["/data/data/com.x/shared_prefs/p.xml"]),
        ({"min_count": 2}, ["/data/data/com.x/shared_prefs/p.xml"]),
        ({"review_kind": ["deleted"]}, ["/data/data/com.x/databases/c.db"]),
        ({"app": "com.*", "text": "prefs"}, ["/data/data/com.x/shared_prefs/p.xml"]),
    ],
)
def test_find_rows_files_predicates(store, where, expected):
    store.register_row_source("files", lambda: FILE_ROWS, None)
    result = lens_rows.find_rows("files", where, scope="all")
    assert result["keys"] == expected
    assert result["scanned"] == 2  # group and fold rows are not rows here
    # By default only the shown rows (c.db is hidden by the lens).
    shown = lens_rows.find_rows("files", where)
    assert shown["scanned"] == 1
    hidden = [k for k in expected if k.endswith("c.db")]
    assert shown["keys"] == [k for k in expected if k not in hidden]
    assert shown["hidden_by_lens_filters"] == len(hidden)


def test_files_content_contains_reads_local_copies(store, monkeypatch):
    from sandroid.ai import row_classifier

    store.register_row_source("files", lambda: FILE_ROWS, None)
    monkeypatch.setattr(
        row_classifier,
        "file_content",
        lambda key, **kw: row_classifier.FileContent(
            "content: [reduced]", "email" if key.endswith(".xml") else "", "content"
        ),
    )
    result = lens_rows.find_rows("files", {"content_contains": "EMAIL"})
    assert result["keys"] == ["/data/data/com.x/shared_prefs/p.xml"]


def test_files_fallback_from_the_monitor_history(store, monkeypatch):
    events = [
        {
            "path": "/data/user/0/com.x/a.xml",
            "event_type": "CREATE",
            "process": "p1",
            "timestamp": 1,
        },
        {
            "path": "/data/data/com.x/a.xml",
            "event_type": "MODIFY",
            "process": "p2",
            "timestamp": 2,
        },
        {
            "path": "/sdcard/b.txt",
            "event_type": "DELETE",
            "process": "p1",
            "timestamp": 3,
        },
    ]

    class FakeController:
        def get_recent_events(self, since_seq=None, limit=200):
            return {"events": events}

    monkeypatch.setattr(
        "sandroid.tui.controller_registry.get_monitor_controller", FakeController
    )
    rows, source = lens_rows.collect_rows("files")
    assert source == "monitor"
    by_key = {r["key"]: r for r in rows}
    assert set(by_key) == {"/data/data/com.x/a.xml", "/sdcard/b.txt"}
    a = by_key["/data/data/com.x/a.xml"]
    assert (a["ops"], a["count"], a["processes"]) == ("CM", 2, ["p1", "p2"])
    assert (a["first"], a["last"]) == (1, 2)


# -- classify_rows -------------------------------------------------------------------------------

_KEY_RE = re.compile(r'<row id="([^"]*)">')


class PiiClient:
    """Matches rows whose digest mentions an email or a password."""

    model = "fake"

    def __init__(self, cancel_after: threading.Event | None = None):
        self.calls: list = []
        self.lock = threading.Lock()
        self.cancel_after = cancel_after

    def stream(self, messages, tools=None, *, cancel_event=None, **kwargs):
        with self.lock:
            self.calls.append(messages)
        content = messages[1]["content"]
        matches = []
        for block in content.split("<row id=")[1:]:
            rid = json.loads(block.split(">", 1)[0])
            if "@" in block or "pass=" in block:
                matches.append({"id": rid, "reason": "body holds personal data"})
        if self.cancel_after is not None:
            self.cancel_after.set()
        yield StreamChunk("text", text=json.dumps({"matches": matches}))
        yield StreamChunk("done", usage=Usage(prompt_tokens=50, completion_tokens=5))


@pytest.fixture
def run_ctx():
    """An orchestrator run context with an event list, inside a tool call."""
    events: list = []
    ctx = RunContext(sink=events.append)
    t1 = loop._current_run_context.set(ctx)
    t2 = loop._current_call.set(("call-1", ctx))
    yield ctx, events
    loop._current_call.reset(t2)
    loop._current_run_context.reset(t1)


def _use_client(monkeypatch, client, gateway=None):
    gateway = gateway or Gateway(4)
    monkeypatch.setattr(
        lens_rows,
        "classifier_client",
        lambda: GatewayClient(client, gateway, reserved=False),
    )
    return gateway


def test_classify_rows_highlights_live_and_reports(
    store, flow_dir, run_ctx, monkeypatch
):
    ctx, events = run_ctx
    client = PiiClient()
    gateway = _use_client(monkeypatch, client)
    added: list[dict] = []
    real_add = store.add

    def spy_add(set_id, reasons, **kw):
        added.append(dict(reasons))
        return real_add(set_id, reasons, **kw)

    monkeypatch.setattr(store, "add", spy_add)
    result = lens_rows.classify_rows(
        "network", "personal data", where={"kind": ["flow"]}, apply="filter"
    )
    hid = result["highlight_id"]
    assert result["matched"] == 2
    assert result["scanned"] == 3
    assert result["candidates"] == 3
    assert result["partial"] is False
    assert result["hidden_by_lens_filters"] == 0
    assert result["bytes_sent"] > 0
    assert result["model_tokens"] == 55
    assert "Filtered to 2 of 3 network rows" in result["summary"]
    assert {s["key"] for s in result["samples"]} == {"a1", "a3"}
    assert result["samples"][0]["row"].startswith("POST api.example.com/v1/track")
    assert added  # rows were added per batch, not at the end
    hs = store.get(hid)
    assert hs.origin == "ai"
    assert hs.complete is True
    assert hs.stats["bytes_sent"] == result["bytes_sent"]
    assert set(hs.reasons) == {"a1", "a3"}
    assert store.filter_set("network") == hid
    # Secrets never reach the model.
    sent = json.dumps(client.calls)
    # Mask off: the header goes as it is (no secret reduction).
    assert "Authorization: Bearer s3cr3t" in sent
    assert "[binary 33 kB image/png]" in sent
    assert gateway.peak_agents_in_use <= 3
    progress = [e for e in events if e.type == "tool_progress"]
    assert progress[0].payload["call_id"] == "call-1"
    assert progress[0].payload["done"] == 0
    assert progress[-1].payload == {
        "call_id": "call-1",
        "done": 3,
        "total": 3,
        "matched": 2,
        "failed": 0,
        "note": "classified",
    }


def test_classify_rows_with_no_match_drops_the_empty_set(
    store, flow_dir, run_ctx, monkeypatch
):
    _use_client(monkeypatch, PiiClient())
    result = lens_rows.classify_rows("network", "tracking", where={"method": ["GET"]})
    assert result["matched"] == 0
    assert result["highlight_id"] is None
    assert store.sets() == []


def test_classify_rows_limits(store, flow_dir, run_ctx, monkeypatch):
    _use_client(monkeypatch, PiiClient())
    with pytest.raises(ToolError) as err:
        lens_rows.classify_rows("network", "pii", max_rows=2)
    assert err.value.code == "invalid_arguments"
    assert "narrow with where" in err.value.hint
    assert err.value.details["candidates"] == 4  # three flows + the TLS row
    with pytest.raises(ToolError):
        lens_rows.classify_rows("network", "pii", max_rows=5000)
    with pytest.raises(ToolError):
        lens_rows.classify_rows("network", "  ")
    nothing = lens_rows.classify_rows("network", "pii", where={"method": ["PUT"]})
    assert nothing["scanned"] == 0
    assert nothing["highlight_id"] is None


def test_classify_rows_cancel_keeps_a_partial_set(
    store, flow_dir, run_ctx, monkeypatch
):
    ctx, _events = run_ctx
    _use_client(monkeypatch, PiiClient(cancel_after=ctx.cancel_event))

    class Cfg:
        concurrency = 1
        batch_rows = 1
        batch_tokens = 24000
        max_rows = 1000
        max_tokens = 4096

    monkeypatch.setattr(lens_rows, "_row_classify_cfg", lambda: Cfg)
    result = lens_rows.classify_rows("network", "personal data", keys=["a1", "a3"])
    assert result["partial"] is True
    assert result["stop_reason"] == "cancelled"
    assert result["scanned"] == 1
    hs = store.get(result["highlight_id"])
    assert hs.complete is False
    assert set(hs.reasons) == {"a1"}


def test_classify_rows_reports_unknown_keys_and_needs_a_client(
    store, flow_dir, run_ctx, monkeypatch
):
    monkeypatch.setattr(lens_rows, "classifier_client", lambda: None)
    with pytest.raises(ToolError) as err:
        lens_rows.classify_rows("network", "pii", keys=["a1"])
    assert err.value.code == "tool_failed"
    _use_client(monkeypatch, PiiClient())
    result = lens_rows.classify_rows("network", "pii", keys=["a1", "zz"], apply="none")
    assert result["unknown_keys"] == ["zz"]
    assert result["highlight_id"] is None
    assert result["matched"] == 1
    assert result["verdicts"] == [
        {"key": "a1", "match": True, "reason": "body holds personal data"}
    ]


def test_classifier_client_uses_the_session_client_unreserved(monkeypatch):
    class Session:
        thread_id = "t-1"
        client = object()

    manager = agents.AgentManager()
    manager.attach_parent(Session)
    monkeypatch.setattr(agents, "get_agent_manager", lambda: manager)
    token = loop._current_run_context.set(RunContext(thread_id="t-1"))
    try:
        client = lens_rows.classifier_client()
    finally:
        loop._current_run_context.reset(token)
    assert isinstance(client, GatewayClient)
    assert client.inner is Session.client
    assert client.reserved is False
    assert lens_rows.classifier_client() is None  # no run context


# -- highlight_rows / clear_highlights -----------------------------------------------------------


def test_highlight_rows_create_add_remove_replace_and_mode(store, flow_dir):
    created = lens_rows.highlight_rows(
        "network",
        keys=["a1", "nope"],
        label="picked",
        reasons={"a1": "has an email"},
    )
    hid = created["highlight_id"]
    assert created["action"] == "create"
    assert created["unknown_keys"] == ["nope"]
    assert store.get(hid).reasons == {"a1": "has an email"}
    added = lens_rows.highlight_rows("network", keys=["a2"], highlight_id=hid)
    assert added["total"] == 2
    removed = lens_rows.highlight_rows(
        "network", keys=["a1"], highlight_id=hid, action="remove"
    )
    assert removed["total"] == 1
    replaced = lens_rows.highlight_rows(
        "network", keys=["a3"], highlight_id=hid, action="replace", mode="filter"
    )
    assert replaced["total"] == 1
    assert replaced["mode"] == "filter"
    assert store.filter_set("network") == hid
    back = lens_rows.highlight_rows("network", highlight_id=hid, mode="highlight")
    assert back["mode"] == "highlight"
    assert store.filter_set("network") is None
    with pytest.raises(ToolError):
        lens_rows.highlight_rows("network", label="nothing")
    with pytest.raises(ToolError):
        lens_rows.highlight_rows("files", keys=["/x"], highlight_id=hid)
    unknown_only = lens_rows.highlight_rows("network", keys=["zz"], label="x")
    assert unknown_only["highlight_id"] is None
    assert unknown_only["unknown_count"] == 1


def test_clear_highlights(store, flow_dir):
    a = store.create("network", "a", reasons={"a1": ""})
    store.create("network", "b", reasons={"a2": ""})
    c = store.create("files", "c", reasons={"/sdcard/x": ""})
    assert lens_rows.clear_highlights(highlight_id=a.id)["cleared"] == [a.id]
    assert lens_rows.clear_highlights(lens="network")["remaining"] == [c.id]
    assert lens_rows.clear_highlights()["cleared"] == [c.id]
    with pytest.raises(ToolError):
        lens_rows.clear_highlights(highlight_id="h99")


# -- get_rows --------------------------------------------------------------------------------------


def test_get_rows_pages_and_reads_keys(store, flow_dir):
    hs = store.create("network", "x", reasons={"a1": ""})
    page = lens_rows.get_rows("network", limit=2)
    assert [r["key"] for r in page["rows"]] == ["a1", "a2"]
    assert page["next_cursor"] == 2
    assert page["total"] == 4
    assert page["scope"] == "shown"
    assert page["hidden_by_lens_filters"] == 0
    assert page["rows"][0]["highlights"] == [hs.id]
    assert "Authorization: Bearer s3cr3t" in page["rows"][0]["digest"]
    assert page["rows"][1]["content"] == "binary"
    last = lens_rows.get_rows("network", cursor=2, limit=50, include_content=False)
    assert last["next_cursor"] is None
    assert "digest" not in last["rows"][0]
    picked = lens_rows.get_rows("network", keys=["a3", "zz"])
    assert [r["key"] for r in picked["rows"]] == ["a3"]
    assert picked["unknown_keys"] == ["zz"]
    assert "user=bob; pass=hunter2" in picked["rows"][0]["digest"]
    with pytest.raises(ToolError):
        lens_rows.get_rows("network", keys=[f"k{i}" for i in range(21)])


def test_get_rows_dispatches_through_the_registry(store, flow_dir):
    """The registry entry is get_rows itself, not a helper the decorator caught."""
    spec = get_tool_registry().get_spec("get_rows")
    assert spec.func is lens_rows.get_rows
    page = get_tool_registry().dispatch(
        "get_rows", {"lens": "network", "limit": 2, "include_content": False}
    )
    assert [r["key"] for r in page["rows"]] == ["a1", "a2"]


# -- live state + session binding --------------------------------------------------------------


def test_live_state_line(store):
    from sandroid.ai.context import _describe_lens_highlights

    assert _describe_lens_highlights() is None
    store.create("network", "POST api.x", reasons={"a1": "", "a2": ""})
    hs = store.create(
        "files", "personal data", reasons={"/sdcard/x": ""}, complete=False
    )
    store.set_filter("files", hs.id)
    assert _describe_lens_highlights() == (
        'Lens highlights: Network "POST api.x" highlight 2 (h1); '
        'Files "personal data" filter 1, partial (h2).'
    )


def test_chat_session_binds_the_store_to_its_folder(store, tmp_path):
    from sandroid.ai.session import _bind_row_highlights

    other = tmp_path / "other-session"
    _bind_row_highlights(other)
    assert store.folder == other.absolute()


# -- verifier findings: backend errors -------------------------------------------------------


class _Cfg:
    concurrency = 1
    batch_rows = 1
    batch_tokens = 24000
    max_rows = 1000
    max_tokens = 4096


class ErrClient:
    """Fails every request (or only rows whose digest contains ``fail_on``)."""

    model = "fake"

    def __init__(self, message="HTTP 429 rate limited", fail_on=None):
        self.message = message
        self.fail_on = fail_on
        self.calls = 0
        self.ok = PiiClient()

    def stream(self, messages, tools=None, **kwargs):
        self.calls += 1
        if self.fail_on is None or self.fail_on in messages[1]["content"]:
            yield StreamChunk("error", error=StreamError("http", self.message))
            return
        yield from self.ok.stream(messages, tools, **kwargs)


@pytest.fixture
def one_row_batches(monkeypatch):
    from sandroid.ai import row_classifier

    monkeypatch.setattr(row_classifier, "TRANSPORT_RETRY_S", 0.0)
    monkeypatch.setattr(lens_rows, "_row_classify_cfg", lambda: _Cfg)


def test_classify_rows_backend_failure_is_an_error_not_zero_found(
    store, flow_dir, run_ctx, monkeypatch, one_row_batches
):
    client = ErrClient()
    _use_client(monkeypatch, client)
    with pytest.raises(ToolError) as err:
        lens_rows.classify_rows("network", "personal data", where={"kind": ["flow"]})
    assert err.value.code == "backend_error"
    assert "HTTP 429 rate limited" in err.value.message
    assert "none of the 3 network rows could be judged" in err.value.message
    assert err.value.details["stop_reason"] == "backend_error"
    assert client.calls == 3  # 1st batch twice, 2nd once: three in a row stop it
    assert store.sets() == []  # no empty "complete" set left behind


def test_classify_rows_reports_rows_it_could_not_judge(
    store, flow_dir, run_ctx, monkeypatch, one_row_batches
):
    _use_client(monkeypatch, ErrClient("HTTP 500 boom", fail_on="other.net"))
    result = lens_rows.classify_rows(
        "network", "personal data", where={"kind": ["flow"]}
    )
    assert result["scanned"] == 2  # the errored row is not "scanned"
    assert result["skipped"] == {"errors": 1, "not_reached": 0, "unknown_ids": 0}
    assert result["partial"] is True
    assert result["backend_error"] == "HTTP 500 boom"
    assert (
        "1 rows could not be judged (backend error: HTTP 500 boom)"
        in (result["summary"])
    )
    hs = store.get(result["highlight_id"])
    assert hs.complete is False
    assert hs.stats["errors"] == 1
    assert set(hs.reasons) == {"a1"}


class CutOffClient:
    """Thinks past max_tokens (no answer) on rows whose digest has ``cut_on``."""

    model = "fake"

    def __init__(self, cut_on):
        self.cut_on = cut_on
        self.budgets: list = []
        self.ok = PiiClient()

    def stream(self, messages, tools=None, **kwargs):
        self.budgets.append(kwargs.get("max_tokens"))
        if self.cut_on in messages[1]["content"]:
            yield StreamChunk("reasoning", text="hmm " * 50)
            yield StreamChunk("done", finish_reason="length")
            return
        yield from self.ok.stream(messages, tools, **kwargs)


def test_classify_rows_counts_failed_rows_in_progress_and_names_cut_offs(
    store, flow_dir, run_ctx, monkeypatch, one_row_batches
):
    ctx, events = run_ctx
    client = CutOffClient("other.net")
    _use_client(monkeypatch, client)
    result = lens_rows.classify_rows(
        "network", "personal data", where={"kind": ["flow"]}
    )
    assert result["scanned"] == 2
    assert result["skipped"]["errors"] == 1
    assert result["partial"] is True
    # The cut-off row: 4096, retried at 8192, halving is impossible (1 row).
    i = client.budgets.index(8192)
    assert client.budgets[i - 1] == 4096
    assert (
        "1 rows could not be judged (2 replies were cut off at the output "
        "limit, max_tokens 16384)" in result["summary"]
    )
    last = [e for e in events if e.type == "tool_progress"][-1].payload
    assert (last["done"], last["total"], last["failed"]) == (3, 3, 1)


# -- verifier findings: the set goes away mid-run ----------------------------------------------


def test_classify_rows_survives_the_analyst_clearing_the_set(
    store, flow_dir, run_ctx, monkeypatch
):
    class ClearingClient(PiiClient):
        def stream(self, messages, tools=None, **kw):
            store.clear("network")  # the analyst pressed X
            yield from super().stream(messages, tools, **kw)

    _use_client(monkeypatch, ClearingClient())
    result = lens_rows.classify_rows(
        "network", "personal data", where={"kind": ["flow"]}
    )
    assert result["highlight_id"] is None
    assert result["note"] == lens_rows.NOTE_CLEARED
    assert result["matched"] == 2  # the stats survive
    assert result["scanned"] == 3
    assert {v["key"] for v in result["verdicts"]} == {"a1", "a3"}
    assert "cleared by the analyst" in result["summary"]
    assert store.sets() == []


def test_find_and_highlight_rows_survive_a_cleared_set(store, flow_dir, monkeypatch):
    hid = lens_rows.find_rows("network", {"method": ["POST"]}, apply="highlight")[
        "highlight_id"
    ]
    real_add = store.add

    def add_after_clear(set_id, reasons, **kw):
        store.clear("network")
        return real_add(set_id, reasons, **kw)

    monkeypatch.setattr(store, "add", add_after_clear)
    found = lens_rows.find_rows(
        "network", {"method": ["GET"]}, apply="filter", highlight_id=hid
    )
    assert found["highlight_id"] is None
    assert found["note"] == lens_rows.NOTE_CLEARED
    assert found["matched"] == 1
    hid2 = store.create("network", "again", reasons={"a1": ""}).id
    picked = lens_rows.highlight_rows("network", keys=["a2"], highlight_id=hid2)
    assert picked["highlight_id"] is None
    assert picked["note"] == lens_rows.NOTE_CLEARED


def test_classify_rows_stops_on_a_session_switch(
    store, flow_dir, run_ctx, monkeypatch, tmp_path, one_row_batches
):
    other = tmp_path / "other_session"
    prepared = rh.HighlightStore()
    prepared.bind_folder(other)
    prepared.create("network", "unrelated", reasons={"zzz": "old"})
    assert prepared.flush()

    class SwitchingClient(PiiClient):
        def stream(self, messages, tools=None, **kw):
            if not self.calls:
                store.bind_folder(other)  # the analyst opened another session
            yield from super().stream(messages, tools, **kw)

    client = SwitchingClient()
    _use_client(monkeypatch, client)
    result = lens_rows.classify_rows(
        "network", "personal data", where={"kind": ["flow"]}
    )
    assert result["stop_reason"] == "session_switched"
    assert result["partial"] is True
    assert result["highlight_id"] is None
    assert result["note"] == lens_rows.NOTE_SWITCHED
    assert len(client.calls) == 1  # the remaining batches were dropped
    assert result["matched"] == 1
    assert result["scanned"] == 1
    # The new session's h1 is untouched, in memory and on disk.
    assert [(s.id, s.label, list(s.reasons)) for s in store.sets()] == [
        ("h1", "unrelated", ["zzz"])
    ]
    assert store.flush()
    data = json.loads((other / "ai" / "highlights.json").read_text())
    assert [(s["id"], s["label"], list(s["reasons"])) for s in data["sets"]] == [
        ("h1", "unrelated", ["zzz"])
    ]


# -- verifier findings: "N new since" basis ----------------------------------------------------


def test_classify_rows_new_since_basis_covers_every_row_of_the_view(
    store, flow_dir, run_ctx, monkeypatch
):
    from sandroid.tui.widgets.highlight_bar import HighlightView

    _use_client(monkeypatch, PiiClient())
    # Only a1 (seq 1) is a candidate; a2 and a3 already existed.
    result = lens_rows.classify_rows(
        "network", "personal data", where={"host_glob": ["api.*"]}
    )
    hs = store.get(result["highlight_id"])
    assert hs.basis["through_seq"] == 4
    view = HighlightView("network")
    rows = [
        ("a1", True, 1, 1001.5),
        ("a2", True, 2, 1002.5),
        ("a3", True, 3, 1003.5),
        ("tls-4", True, 4, 1004.5),
    ]
    view.measure(iter(rows), live=True)
    assert view.counts[hs.id].new == 0
    # A later TLS failure is a new row like any flow.
    view.measure(iter([*rows, ("tls-5", True, 5, 1005.5)]), live=True)
    assert view.counts[hs.id].new == 1


# -- verifier findings: where -------------------------------------------------------------------


def test_where_regex_is_guarded_and_bad_regex_is_explained(store, flow_dir):
    with pytest.raises(ToolError) as err:
        lens_rows.find_rows("network", {"body_contains": "(a+)+$", "regex": True})
    assert err.value.code == "invalid_arguments"
    assert "refused" in err.value.message
    with pytest.raises(ToolError) as err:
        lens_rows.find_rows("network", {"text": "([a-z]", "regex": True})
    assert "not a valid regular expression" in err.value.message
    assert "regex=true" in err.value.hint
    ok = lens_rows.find_rows("network", {"body_contains": r"pass=\w+", "regex": True})
    assert ok["keys"] == ["a3"]


def test_where_haystack_is_capped(store, monkeypatch):
    from sandroid.ai import row_classifier

    store.register_row_source("files", lambda: FILE_ROWS, None)
    big = "x" * (lens_rows.CONTENT_SEARCH_CAP + 10) + "needle"
    monkeypatch.setattr(
        row_classifier,
        "file_content",
        lambda key, **kw: row_classifier.FileContent(
            "", big if key.endswith(".xml") else "needle", "content"
        ),
    )
    for regex in (False, True):
        result = lens_rows.find_rows(
            "files", {"content_contains": "needle", "regex": regex}, scope="all"
        )
        assert result["keys"] == ["/data/data/com.x/databases/c.db"]


def test_tls_rows_are_rows_of_the_tools_keyed_by_record_id(store, flow_dir):
    with pytest.raises(ToolError) as err:
        lens_rows.find_rows("network", {"kind": ["dns"]})
    assert "flow, error, tls" in err.value.message
    assert "flow/error/tls" in lens_rows._WHERE_PROP["description"]
    # Flow-log fallback: keyed like the lens (tls_row_key of tls-<seq>).
    rows, source = lens_rows.collect_rows("network")
    assert source == "flow_log"
    tls = {r["key"]: r for r in rows}[rh.tls_row_key(flow_dir, "tls-4")]
    assert (tls["kind"], tls["method"], tls["host"]) == (
        "tls",
        "TLS",
        "pinned.example.com",
    )
    assert tls["url"] == "https://pinned.example.com"
    assert "TLS handshake failed" in tls["error"]
    # A failed handshake has no detail: body predicates never read one.
    assert lens_rows._Details().flow(tls) is None
    # Lens source: a keyed TLS row is a row; a keyless one is counted.
    lens = [
        {"flow_id": "tls-9", "kind": "tls", "shown": True, "host": "h"},
        {"flow_id": None, "kind": "tls", "shown": True, "host": "h2", "time": 1.0},
    ]
    store.register_row_source("network", lambda: lens, None)
    rows, source = lens_rows.collect_rows("network")
    assert (source, [r["key"] for r in rows]) == ("lens", ["tls-9"])
    found = lens_rows.find_rows("network", {"kind": "tls"})
    assert found["keys"] == ["tls-9"]
    # An old keyless row (not in the flow log): no retry, it cannot be keyed.
    assert "not_in_flow_log_yet" not in found
    assert found["not_in_flow_log"] == 1
    assert "cannot be highlighted" in found["not_in_flow_log_hint"]


@pytest.mark.parametrize(
    ("pattern", "canonical"),
    [
        ("/data/user/0/com.x/shared_prefs/*", "/data/data/com.x/shared_prefs/*"),
        ("/storage/emulated/0/Down*", "/sdcard/Down*"),
        ("/data/user/0/com.x/a.xml", "/data/data/com.x/a.xml"),
        ("/data/data/com.x/*.db", "/data/data/com.x/*.db"),
        ("*.xml", "*.xml"),
        ("databases/*", "databases/*"),
    ],
)
def test_path_glob_takes_the_canonical_form(pattern, canonical):
    assert lens_rows.canonical_glob(pattern) == canonical


def test_files_path_glob_matches_alias_paths(store):
    store.register_row_source("files", lambda: FILE_ROWS, None)
    result = lens_rows.find_rows(
        "files", {"path_glob": ["/data/user/0/com.x/shared_prefs/*"]}
    )
    assert result["keys"] == ["/data/data/com.x/shared_prefs/p.xml"]


# -- verifier findings: highlight_rows edge cases and caps ---------------------------------------


def test_highlight_rows_refuses_remove_and_replace_that_change_nothing(store, flow_dir):
    for action in ("remove", "replace"):
        with pytest.raises(ToolError) as err:
            lens_rows.highlight_rows("network", keys=["a1"], action=action)
        assert "needs highlight_id" in err.value.message
    assert store.sets() == []
    hid = lens_rows.highlight_rows("network", keys=["a1", "a3"], label="x")[
        "highlight_id"
    ]
    with pytest.raises(ToolError) as err:
        lens_rows.highlight_rows(
            "network", keys=["nope"], highlight_id=hid, action="replace"
        )
    assert err.value.details["unknown_keys"] == ["nope"]
    with pytest.raises(ToolError) as err:
        lens_rows.highlight_rows(
            "network", keys=["a2"], highlight_id=hid, action="remove"
        )
    assert err.value.details["unknown_keys"] == ["a2"]
    with pytest.raises(ToolError):
        lens_rows.highlight_rows("network", highlight_id=hid, action="replace")
    assert sorted(store.keys(hid)) == ["a1", "a3"]  # nothing was wiped


def test_the_row_cap_is_reported_not_silent(store, flow_dir, monkeypatch):
    monkeypatch.setattr(rh, "MAX_KEYS_PER_SET", 2)
    monkeypatch.setattr(lens_rows, "MAX_KEYS_PER_SET", 2)
    with pytest.raises(ToolError) as err:
        lens_rows.find_rows("network", {"kind": ["flow"]}, apply="highlight")
    assert "holds at most 2 rows" in err.value.message
    assert "Narrow `where`" in err.value.hint
    assert store.sets() == []
    hid = lens_rows.highlight_rows("network", keys=["a1"], label="x")["highlight_id"]
    added = lens_rows.highlight_rows("network", keys=["a2", "a3"], highlight_id=hid)
    assert added["total"] == 2
    assert added["truncated_by_cap"] == 1
    assert "1 rows not added" in added["summary"]
    store.remove_keys(hid, ["a2"])
    found = lens_rows.find_rows(
        "network", {"kind": ["flow"]}, apply="highlight", highlight_id=hid
    )
    assert found["truncated_by_cap"] == 1
    assert "1 matching rows not added" in found["summary"]
    assert len(store.keys(hid)) == 2


def test_classify_rows_reports_the_cap_in_summary_and_stats(
    store, flow_dir, run_ctx, monkeypatch
):
    monkeypatch.setattr(rh, "MAX_KEYS_PER_SET", 2)
    monkeypatch.setattr(lens_rows, "MAX_KEYS_PER_SET", 2)
    hid = store.create("network", "full", reasons={"zz": "", "a2": ""}).id
    _use_client(monkeypatch, PiiClient())
    result = lens_rows.classify_rows("network", "pii", highlight_id=hid)
    assert result["truncated_by_cap"] == 2
    assert "2 matches not added" in result["summary"]
    assert store.get(hid).stats["truncated_by_cap"] == 2


# -- verifier findings: bounded result --------------------------------------------------------------


def test_classify_rows_result_holds_at_most_max_verdicts(
    store, flow_dir, run_ctx, monkeypatch
):
    from sandroid.ai.results import ResultStore, shape_result

    monkeypatch.setattr(lens_rows, "MAX_VERDICTS", 1)
    _use_client(monkeypatch, PiiClient())
    result = lens_rows.classify_rows("network", "personal data")
    assert len(result["verdicts"]) == 1
    assert result["verdicts_truncated"] == 1
    assert len(store.keys(result["highlight_id"])) == 2  # the set has all
    # The result still goes through the result store and its preview.
    stored = ResultStore(None).put("classify_rows", {}, result)
    shaped = json.loads(shape_result(result, stored.id, cap_tokens=50))
    assert shaped.get("_rid") == stored.id or stored.id in json.dumps(shaped)


# -- E2E findings ----------------------------------------------------------------------------------


def test_where_summary_and_reasons_are_plain_words(store, flow_dir):
    result = lens_rows.find_rows(
        "network",
        {"method": ["post"], "host_glob": ["api.*", "other.*"], "body_contains": "@"},
        apply="highlight",
    )
    hs = store.get(result["highlight_id"])
    assert hs.query == "method POST, host api.* or other.*, body contains “@”"
    assert hs.reasons["a1"] == "matches " + hs.query
    assert "[" not in result["summary"]
    assert lens_rows._where_words("status", [200, "4xx"], False) == "status 200 or 4xx"
    assert lens_rows._where_words("text", "a.b", True) == "text matches “a.b”"
    assert lens_rows._where_words("min_bytes", 10, False) == "at least 10 bytes"
    assert lens_rows._where_words("watched", False, False) == "not watched"


def test_regex_outside_where_is_accepted_as_an_alias(
    store, flow_dir, run_ctx, monkeypatch
):
    found = lens_rows.find_rows("network", {"body_contains": r"pass=\w+"}, regex=True)
    assert found["keys"] == ["a3"]
    _use_client(monkeypatch, PiiClient())
    result = lens_rows.classify_rows(
        "network", "pii", where={"text": r"other\.net"}, regex=True, apply="none"
    )
    assert result["candidates"] == 1
    for name in ("find_rows", "classify_rows"):
        spec = get_tool_registry().get_spec(name)
        assert "regex" in spec.parameters["properties"]
        assert "short" in spec.parameters["properties"]
    assert (
        "short"
        in get_tool_registry().get_spec("highlight_rows").parameters["properties"]
    )


def test_tools_take_a_short_label(store, flow_dir, run_ctx, monkeypatch):
    a = lens_rows.find_rows(
        "network", {"method": ["POST"]}, apply="highlight", short="POST api"
    )
    assert store.get(a["highlight_id"]).short == "POST api"
    _use_client(monkeypatch, PiiClient())
    b = lens_rows.classify_rows("network", "personal data", short="personal")
    assert store.get(b["highlight_id"]).short == "personal"
    c = lens_rows.highlight_rows("network", keys=["a2"], label="x", short="cdn")
    assert store.get(c["highlight_id"]).short == "cdn"
    lens_rows.highlight_rows("network", highlight_id=c["highlight_id"], short="img")
    assert store.get(c["highlight_id"]).short == "img"
    # Without one, filler words are dropped from the label.
    d = lens_rows.find_rows(
        "network",
        {"status": "4xx"},
        apply="highlight",
        label="all requests to other.net",
    )
    assert store.get(d["highlight_id"]).short == "other.net"


def test_new_since_basis_counts_rows_the_tools_cannot_take(store):
    rows = [
        {"key": "f1", "flow_id": "a1", "seq": 1, "shown": True, "method": "POST"},
        {"key": None, "flow_id": None, "seq": 7, "shown": True, "kind": "tls"},
    ]
    store.register_row_source("network", lambda: rows, None)
    result = lens_rows.find_rows("network", {"method": ["POST"]}, apply="highlight")
    assert result["scanned"] == 1
    assert store.get(result["highlight_id"]).basis["through_seq"] == 7


# -- E2E finding: the tools see exactly the rows the lens shows -------------------------------
#
# "highlight Network rows to <tracker>" highlighted 0 rows: the tracker's only
# row was a TLS failure (no key then), and the agent listed mitm.it rows the
# lens hides as OS noise.

E2E_ROWS = [
    {
        "key": "f1",
        "flow_id": "a1",
        "seq": 1,
        "shown": True,
        "kind": "flow",
        "method": "GET",
        "host": "api.example.com",
        "path": "/v1/feed",
        "url": "https://api.example.com/v1/feed",
        "status": 200,
    },
    {
        "key": "f2",
        "flow_id": "m1",
        "seq": 2,
        "shown": False,  # Sandroid's own mitm.it probe: OS noise, hidden
        "kind": "flow",
        "method": "GET",
        "host": "mitm.it",
        "path": "/",
        "url": "http://mitm.it/",
        "status": 200,
    },
    {
        "key": "f3",
        "flow_id": "tls-3",
        "seq": 3,
        "shown": True,
        "kind": "tls",
        "method": "TLS",
        "host": "sdk.pa-cd.com",
        "path": "",
        "url": "https://sdk.pa-cd.com",
        "status": None,
        "error": "TLS handshake failed (cert)",
    },
    {
        "key": "f4",
        "flow_id": "a4",
        "seq": 4,
        "shown": True,
        "kind": "flow",
        "method": "POST",
        "host": "cdn.example.org",
        "path": "/up",
        "url": "https://cdn.example.org/up",
        "status": 204,
    },
]


@pytest.fixture
def e2e_lens(store):
    store.register_row_source("network", lambda: E2E_ROWS, None)
    return store


def test_e2e_find_rows_highlights_the_tls_failed_tracker_row(e2e_lens):
    store = e2e_lens
    result = lens_rows.find_rows(
        "network", where={"host_glob": ["*pa-cd.com"]}, apply="highlight"
    )
    assert result["keys"] == ["tls-3"]
    assert result["matched"] == 1
    assert result["scanned"] == 3  # the rows the lens shows
    assert result["hidden_by_lens_filters"] == 0
    assert "Highlighted 1 of 3" in result["summary"]
    hs = store.get(result["highlight_id"])
    assert set(hs.reasons) == {"tls-3"}
    assert hs.state == "complete"
    assert [e[0] for e in store.lookup("network", "tls-3")] == [hs.id]


def test_e2e_hidden_rows_are_counted_not_listed_unless_scope_all(e2e_lens):
    listed = lens_rows.find_rows("network")
    assert listed["keys"] == ["a1", "tls-3", "a4"]
    assert listed["hidden_by_lens_filters"] == 1
    assert "scope='all'" in listed["hidden_hint"]
    probe = lens_rows.find_rows("network", where={"host_glob": ["mitm.it"]})
    assert (probe["matched"], probe["hidden_by_lens_filters"]) == (0, 1)
    every = lens_rows.find_rows("network", scope="all")
    assert every["keys"] == ["a1", "m1", "tls-3", "a4"]
    assert every["hidden_by_lens_filters"] == 1
    assert "only with those filters off" in every["hidden_hint"]
    # get_rows pages the same rows.
    page = lens_rows.get_rows("network", include_content=False)
    assert [r["key"] for r in page["rows"]] == ["a1", "tls-3", "a4"]
    assert page["hidden_by_lens_filters"] == 1
    assert page["rows"][1]["row"].startswith("TLS https://sdk.pa-cd.com")
    by_key = lens_rows.get_rows("network", keys=["m1", "tls-3"])
    assert [r["key"] for r in by_key["rows"]] == ["tls-3"]
    assert by_key["hidden_keys"] == ["m1"]
    assert "unknown_keys" not in by_key
    every_page = lens_rows.get_rows("network", scope="all", include_content=False)
    assert [r["key"] for r in every_page["rows"]] == ["a1", "m1", "tls-3", "a4"]
    assert every_page["rows"][1]["shown"] is False
    # The scope parameter defaults to "shown" in every schema.
    for name in ("find_rows", "classify_rows", "get_rows"):
        prop = get_tool_registry().get_spec(name).parameters["properties"]["scope"]
        assert prop["default"] == "shown"
        assert prop["enum"][0] == "shown"


E2E_HOSTS = ("api.example.com", "mitm.it", "sdk.pa-cd.com", "cdn.example.org")


class TrackerClient(PiiClient):
    """Matches rows whose digest names a tracker host; records the set state."""

    def __init__(self, store=None, cancel_after=None):
        super().__init__(cancel_after)
        self.store = store
        self.states: list = []
        self.seen: list[str] = []

    def stream(self, messages, tools=None, *, cancel_event=None, **kwargs):
        content = messages[1]["content"]
        if self.store is not None:
            self.states.extend(s.state for s in self.store.sets("network"))
        matches = []
        for block in content.split("<row id=")[1:]:
            rid = json.loads(block.split(">", 1)[0])
            # Row ids are aliases (r1, ...): record the host the row names.
            self.seen.extend(h for h in E2E_HOSTS if h in block)
            if "pa-cd.com" in block or "mitm.it" in block:
                matches.append({"id": rid, "reason": "tracker host"})
        if self.cancel_after is not None:
            self.cancel_after.set()
        yield StreamChunk("text", text=json.dumps({"matches": matches}))
        yield StreamChunk("done", usage=Usage(prompt_tokens=50, completion_tokens=5))


def test_e2e_classify_rows_has_the_same_scoping(
    e2e_lens, run_ctx, monkeypatch, one_row_batches
):
    store = e2e_lens
    client = TrackerClient(store)
    _use_client(monkeypatch, client)
    result = lens_rows.classify_rows("network", "tracker hosts", short="trackers")
    # Never the mitm.it row the lens hides.
    assert sorted(client.seen) == [
        "api.example.com",
        "cdn.example.org",
        "sdk.pa-cd.com",
    ]
    assert result["candidates"] == 3
    assert result["matched"] == 1
    assert result["hidden_by_lens_filters"] == 1
    assert "not judged" in result["summary"]
    assert "scope='all'" in result["hidden_hint"]
    hs = store.get(result["highlight_id"])
    assert set(hs.reasons) == {"tls-3"}
    # "scanning" while the classifier runs, "complete" after it.
    assert client.states
    assert set(client.states) == {"scanning"}
    assert hs.state == "complete"
    # scope="all" judges the hidden row too (and says it is hidden).
    client2 = TrackerClient()
    _use_client(monkeypatch, client2)
    every = lens_rows.classify_rows(
        "network", "tracker hosts", scope="all", apply="none"
    )
    assert sorted(client2.seen) == sorted(E2E_HOSTS)
    assert every["matched"] == 2
    assert every["hidden_by_lens_filters"] == 1
    assert "1 of them hidden by your lens filters" in every["summary"]
    # Explicit keys of hidden rows are named as hidden, not unknown.
    _use_client(monkeypatch, TrackerClient())
    picked = lens_rows.classify_rows(
        "network", "tracker hosts", keys=["m1", "tls-3"], apply="none"
    )
    assert picked["hidden_keys"] == ["m1"]
    assert "unknown_keys" not in picked
    assert picked["candidates"] == 1


def test_classify_rows_cancel_ends_partial_and_a_crash_never_stays_scanning(
    e2e_lens, run_ctx, monkeypatch, one_row_batches
):
    store = e2e_lens
    ctx, _events = run_ctx
    _use_client(monkeypatch, TrackerClient(cancel_after=ctx.cancel_event))
    cancelled = lens_rows.classify_rows(
        "network", "tracker hosts", where={"host_glob": ["*pa-cd.com", "cdn.*"]}
    )
    assert cancelled["partial"] is True
    assert cancelled["stop_reason"] == "cancelled"
    stopped = store.get(cancelled["highlight_id"])
    assert set(stopped.reasons) == {"tls-3"}
    assert stopped.state == "partial"  # stopped: partial, no longer scanning
    store.remove(stopped.id)
    # A crash inside the classifier: an extended set ends partial, not scanning.
    hid = store.create("network", "trackers", reasons={"tls-3": "tracker"}).id
    ctx.cancel_event.clear()

    def broken_run(self, digests):
        raise RuntimeError("classifier crashed")

    from sandroid.ai import row_classifier

    monkeypatch.setattr(row_classifier.RowClassifier, "run", broken_run)
    with pytest.raises(RuntimeError):
        lens_rows.classify_rows("network", "tracker hosts", highlight_id=hid)
    assert store.get(hid).state == "partial"
    with pytest.raises(RuntimeError):
        lens_rows.classify_rows("network", "tracker hosts")
    assert [s.id for s in store.sets()] == [hid]  # the empty new set is gone


# -- verifier findings (fix/ai-polish-verify) ----------------------------------------------


def test_extend_with_no_new_rows_keeps_the_set(store, flow_dir):
    """Finding 1: an extend that adds nothing names the set, never "no set"."""
    first = lens_rows.find_rows("network", {"method": ["POST"]}, apply="filter")
    hid = first["highlight_id"]
    same = lens_rows.find_rows(
        "network", {"method": ["POST"]}, apply="filter", highlight_id=hid
    )
    assert same["highlight_id"] == hid
    assert same["note"] == f"no new rows: every match is already in {hid}"
    none = lens_rows.find_rows(
        "network", {"method": ["PUT"]}, apply="highlight", highlight_id=hid
    )
    assert none["highlight_id"] == hid
    assert "no new rows" in none["note"]
    assert "no highlight set was created" not in str(same) + str(none)
    assert set(store.keys(hid)) == {"a1", "a3"}


def test_hints_scope_and_prompt_never_name_the_ai_filter_as_hiding_rows():
    """Finding 1: the AI filter is not a reason rows are hidden from the tools."""
    from sandroid.ai.prompts import ORCHESTRATOR_PROMPT_V2

    for lens in ("network", "files"):
        for scope in ("shown", "all"):
            assert "AI filter" not in lens_rows._hidden_hint(lens, 3, scope)
    scope_text = lens_rows._SCOPE_PROP["description"]
    assert "phases, AI filter" not in scope_text
    assert "an AI filter does not narrow it" in scope_text
    section = ORCHESTRATOR_PROMPT_V2.split("Lens rows", 1)[1].split("Budgets", 1)[0]
    assert "phases, the AI filter" not in section
    assert "the ai filter does not hide rows from the tools" in section.lower()
    assert "cannot be highlighted (not in the flow log)" in section


def test_tls_keys_are_namespaced_by_the_flow_dir(store, tmp_path):
    """Finding 3: the same tls-<seq> in two flow logs (two devices) are two keys."""
    from sandroid.tui.widgets.network_panel import FlowRow

    rec = {
        "seq": 1,
        "id": "tls-1",
        "kind": "tls",
        "ts_end": 1.0,
        "host": "pinned.example",
        "tls_reason": "cert",
        "app": "com.x",
    }
    dirs = [tmp_path / dev / "raw" / "mitm_flows" for dev in ("dev-a", "dev-b")]
    keys = [FlowRow.from_record(rec, d).flow_id for d in dirs]
    assert keys[0] != keys[1]
    assert re.fullmatch(r"tls-[0-9a-f]{8}-1", keys[0])
    # Every path agrees: the lens row, the tools' flow-log row, the helper.
    assert lens_rows._flow_log_tls_row(rec, dirs[0])["key"] == keys[0]
    assert rh.tls_row_key(str(dirs[0]), "tls-1") == keys[0]
    # A record id that is already unique is kept as is.
    uid = "tls-0b7e8c0e-5d1f-4c55-9a51-0e7f0f8f8d11"
    assert rh.tls_row_key(dirs[0], uid) == uid
    assert FlowRow.from_record({**rec, "id": uid}, dirs[0]).flow_id == uid
    st = rh.get_row_highlights()
    st.create("network", "pinned on A", reasons={keys[0]: "A"}, origin="ai")
    assert st.lookup("network", keys[1]) == ()


def test_tools_pair_stdout_tls_rows_with_the_flow_log_nearest_first(store, flow_dir):
    """Finding 2: unkeyed TLS rows get the key the lens will adopt."""
    t = time.time() - 100.0

    def tls(seq, host, ts):
        return _record(seq, f"tls-{seq}", "TLS", host, "", None, kind="tls", ts_end=ts)

    with open(flow_dir / "flows.jsonl", "a") as f:
        for rec in (
            tls(50, "twice.example", t + 0.5),
            tls(51, "twice.example", t + 3.2),
            tls(52, "other.example", t + 0.4),
            tls(53, "late.example", t + 40.0),
        ):
            f.write(json.dumps(rec) + "\n")
    mitmproxy_flow_log._CURSOR_CACHE.clear()

    def row(n, host, ts):
        return {
            "key": None,
            "flow_id": None,
            "kind": "tls",
            "shown": True,
            "method": "TLS",
            "host": host,
            "time": ts,
            "flow_dir": str(flow_dir),
            "scope": None,
        }

    rows = [
        row(1, "twice.example", t),
        row(2, "twice.example", t + 3.0),
        row(3, "late.example", t),  # 40 s off: no record within 10 s
    ]
    store.register_row_source("network", lambda: rows, None)
    found = lens_rows.find_rows("network", {"kind": "tls"})
    key = lambda seq: rh.tls_row_key(flow_dir, f"tls-{seq}")  # noqa: E731
    assert found["keys"] == [key(50), key(51)]
    # The old unpaired row cannot be highlighted: no retry hint.
    assert found["not_in_flow_log"] == 1
    assert "not_in_flow_log_yet" not in found


def test_unkeyed_tls_rows_retry_only_when_young_and_live(store, monkeypatch):
    """Finding 2: retry hint only for young live rows, never in review."""
    monkeypatch.setattr(lens_rows, "_pair_unkeyed_tls", lambda raw: None)
    now = time.time()
    rows = [
        {"flow_id": None, "kind": "tls", "shown": True, "host": "a", "time": now},
        {"flow_id": None, "kind": "tls", "shown": True, "host": "b", "time": now - 60},
        {
            "flow_id": None,
            "kind": "tls",
            "shown": True,
            "host": "c",
            "time": now,
            "scope": "run-1",
        },
    ]
    store.register_row_source("network", lambda: rows, None)
    found = lens_rows.find_rows("network")
    assert found["not_in_flow_log_yet"] == 1
    assert "run the tool again" in found["not_in_flow_log_yet_hint"]
    assert found["not_in_flow_log"] == 2
    assert (
        "cannot be highlighted (not in the flow log)" in found["not_in_flow_log_hint"]
    )


def test_sets_record_the_hidden_rows_they_did_not_judge(e2e_lens, run_ctx, monkeypatch):
    """Finding 4: basis.not_judged lists the hidden matches (scope shown)."""
    store = e2e_lens
    found = lens_rows.find_rows("network", {"method": ["GET"]}, apply="highlight")
    hs = store.get(found["highlight_id"])
    assert hs.basis["scope"] == "shown"
    assert hs.basis["not_judged"] == ["m1"]
    every = lens_rows.find_rows(
        "network", {"method": ["GET"]}, apply="highlight", scope="all"
    )
    assert store.get(every["highlight_id"]).basis["not_judged"] == []
    # An extend with scope="all" judges m1: it leaves the list.
    lens_rows.find_rows(
        "network",
        {"method": ["GET"]},
        apply="highlight",
        highlight_id=hs.id,
        scope="all",
    )
    assert store.get(hs.id).basis["not_judged"] == []
    store.clear()
    _use_client(monkeypatch, TrackerClient())
    judged = lens_rows.classify_rows("network", "tracker hosts")
    basis = store.get(judged["highlight_id"]).basis
    assert (basis["scope"], basis["not_judged"]) == ("shown", ["m1"])


def test_content_predicates_never_read_hidden_rows(e2e_lens, monkeypatch):
    """Finding 7: hidden rows see only the cheap predicates."""
    read: list[str] = []
    monkeypatch.setattr(
        lens_rows._Details,
        "flow",
        lambda self, row: read.append(row["key"]) or None,
    )
    found = lens_rows.find_rows(
        "network", {"method": ["GET"], "body_contains": "email"}
    )
    assert "m1" not in read
    assert found["hidden_by_lens_filters"] is None
    assert found["hidden_not_searched"] == 1
    assert "not searched" in found["hidden_hint"]
    # No content predicate: the full count as before.
    plain = lens_rows.find_rows("network", {"method": ["GET"]})
    assert plain["hidden_by_lens_filters"] == 1
    assert "hidden_not_searched" not in plain
    # scope="all" searches every row.
    read.clear()
    lens_rows.find_rows("network", {"body_contains": "email"}, scope="all")
    assert "m1" in read


def test_classify_rows_never_leaves_a_set_scanning(
    e2e_lens, run_ctx, monkeypatch, one_row_batches
):
    """Finding 6: a store error mid-run, or a failure before the run."""
    store = e2e_lens
    _use_client(monkeypatch, TrackerClient())
    hid = store.create("network", "trackers", reasons={"tls-3": "tracker"}).id

    def broken_add(set_id, reasons, *, generation=None):
        raise rh.HighlightError("store refused")

    monkeypatch.setattr(store, "add", broken_add)
    lens_rows.classify_rows("network", "tracker hosts", highlight_id=hid)
    assert store.get(hid).state == "partial"
    monkeypatch.undo()
    _use_client(monkeypatch, TrackerClient())
    from sandroid.ai import row_classifier

    def broken_init(self, *a, **k):
        raise RuntimeError("no classifier")

    monkeypatch.setattr(row_classifier.RowClassifier, "__init__", broken_init)
    with pytest.raises(RuntimeError):
        lens_rows.classify_rows("network", "tracker hosts", highlight_id=hid)
    assert store.get(hid).state == "partial"
    with pytest.raises(RuntimeError):
        lens_rows.classify_rows("network", "tracker hosts")
    assert [s.id for s in store.sets()] == [hid]


def test_fallback_rows_follow_the_lens_noise_rule(
    store, flow_dir, monkeypatch, network_hide_noise
):
    """Finding 5: mitm.it and OS paths are not "shown" without a lens (when
    the saved N choice hides rule matches).
    """
    with open(flow_dir / "flows.jsonl", "a") as f:
        f.write(json.dumps(_record(9, "n9", "GET", "mitm.it", "/cert/pem", 200)) + "\n")
    mitmproxy_flow_log._CURSOR_CACHE.clear()
    res = lens_rows.find_rows("network", {})
    assert "n9" not in res["keys"]
    assert res["hidden_by_lens_filters"] == 1
    assert res["shown_basis"] == lens_rows.SHOWN_BASIS_FALLBACK
    events = [
        {"path": "/data/data/com.x/a.xml", "event_type": "MODIFY", "timestamp": 1},
        {"path": "/proc/1/stat", "event_type": "OPEN", "timestamp": 2},
    ]

    class FakeController:
        def get_recent_events(self, since_seq=None, limit=200):
            return {"events": events}

    monkeypatch.setattr(
        "sandroid.tui.controller_registry.get_monitor_controller", FakeController
    )
    files = lens_rows.find_rows("files", {})
    assert files["keys"] == ["/data/data/com.x/a.xml"]
    assert files["hidden_by_lens_filters"] == 1
    assert files["shown_basis"] == lens_rows.SHOWN_BASIS_FALLBACK_FILES


def test_fallback_shows_every_flow_by_default_and_flags_noise(store, flow_dir):
    """The lens shows every flow by default (tui.network_hide_noise off): a
    rule match is a shown row with noise=true, and the basis says that only
    the saved rules are known (not this session's).
    """
    with open(flow_dir / "flows.jsonl", "a") as f:
        f.write(json.dumps(_record(9, "n9", "GET", "mitm.it", "/cert/pem", 200)) + "\n")
    mitmproxy_flow_log._CURSOR_CACHE.clear()
    res = lens_rows.find_rows("network", {})
    assert "n9" in res["keys"]
    assert res["hidden_by_lens_filters"] == 0
    assert "not known" in res["shown_basis"]
    assert "every flow is shown" in res["shown_basis"]
    got = lens_rows.get_rows("network", keys=["n9", "a1"], include_content=False)
    noise = {item["key"]: item["noise"] for item in got["rows"]}
    assert noise == {"n9": True, "a1": False}


def test_fallback_reads_the_saved_rules(store, flow_dir, network_hide_noise):
    """A saved user rule hides in the fallback too; a saved ``show`` rule
    takes a default back.
    """
    from sandroid.config import get_config

    get_config().tui.network_noise_rules = [
        {"action": "hide", "kind": "host", "pattern": "api.example.com"},
        {"action": "show", "kind": "host", "pattern": "mitm.it"},
    ]
    with open(flow_dir / "flows.jsonl", "a") as f:
        f.write(json.dumps(_record(9, "n9", "GET", "mitm.it", "/cert/pem", 200)) + "\n")
    mitmproxy_flow_log._CURSOR_CACHE.clear()
    res = lens_rows.find_rows("network", {}, scope="all")
    rows = {r["key"]: r for r in lens_rows.collect_rows("network")[0]}
    assert (rows["n9"]["shown"], rows["n9"]["noise"]) == (True, False)
    assert (rows["a1"]["shown"], rows["a1"]["noise"]) == (False, True)
    assert "a1" in res["keys"]


def _flow_dir_with(tmp_path, name, host, count):
    d = tmp_path / name
    d.mkdir()
    with open(d / "flows.jsonl", "w") as fh:
        for s in range(1, count + 1):
            rec = {
                "seq": s,
                "id": f"{name}{s}",
                "kind": "flow",
                "method": "GET",
                "host": host,
                "path": "/x",
                "ts_end": 1_700_000_000 + s,
            }
            fh.write(json.dumps(rec) + "\n")
    (d / "meta.json").write_text(
        json.dumps({"earliest_seq": 1, "latest_seq": count, "generation": 0})
    )
    return d


def test_rows_after_a_hidden_lens_cursor_are_the_newest(tmp_path, monkeypatch):
    """More than MAX_ROWS_AFTER flows while the lens was hidden: the tools get
    the newest ones (the first page used to be the oldest).
    """
    flow_dir = _flow_dir_with(tmp_path, "f", "h.example", 3000)
    monkeypatch.setattr(
        lens_rows, "_network_noise", lambda: ((lambda row: False), False)
    )
    rows = lens_rows._flow_log_rows_after(flow_dir, 500)
    seqs = [r["seq"] for r in rows]
    assert len(seqs) == lens_rows.MAX_ROWS_AFTER
    assert max(seqs) == 3000
    assert min(seqs) == 3000 - lens_rows.MAX_ROWS_AFTER + 1


def test_a_hidden_lens_of_an_old_flow_dir_is_not_the_view(tmp_path, monkeypatch):
    """Device / session switched while the Network lens was hidden: its
    snapshot (old flow dir) is dropped and the current flow log is read.
    """
    old = _flow_dir_with(tmp_path, "A", "old.device", 5)
    new = _flow_dir_with(tmp_path, "B", "new.device", 5)
    monkeypatch.setattr(mitmproxy_flow_log, "resolve_flow_dir", lambda: new)
    monkeypatch.setattr(
        lens_rows, "_network_noise", lambda: ((lambda row: False), False)
    )

    class _Store:
        def snapshot_rows(self, lens):
            row = {
                "key": "A1",
                "flow_id": "A1",
                "seq": 1,
                "shown": True,
                "kind": "flow",
                "host": "old.device",
                "time": 1_700_000_001,
                "flow_dir": str(old),
            }
            return rh.RowSnapshot([row], polled_through=1, flow_dir=str(old))

    monkeypatch.setattr(lens_rows, "_store", lambda: _Store())
    got = lens_rows._collect("network")
    assert got.source == "flow_log"
    assert {r.get("host") for r in got.rows} == {"new.device"}


def test_content_contains_searches_past_64_kb_and_the_diff_apart(store, monkeypatch):
    from sandroid.ai import row_classifier

    store.register_row_source("files", lambda: FILE_ROWS, None)
    long_text = "x" * 300_000 + " needle-1 " + '{"a":"' + "y" * 100_000 + 'z2"}'
    monkeypatch.setattr(
        row_classifier,
        "file_content",
        lambda key, **kw: row_classifier.FileContent(
            "d", long_text, "content", diff="+ token-42"
        ),
    )
    for regex in (False, True):
        hits = lens_rows.find_rows(
            "files", {"content_contains": "needle-1", "regex": regex}, scope="all"
        )
        assert len(hits["keys"]) == 2
    assert len(lens_rows.find_rows("files", {"content_contains": "token-42"})["keys"])
    one_line = lens_rows.find_rows(
        "files", {"content_contains": r"y{5}z2", "regex": True}, scope="all"
    )
    assert len(one_line["keys"]) == 2  # a match deep inside one long line


def test_mask_on_row_line_is_mains_reduced_summary_unmasked():
    """get_rows / classify sample "row" line: main's name rule, no _mask."""
    from sandroid.ai import row_classifier as rc

    row = {
        "key": "f1",
        "kind": "flow",
        "method": "GET",
        "host": "h.com",
        "path": "/x",
        "url": "https://u:pw@h.com/x?token=abcdef&q=Bearer abcdefgh",
        "status": 200,
    }
    line = lens_rows._row_line("network", row, mask=True)
    assert line == rc.network_summary(row, reduce=True)
    assert "token=abcdef" not in line
    assert lens_rows._row_line("network", row) == rc.network_summary(row)


# -- content marks (highlight_rows marks / mark_action, get_rows) ----------------------------


def test_highlight_rows_marks_create_a_set_and_resolve(store, flow_dir):
    out = lens_rows.highlight_rows(
        "network",
        label="auth",
        marks={
            "a1": [
                {
                    "part": "header",
                    "side": "request",
                    "name": "Authorization",
                    "reason": "bearer token",
                },
                {
                    "part": "body",
                    "side": "request",
                    "json": "$.email",
                    "reason": "e-mail",
                },
                {"part": "query", "name": "imei", "reason": "device id"},
                {"part": "body", "side": "request", "json": "$.phone"},
                {"part": "bogus"},
            ],
            "a3": [{"part": "body", "side": "request", "form": "pass"}],
            "zz": [{"part": "url"}],
        },
    )
    hid = out["highlight_id"]
    assert hid
    marks = out["marks"]
    assert marks["applied"] == 4
    assert marks["unresolved_count"] == 3
    by_where = {u["where"]: u for u in marks["unresolved"]}
    assert by_where["request body $.phone"]["has"] == ["email"]
    assert "not a row" in by_where["URL"]["why"]
    assert "part must be" in by_where["bogus"]["why"]
    # Marked rows join the set, with the first mark's reason.
    assert store.get(hid).reasons == {
        "a1": "bearer token",
        "a3": "marked by the assistant",
    }
    placed = store.marks_for("network", "a1")
    assert [m.anchor["part"] for m in placed] == ["header", "body", "query"]
    assert placed[0].anchor["name"] == "authorization"


def test_highlight_rows_marks_only_create_counts_rows_and_skips_capped(
    store, flow_dir, monkeypatch
):
    out = lens_rows.highlight_rows(
        "network",
        label="m",
        marks={"a1": [{"part": "url"}], "a3": [{"part": "url"}]},
    )
    assert out["applied"] == 2
    assert out["total"] == 2
    # Every mark capped: the rows do not join and no empty set is left.
    monkeypatch.setattr(rh, "MAX_MARKS_TOTAL", 2)
    capped = lens_rows.highlight_rows(
        "network", label="none", marks={"a2": [{"part": "url"}]}
    )
    assert capped["highlight_id"] is None
    assert capped["applied"] == 0
    assert capped["marks"]["capped"] == 1
    assert [s.id for s in store.sets()] == [out["highlight_id"]]
    assert store.lookup("network", "a2") == ()


def test_highlight_rows_mark_actions(store, flow_dir):
    hid = lens_rows.highlight_rows(
        "network",
        label="auth",
        marks={"a1": [{"part": "url"}, {"part": "query", "name": "imei"}]},
    )["highlight_id"]
    removed = lens_rows.highlight_rows(
        "network",
        highlight_id=hid,
        mark_action="remove",
        marks={"a1": [{"part": "url"}]},
    )
    assert removed["marks"]["removed"] == 1
    assert [m.anchor["part"] for m in store.marks_for("network", "a1")] == ["query"]
    replaced = lens_rows.highlight_rows(
        "network",
        highlight_id=hid,
        mark_action="replace",
        marks={"a3": [{"part": "header", "side": "request", "name": "content-type"}]},
    )
    assert replaced["marks"]["removed"] == 1
    assert replaced["marks"]["applied"] == 1
    assert store.marks_for("network", "a1") == ()
    assert replaced["total"] == 2  # a3 joined the set
    with pytest.raises(ToolError, match="takes no marks"):
        lens_rows.highlight_rows(
            "network",
            keys=["a1"],
            highlight_id=hid,
            action="remove",
            marks={"a1": [{"part": "url"}]},
        )
    with pytest.raises(ToolError, match="needs highlight_id"):
        lens_rows.highlight_rows(
            "network", mark_action="remove", marks={"a1": [{"part": "url"}]}
        )
    with pytest.raises(ToolError, match="mark_action"):
        lens_rows.highlight_rows("network", highlight_id=hid, mark_action="x")


def test_highlight_rows_refuses_file_places_on_network_rows(store, flow_dir):
    out = lens_rows.highlight_rows(
        "network", label="x", marks={"a1": [{"table": "users"}]}
    )
    assert "places in a Files row" in out["marks"]["unresolved"][0]["why"]
    assert out["marks"]["unresolved"][0]["where"] == "users"


# -- Files marks -------------------------------------------------------------------

F_DB = "/data/data/com.x/databases/app.db"
F_PREFS = "/data/data/com.x/shared_prefs/p.xml"
F_TXT = "/sdcard/log.txt"
F_NONE = "/sdcard/never.txt"


def _files_row(path, scope=None):
    return {
        "key": path,
        "path": path,
        "shown": True,
        "ops": "M",
        "count": 1,
        "processes": ["com.x"],
        "first": 1.0,
        "last": 1.0,
        "watched": False,
        "app": "com.x",
        "review_kind": "changed" if scope else None,
        "scope": scope,
    }


@pytest.fixture
def files_lens(store, tmp_path, monkeypatch):
    """Files rows with quick-look copies: a database, prefs, a text file."""
    import sqlite3

    from sandroid.ai.tools import device_content
    from sandroid.core import watchlist_store

    monkeypatch.setenv(watchlist_store.FILES_DIR_ENV, str(tmp_path / "ev" / "files"))

    def look(path, name, writer):
        d = watchlist_store.quicklook_dir(path)
        d.mkdir(parents=True)
        writer(d / name)
        (d / "acquisition.json").write_text(
            json.dumps({"pulled_at": "2026-11-23T10:00:00+00:00"})
        )

    def db(file):
        con = sqlite3.connect(file)
        con.executescript(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, token TEXT);"
            "INSERT INTO users VALUES (42, 'a@x.org', 't-1'), (7, 'b@x.org', 't-2');"
            "CREATE TABLE log (line TEXT); INSERT INTO log VALUES ('x');"
        )
        con.commit()
        con.close()

    look(F_DB, "app.db", db)
    look(
        F_PREFS,
        "p.xml",
        lambda f: f.write_text(
            '<?xml version="1.0"?>\n<map>\n<string name="uid">u-1</string>\n</map>\n'
        ),
    )
    look(F_TXT, "log.txt", lambda f: f.write_text("one\ntwo\nthree\n"))
    rows = [_files_row(p) for p in (F_DB, F_PREFS, F_TXT, F_NONE)]
    store.register_row_source("files", lambda: rows, None)
    device_content.close_browsers()
    yield rows
    device_content.close_browsers()


def test_highlight_rows_files_marks_resolve_on_the_local_copy(store, files_lens):
    out = lens_rows.highlight_rows(
        "files",
        label="user data",
        marks={
            F_DB: [
                {"table": "users", "column": "email", "reason": "e-mail"},
                {"table": "users", "row": {"rowid": 42}, "reason": "user 42"},
                {"table": "users", "column": "email", "row": {"pk": {"id": "7"}}},
                {"table": "nope"},
                {"table": "users", "column": "mail"},
            ],
            F_PREFS: [{"key": "uid"}, {"key": "gid"}],
            F_TXT: [{"lines": [2, 3]}, {"text": "three"}, {"lines": [4, 9]}],
            F_NONE: [{"lines": [1, 1]}],
        },
    )
    marks = out["marks"]
    assert marks["applied"] == 6
    assert out["total"] == 3  # the three rows with a resolved mark
    hid = out["highlight_id"]
    unresolved = {(u["key"], u["where"]): u for u in marks["unresolved"]}
    assert unresolved[(F_DB, "table nope")]["why"] == "no such table"
    assert "users" in unresolved[(F_DB, "table nope")]["has"]
    assert "email" in unresolved[(F_DB, "table users column mail")]["has"]
    assert unresolved[(F_PREFS, "key gid")]["has"] == ["uid"]
    assert unresolved[(F_TXT, "lines 4 to 9")]["why"] == "the file has 3 lines"
    assert "read_device_files" in unresolved[(F_NONE, "line 1")]["why"]
    placed = store.marks_for("files", F_DB)
    anchors = [dict(m.anchor) for m in placed]
    # A rowid on a table with a key is stored by the key (the database's value).
    assert {"table": "users", "row": {"pk": {"id": 42}}} in anchors
    assert {"table": "users", "column": "email", "row": {"pk": {"id": 7}}} in anchors
    assert all(m.group == hid for m in placed)
    assert placed[0].copy["source"] == "quicklook"
    text_mark = next(m for m in store.marks_for("files", F_TXT) if "text" in m.anchor)
    assert text_mark.copy["label"].startswith("quick look")
    # get_rows says where each mark was made.
    got = lens_rows.get_rows("files", keys=[F_TXT], include_content=False)
    assert got["rows"][0]["marks"][0]["made_on"].startswith("quick look")
    # Removing by rowid removes the mark stored by key.
    removed = lens_rows.highlight_rows(
        "files",
        highlight_id=hid,
        mark_action="remove",
        marks={F_DB: [{"table": "users", "row": {"rowid": 42}}]},
    )
    assert removed["marks"]["removed"] == 1
    assert {"table": "users", "row": {"pk": {"id": 42}}} not in [
        dict(m.anchor) for m in store.marks_for("files", F_DB)
    ]


def test_highlight_rows_files_marks_masked(store, files_lens, monkeypatch):
    monkeypatch.setattr("sandroid.ai.row_classifier.mask_enabled", lambda: True)
    import sqlite3

    from sandroid.core import watchlist_store

    file = watchlist_store.quicklook_file(F_DB)
    con = sqlite3.connect(file)
    con.executescript(
        "CREATE TABLE creds (token TEXT PRIMARY KEY, user TEXT);"
        "INSERT INTO creds VALUES ('secret-1', 'u');"
    )
    con.commit()
    con.close()
    out = lens_rows.highlight_rows(
        "files",
        label="creds",
        marks={
            F_DB: [
                {"table": "creds", "row": {"pk": {"token": "secret-1"}}},
                {"table": "creds", "row": {"rowid": 1}},
            ]
        },
    )
    assert out["marks"]["applied"] == 1
    assert "rowid" in out["marks"]["unresolved"][0]["why"]
    (mark,) = store.marks_for("files", F_DB)
    assert dict(mark.anchor) == {"table": "creds", "row": {"rowid": 1}}


def test_get_rows_is_the_registered_tool():
    spec = get_tool_registry().get_spec("get_rows")
    assert spec.func is lens_rows.get_rows


def test_highlight_rows_marks_limit_tls_binary_and_mask(store, flow_dir, monkeypatch):
    with pytest.raises(ToolError, match="at most 500 marks"):
        lens_rows.highlight_rows(
            "network",
            label="x",
            marks={"a1": [{"part": "url"}] * (lens_rows.MAX_MARKS_ARG + 1)},
        )
    out = lens_rows.highlight_rows(
        "network",
        label="x",
        marks={
            rh.tls_row_key(flow_dir, "tls-4"): [
                {"part": "header", "side": "request", "name": "x"}
            ],
            "a2": [{"part": "body", "side": "response", "text": "iVBOR"}],
        },
    )
    whys = [u["why"] for u in out["marks"]["unresolved"]]
    assert any("TLS" in w for w in whys)
    assert any("binary" in w for w in whys)
    monkeypatch.setattr("sandroid.ai.row_classifier.mask_enabled", lambda: True)
    masked = lens_rows.highlight_rows(
        "network",
        label="y",
        marks={"a1": [{"part": "body", "side": "request", "text": "alice@"}]},
    )
    assert masked["marks"]["applied"] == 0
    assert "masked" in masked["marks"]["unresolved"][0]["why"]


def test_get_rows_lists_marks(store, flow_dir):
    lens_rows.highlight_rows(
        "network",
        label="auth",
        marks={
            "a1": [
                {
                    "part": "header",
                    "side": "request",
                    "name": "authorization",
                    "reason": "token",
                }
            ]
        },
    )
    rows = lens_rows.get_rows("network", keys=["a1", "a2"], include_content=False)
    first = rows["rows"][0]
    assert first["marks"] == [
        {"highlight_id": "h1", "where": "header authorization", "reason": "token"}
    ]
    assert "marks" not in rows["rows"][1]


# -- automatic marks (find_rows / classify_rows with apply) ---------------------------


def _anchors(lens, key):
    return [dict(m.anchor) for m in rh.get_row_highlights().marks_for(lens, key)]


def _set_detail(flow_dir, fid, **parts):
    path = flow_dir / "details" / f"{fid}.json"
    detail = json.loads(path.read_text())
    detail.update(parts)
    path.write_text(json.dumps(detail))


@pytest.mark.parametrize(
    ("where", "key", "anchor"),
    [
        (
            {"header_contains": "bearer"},
            "a1",
            {"part": "header", "side": "request", "name": "authorization"},
        ),
        (
            {"body_contains": "alice"},
            "a1",
            {"part": "body", "side": "request", "json": "$.email"},
        ),
        (
            {"body_contains": "hunter2"},
            "a3",
            {"part": "body", "side": "request", "form": "pass"},
        ),
        (
            {"body_contains": "denied"},
            "a3",
            {"part": "body", "side": "response", "text": "denied"},
        ),
        (
            {"body_contains": r"al\w+e@", "regex": True},
            "a1",
            {"part": "body", "side": "request", "json": "$.email"},
        ),
        ({"text": "imei"}, "a1", {"part": "query", "name": "imei"}),
        ({"url_regex": "/login$"}, "a3", {"part": "url"}),
        (
            {"content_type_glob": "image/*"},
            "a2",
            {"part": "header", "side": "response", "name": "content-type"},
        ),
        (
            {"content_type_glob": ["*form*"]},
            "a3",
            {"part": "header", "side": "request", "name": "content-type"},
        ),
    ],
)
def test_find_rows_apply_marks_the_matched_place(store, flow_dir, where, key, anchor):
    result = lens_rows.find_rows("network", where, apply="highlight", label="x")
    assert key in result["keys"]
    assert anchor in _anchors("network", key)
    assert result["marks"]["applied"] >= 1
    assert "marked" in result["summary"]
    (mark,) = [m for m in store.marks_for("network", key) if dict(m.anchor) == anchor]
    assert mark.group == result["highlight_id"]
    assert mark.reason.split(" ")[0] in {"headers", "body", "text", "URL", "content"}


def test_find_rows_content_type_glob_marks_each_matching_side(store, flow_dir):
    """Request and response both JSON: both Content-Type headers are marked;
    a side whose type does not match is not.
    """
    result = lens_rows.find_rows(
        "network", {"content_type_glob": "application/json"}, apply="highlight"
    )
    assert result["keys"] == ["a1"]
    assert _anchors("network", "a1") == [
        {"part": "header", "side": "request", "name": "content-type"},
        {"part": "header", "side": "response", "name": "content-type"},
    ]
    (reason,) = {m.reason for m in store.marks_for("network", "a1")}
    assert reason == "content type application/json"
    images = lens_rows.find_rows(
        "network", {"content_type_glob": "image/png"}, apply="filter"
    )
    assert images["keys"] == ["a2"]
    assert _anchors("network", "a2") == [
        {"part": "header", "side": "response", "name": "content-type"}
    ]


def test_find_rows_apply_describes_the_fields_that_mark_places():
    spec = get_tool_registry().get_spec("find_rows")
    apply_words = spec.parameters["properties"]["apply"]["description"]
    for field in (
        "header_contains",
        "body_contains",
        "text",
        "url_regex",
        "content_type_glob",
        "content_contains",
    ):
        assert field in apply_words
    assert "see apply" in spec.description


def test_find_rows_marks_only_with_apply_and_place_fields(store, flow_dir):
    plain = lens_rows.find_rows("network", {"header_contains": "bearer"})
    assert "marks" not in plain
    assert store.sets() == []
    structural = lens_rows.find_rows("network", {"method": ["POST"]}, apply="highlight")
    assert "marks" not in structural
    assert _anchors("network", "a1") == []
    # Extending a set marks its matched rows too.
    more = lens_rows.find_rows(
        "network",
        {"header_contains": "authorization"},
        apply="highlight",
        highlight_id=structural["highlight_id"],
    )
    assert more["marks"]["applied"] == 1
    assert _anchors("network", "a1") == [
        {"part": "header", "side": "request", "name": "authorization"}
    ]
    reason = store.marks_for("network", "a1")[0].reason
    assert reason == "headers contains “authorization”"


def test_find_rows_marks_at_most_five_per_row(store, flow_dir):
    body = {f"f{i}": f"needle-{i}" for i in range(8)}
    _set_detail(flow_dir, "a1", request_body=_body(json.dumps(body)))
    result = lens_rows.find_rows(
        "network", {"body_contains": "needle"}, apply="highlight"
    )
    assert result["marks"] == {
        "applied": 5,
        "rows": 1,
        "rows_without_marks": 0,
        "capped": 0,
    }
    assert [a["json"] for a in _anchors("network", "a1")] == [
        f"$.f{i}" for i in range(5)
    ]


def test_find_rows_marks_never_point_at_masked_values(store, flow_dir, monkeypatch):
    monkeypatch.setattr("sandroid.ai.row_classifier.mask_enabled", lambda: True)
    body = {"password": "hunter2abc", "note": "hunter2abc is fine", "id": 7}
    _set_detail(flow_dir, "a1", request_body=_body(json.dumps(body)))
    # The header value is a secret: the row matches, no place is marked.
    secret = lens_rows.find_rows(
        "network", {"header_contains": "s3cr3t"}, apply="highlight"
    )
    assert secret["matched"] == 1
    assert secret["marks"]["applied"] == 0
    assert secret["marks"]["rows_without_marks"] == 1
    # A secret-named field never gets the mark; an ordinary one does.
    found = lens_rows.find_rows(
        "network", {"body_contains": "hunter2abc"}, apply="highlight"
    )
    assert [a.get("json") for a in _anchors("network", "a1")] == ["$.note"]
    assert found["marks"]["applied"] == 1
    # The name itself is shown: a match in it is marked.
    lens_rows.find_rows("network", {"header_contains": "authoriz"}, apply="highlight")
    assert {"part": "header", "side": "request", "name": "authorization"} in (
        _anchors("network", "a1")
    )
    # A masked e-mail address: neither its field nor its text is marked.
    _set_detail(
        flow_dir, "a1", request_body=_body(json.dumps({"to": "alice@example.com"}))
    )
    store.clear()
    mailed = lens_rows.find_rows(
        "network", {"body_contains": "alice@"}, apply="highlight"
    )
    assert mailed["matched"] == 1
    assert mailed["marks"]["applied"] == 0
    assert _anchors("network", "a1") == []
    # Query values under secret names stay unmarked; their names do not.
    assert lens_rows._url_places(
        {"url": "h.com/x?token=abc123&q=abc"},
        lens_rows._Needle("abc", False, "t"),
        True,
    ) == [{"part": "query", "name": "q"}]


def test_find_rows_files_content_contains_marks(store, files_lens, monkeypatch):
    from sandroid.ai import row_classifier
    from sandroid.core import watchlist_store

    f_json = "/sdcard/cfg.json"
    d = watchlist_store.quicklook_dir(f_json)
    d.mkdir(parents=True)
    (d / "cfg.json").write_text(
        json.dumps({"user": {"mail": "a@x.org", "id": 3}, "nick": "a@x.org"})
    )
    (d / "acquisition.json").write_text(
        json.dumps({"pulled_at": "2026-11-23T10:00:00+00:00"})
    )
    files_lens.append(_files_row(f_json))
    texts = {
        F_DB: "users: id=42; email=a@x.org",
        F_PREFS: "uid = u-1",
        F_TXT: "one\ntwo\nthree",
        F_NONE: "two a@x.org u-1",
        f_json: '{"user": {"mail": "a@x.org"}, "nick": "a@x.org"}',
    }
    monkeypatch.setattr(
        row_classifier,
        "file_content",
        lambda key, **kw: row_classifier.FileContent("d", texts[key], "content"),
    )
    out = lens_rows.find_rows(
        "files", {"content_contains": "a@x.org"}, apply="highlight"
    )
    assert set(out["keys"]) == {F_DB, F_NONE, f_json}
    assert _anchors("files", f_json) == [{"json": "$.user.mail"}, {"json": "$.nick"}]
    # A database has no text place; a row without a local copy no mark.
    assert _anchors("files", F_DB) == []
    assert _anchors("files", F_NONE) == []
    assert out["marks"]["rows_without_marks"] == 2
    store.clear()
    lens_rows.find_rows("files", {"content_contains": "u-1"}, apply="highlight")
    assert _anchors("files", F_PREFS) == [{"key": "uid"}]
    mark = store.marks_for("files", F_PREFS)[0]
    assert mark.copy["source"] == "quicklook"
    lens_rows.find_rows("files", {"content_contains": "two"}, apply="highlight")
    assert _anchors("files", F_TXT) == [{"text": "two"}]


def test_files_auto_marks_masked_keep_secret_values_unmarked(store, files_lens):
    from sandroid.core import watchlist_store

    watchlist_store.quicklook_file(F_PREFS).write_text(
        '<?xml version="1.0"?>\n<map>\n<string name="auth_token">tok-123</string>\n'
        '<string name="uid">tok-123</string>\n</map>\n'
    )
    details = lens_rows._Details(masked=True)
    rows = [r for r in files_lens if r["key"] == F_PREFS]
    by_value = lens_rows._where_marks(
        "files", {"content_contains": "tok-123"}, details, rows
    )
    # The ordinary key is marked, the secret-named one never.
    assert [m["anchor"] for m in by_value.stored[F_PREFS]] == [{"key": "uid"}]
    by_name = lens_rows._where_marks(
        "files", {"content_contains": "auth_tok"}, details, rows
    )
    assert [m["anchor"] for m in by_name.stored[F_PREFS]] == [{"key": "auth_token"}]


class _CountingDetails(lens_rows._Details):
    """``_Details`` counting the flow detail reads (none stored)."""

    def __init__(self) -> None:
        super().__init__(masked=False)
        self.calls = 0

    def flow(self, row):
        self.calls += 1
        return {"request_headers": [["X-Id", "abc"]], "response_headers": []}


def _flow_rows(n: int) -> list[dict]:
    return [
        {"key": f"f{i}", "flow_id": f"f{i}", "host": "a.com", "path": f"/x?q={i}"}
        for i in range(n)
    ]


def test_network_auto_marks_read_flow_details_only_when_needed():
    """A URL / text apply never reads a flow's details file; a header
    needle reads it once per row.
    """
    details = _CountingDetails()
    auto = lens_rows._where_marks(
        "network", {"url_regex": r"a\.com"}, details, _flow_rows(50)
    )
    assert len(auto.stored) == 50
    auto = lens_rows._where_marks("network", {"text": "q=1"}, details, _flow_rows(5))
    assert auto.stored
    assert details.calls == 0
    auto = lens_rows._where_marks(
        "network", {"header_contains": "x-id"}, details, _flow_rows(3)
    )
    assert details.calls == 3
    assert auto.stored["f0"][0]["anchor"] == {
        "part": "header",
        "side": "request",
        "name": "x-id",
    }
    # Places given (classify_rows): a URL place reads nothing either.
    details.calls = 0
    manual = lens_rows._AutoMarks("network", details)
    manual.add(_flow_rows(1)[0], [({"part": "url"}, "r")])
    assert (details.calls, list(manual.stored)) == (0, ["f0"])


def test_where_marks_stop_on_cancel():
    ctx = RunContext(agent_id=loop.ORCHESTRATOR_ID)
    token = loop._current_run_context.set(ctx)
    try:
        details = _CountingDetails()
        rows = _flow_rows(20)
        seen: list[str] = []
        real = details.flow

        def flow(row):
            seen.append(row["key"])
            if len(seen) == 3:
                ctx.cancel_event.set()  # Ctrl+X during the third row
            return real(row)

        details.flow = flow
        auto = lens_rows._where_marks(
            "network", {"header_contains": "x-id"}, details, rows
        )
    finally:
        loop._current_run_context.reset(token)
    assert auto.stopped == "cancelled"
    assert seen == ["f0", "f1", "f2"]
    assert list(auto.stored) == ["f0", "f1", "f2"]


class WhereClient(PiiClient):
    """PiiClient whose matches name places (some bad) in ``where``."""

    def stream(self, messages, tools=None, *, cancel_event=None, **kwargs):
        content = messages[1]["content"]
        matches = []
        for block in content.split("<row id=")[1:]:
            rid = json.loads(block.split(">", 1)[0])
            if "@" in block:
                where = [
                    {"part": "bogus"},
                    {"part": "query", "name": "nope"},
                    {"part": "body", "side": "request", "json": "$.email"},
                    {"part": "header", "side": "request", "name": "Authorization"},
                    {"part": "header", "side": "request", "name": "content-type"},
                    {"part": "query", "name": "imei"},
                    {"part": "url"},
                    {"part": "header", "side": "response", "name": "content-type"},
                ]
                matches.append({"id": rid, "reason": "e-mail", "where": where})
            elif "pass=" in block:
                where = {"part": "body", "side": "request", "form": "pass"}
                matches.append({"id": rid, "reason": "password", "where": where})
        yield StreamChunk("text", text=json.dumps({"matches": matches}))
        yield StreamChunk("done", usage=Usage(prompt_tokens=50, completion_tokens=5))


def test_classify_rows_stores_the_places_verdicts_name(
    store, flow_dir, run_ctx, monkeypatch
):
    _use_client(monkeypatch, WhereClient())
    result = lens_rows.classify_rows(
        "network", "personal data", where={"kind": ["flow"]}
    )
    assert result["matched"] == 2
    assert result["marks_applied"] == 6
    assert result["marks_unresolved"] == 2
    assert "marked 6 places" in result["summary"]
    a1 = _anchors("network", "a1")
    assert len(a1) == lens_rows.MAX_AUTO_MARKS
    assert a1[0] == {"part": "body", "side": "request", "json": "$.email"}
    assert {"part": "url"} in a1
    assert _anchors("network", "a3") == [
        {"part": "body", "side": "request", "form": "pass"}
    ]
    assert store.marks_for("network", "a3")[0].reason == "password"


def test_classify_rows_without_where_reports_no_marks(
    store, flow_dir, run_ctx, monkeypatch
):
    _use_client(monkeypatch, PiiClient())
    result = lens_rows.classify_rows("network", "personal data")
    assert "marks_applied" not in result
    assert _anchors("network", "a1") == []


def test_verdict_places_on_files_rows_resolve_on_the_local_copy(store, files_lens):
    """classify_rows's Files path: places resolved like highlight_rows marks."""
    rows = {r["key"]: r for r in files_lens}
    auto = lens_rows._AutoMarks("files", lens_rows._Details(masked=False))
    places = [
        {"table": "users", "column": "email"},
        {"table": "nope"},
        {"part": "header", "side": "request", "name": "x"},
        {"table": "users", "row": {"rowid": 42}},
    ]
    auto.add(rows[F_DB], [(p, "e-mail") for p in places])
    auto.add(rows[F_NONE], [({"text": "abc"}, "x")])
    assert [m["anchor"] for m in auto.stored[F_DB]] == [
        {"table": "users", "column": "email"},
        {"table": "users", "row": {"pk": {"id": 42}}},
    ]
    assert auto.stored[F_DB][0]["copy"]["source"] == "quicklook"
    assert F_NONE not in auto.stored
    assert auto.unresolved == 3  # no table, a Network place, no local copy
    hid = lens_rows.highlight_rows("files", keys=[F_DB], label="x")["highlight_id"]
    out = auto.apply(store, hid, store.generation)
    assert out["applied"] == 2
    assert len(store.marks_for("files", F_DB)) == 2


def test_needle_regex_locates_line_by_line():
    needle = lens_rows._Needle(r"tok-\d+", True, "content_contains")
    text = "a\n" * 10 + "x tok-42 y\n" + "b" * 70_000
    assert needle.find(text, lens_rows.CONTENT_SEARCH_CAP) == "tok-42"
    assert needle.text_anchor("no match here") is None
    assert lens_rows._Needle("ab", False, "t").text_anchor("xaby") is None  # < 3

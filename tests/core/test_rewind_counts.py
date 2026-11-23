"""Repeat runs: "changed in N of M runs" (``core/rewind.py``).

Run 1 is your run; each Rewind + Replay that went through adds a run.
Diverged and stopped replays, and replays without a file list, are left out
and named; a plain Rewind is never a run.
"""

from __future__ import annotations

import json

from sandroid.core import rewind

A = "/data/data/p/files/a.json"
B = "/data/data/p/files/b.json"
C = "/data/data/p/databases/c.db"


def _req(method: str, host: str, path: str) -> dict:
    return {"kind": "flow", "method": method, "host": host, "path": path}


def _rec(runs: list[dict]) -> rewind.Recording:
    rec = rewind.Recording(rec_id="rec-1", name="R", pkg="p", serial="s")
    rec.changed = [
        {"path": A, "state": "changed"},
        {"path": B, "state": "new"},
        {"path": C, "state": "changed"},
    ]
    rec.requests = [
        _req("POST", "api.example", "/v1/login"),
        _req("GET", "cdn.example", "/logo.png"),
    ]
    rec.runs = runs
    return rec


def _replay(n: int, result: str = "replayed", **kw) -> dict:
    return {"n": n, "kind": "rewind-replay", "result": result, **kw}


def test_your_run_alone_is_one_run():
    counts = rewind.run_counts(_rec([]))
    assert counts.total == 1
    assert counts.files == {A: 1, B: 1, C: 1}
    assert set(counts.requests.values()) == {1}
    assert counts.left_out == []


def test_replays_add_runs_and_count_files_and_requests():
    runs = [
        _replay(2, changed_paths=[A, B], request_keys=["POST api.example /v1/login"]),
        {"n": 3, "kind": "rewind", "result": "rewound"},  # never a run
        _replay(
            4,
            rewind.UNCHECKED,
            unchecked_steps=[2],
            changed_paths=[A, "/data/other"],
            request_keys=["POST api.example /v1/login", "GET other /x"],
        ),
    ]
    counts = rewind.run_counts(_rec(runs))
    assert counts.total == 3
    assert counts.counted == [1, 2]  # replay numbers, not run n
    assert counts.files == {A: 3, B: 2, C: 1}
    assert counts.requests == {
        "POST api.example /v1/login": 3,
        "GET cdn.example /logo.png": 1,
    }


def test_diverged_stopped_and_unlisted_replays_are_left_out_and_named():
    runs = [
        _replay(2, rewind.DIVERGED, diverged_at_step=2, changed_paths=[A]),
        _replay(3, "stopped", stopped_at_step=4),
        _replay(4, "stopped"),
        _replay(5),  # an older run: no file list
        _replay(6, changed_paths=[]),  # listed: changed nothing
    ]
    counts = rewind.run_counts(_rec(runs))
    assert counts.total == 2
    assert counts.counted == [5]
    assert counts.left_out == [
        (1, "diverged at step 2"),
        (2, "stopped at step 4"),
        (3, "stopped"),
        (4, "has no file list"),
    ]
    assert counts.files == {A: 1, B: 1, C: 1}
    assert rewind.left_out_lines(counts.left_out)[0] == (
        "Replay 1 diverged at step 2: left out of the counts."
    )
    assert rewind.left_out_lines(counts.left_out)[-1] == (
        "Replay 4 was made by an older Sandroid without a file list: left out "
        "of the counts."
    )


def test_old_replays_without_file_lists_share_one_line():
    lines = rewind.left_out_lines(
        [(1, "has no file list"), (2, "stopped"), (3, "has no file list"),
         {"replay": 4, "why": "has no file list"}]
    )  # fmt: skip
    assert lines == [
        "Replay 2 stopped: left out of the counts.",
        "Replays 1, 3 and 4 were made by an older Sandroid without file lists: "
        "left out of the counts.",
    ]


def test_count_words_and_the_runs_filter():
    assert rewind.count_words(2, 3) == "changed in 2 of 3 runs"
    assert rewind.count_words(1, 2, "seen") == "seen in 1 of 2 runs"
    rec = _rec([_replay(2, changed_paths=[A])])
    counts = rewind.run_counts(rec)
    entries = rec.changed
    assert rewind.filter_by_count(entries, counts.files, 2, "all") == entries
    every = rewind.filter_by_count(entries, counts.files, 2, "every")
    assert [e["path"] for e in every] == [A]
    rest = rewind.filter_by_count(entries, counts.files, 2, "not_every")
    assert [e["path"] for e in rest] == [B, C]
    keys = rewind.filter_by_count(
        rec.requests, counts.requests, 2, "not_every", key=rewind.request_key
    )
    assert len(keys) == 2
    assert [k for k, _w in rewind.RUN_FILTERS] == ["all", "every", "not_every"]


def test_counts_for_the_sessions_row_are_json_with_string_keys():
    rec = _rec(
        [_replay(2, rewind.DIVERGED, diverged_at_step=1), _replay(3, changed_paths=[C])]
    )
    doc = rewind.run_counts(rec).to_dict()
    assert json.loads(json.dumps(doc)) == doc
    assert doc["runs"] == 2
    assert doc["left_out"] == [{"replay": 1, "why": "diverged at step 1"}]
    assert doc["files"][C] == 2
    assert all(isinstance(k, str) for k in doc["requests"])
    assert rewind.left_out_lines(doc["left_out"]) == [
        "Replay 1 diverged at step 1: left out of the counts."
    ]
    # One run: no per-row counts kept.
    assert rewind.run_counts(_rec([])).to_dict()["files"] == {}


def test_request_key_is_method_host_path():
    assert rewind.request_key(_req("get", "API.example", "/a?b")) == (
        "GET api.example /a?b"
    )

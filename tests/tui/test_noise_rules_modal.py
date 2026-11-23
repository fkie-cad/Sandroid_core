"""The rule editor and hide-this chooser with the Network lens's spec.

``NoiseRulesModal`` / ``MuteRowModal`` take an optional ``spec``; the Files
lens uses the default (its tests live in ``test_files_lens.py``). These
tests drive the modals on their own with :func:`network_rules_spec`: the
kinds / actions offered, the "flows" count column (asked once per change,
never on resize), what ``apply`` receives on add / toggle / delete / undo /
reset, and the chooser's wording.
"""

from __future__ import annotations

import pytest
from pilot_helpers import until
from textual.app import App
from textual.widgets import DataTable, Input, Select, Static

from sandroid.tui.modals.noise_rules_modal import (
    FILES_SPEC,
    MuteRowModal,
    NoiseRulesModal,
    fit_plain,
    network_rules_spec,
)

DEFAULTS = [
    {"action": "hide", "kind": "host", "pattern": "gvt1.com", "enabled": True},
    {
        "action": "hide",
        "kind": "glob",
        "pattern": "*-pa.googleapis.com/*",
        "enabled": True,
    },
    {
        "action": "show",
        "kind": "host",
        "pattern": "firebaselogging-pa.googleapis.com",
        "enabled": True,
    },
    {
        "action": "hide",
        "kind": "app",
        "pattern": "com.google.android.gms",
        "enabled": True,
    },
]


def _defaults() -> list[dict]:
    return [dict(r) for r in DEFAULTS]


class _Counter:
    """``counts``: one number per rule (its pattern's length), recording
    every call.
    """

    def __init__(self) -> None:
        self.calls: list[list[dict]] = []

    def __call__(self, rules: list[dict]) -> list[int]:
        self.calls.append([dict(r) for r in rules])
        return [len(r["pattern"]) for r in rules]


class _Harness(App):
    def __init__(self, modal) -> None:
        super().__init__()
        self._modal = modal

    def on_mount(self) -> None:
        self.push_screen(self._modal)


def _spec(counter=None, apply=None):
    return network_rules_spec(
        default_rules=_defaults,
        ident=lambda r: (r.get("action"), r.get("kind"), r.get("pattern")),
        counts=counter,
        apply=apply,
    )


def _status(modal) -> str:
    return str(modal.query_one("#rules-status", Static).render())


@pytest.mark.asyncio
async def test_network_editor_offers_network_kinds_actions_and_words() -> None:
    applied: list[list[dict]] = []
    modal = NoiseRulesModal(
        _defaults(), lambda rules: applied.append(rules), spec=_spec(_Counter())
    )
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        assert str(modal.query_one(".modal-title").render()).startswith("Network")
        help_text = str(modal.query_one("#rules-help", Static).render())
        assert "tui.network_noise_rules" in help_text
        assert "N hides or shows all rule matches at once" in help_text
        assert "spotlight app" in help_text
        assert "profile values" in help_text
        assert "AI-highlighted" in help_text
        action = modal.query_one("#rules-action", Select)
        kind = modal.query_one("#rules-kind", Select)
        assert action.value == "hide"
        assert kind.value == "app"
        assert [v for _, v in action._options] == ["hide", "show"]
        assert [v for _, v in kind._options] == ["app", "host", "glob"]
        placeholder = modal.query_one("#rules-pattern", Input).placeholder
        assert "package" in placeholder
        kind.value = "glob"
        await pilot.pause()
        assert "host + path" in modal.query_one("#rules-pattern", Input).placeholder

        table = modal.query_one("#rules-table", DataTable)
        labels = [str(c.label) for c in table.columns.values()]
        assert labels == ["on", "kept", "action", "kind", "pattern", "flows"]
        row = table.get_row_at(2)
        assert [str(c) for c in row[:4]] == ["●", "default", "show", "host"]
        # Every column fits the table: no sideways scrolling.
        widths = sum(c.width + 2 for c in table.columns.values())
        assert widths <= table.size.width
        assert applied == []  # opening applies nothing
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is not modal)


@pytest.mark.asyncio
async def test_count_column_shows_counts_once_per_change_not_on_resize() -> None:
    counter = _Counter()
    modal = NoiseRulesModal(_defaults(), lambda rules: None, spec=_spec(counter))
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        table = modal.query_one("#rules-table", DataTable)
        assert len(counter.calls) == 1  # once at open
        assert counter.calls[0] == _defaults()
        assert modal.counts == [len(r["pattern"]) for r in DEFAULTS]
        assert [str(table.get_row_at(i)[5]) for i in range(4)] == [
            str(len(r["pattern"])) for r in DEFAULTS
        ]
        await pilot.resize_terminal(120, 36)
        await pilot.pause()
        modal._fill()
        assert len(counter.calls) == 1  # resizing re-draws, never recounts

        assert modal.add_rule("hide", "host", "doubleclick.net")
        assert len(counter.calls) == 2
        assert counter.calls[-1][-1]["pattern"] == "doubleclick.net"
        assert str(table.get_row_at(4)[5]) == str(len("doubleclick.net"))
        modal.toggle_rule(0)
        assert len(counter.calls) == 3
        assert counter.calls[-1][0]["enabled"] is False


@pytest.mark.asyncio
async def test_count_column_survives_a_short_or_failing_counter() -> None:
    def short(rules: list[dict]) -> list[int]:
        return [7]

    modal = NoiseRulesModal(_defaults(), lambda rules: None, spec=_spec(short))
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        assert modal.counts == [7, None, None, None]
        table = modal.query_one("#rules-table", DataTable)
        assert str(table.get_row_at(0)[5]) == "7"
        assert str(table.get_row_at(1)[5]) == ""

    def broken(rules: list[dict]) -> list[int]:
        raise RuntimeError("model gone")

    modal = NoiseRulesModal(_defaults(), lambda rules: None, spec=_spec(broken))
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        assert modal.counts == [None] * 4


@pytest.mark.asyncio
async def test_add_toggle_delete_undo_reset_apply_the_right_list() -> None:
    applied: list[list[dict]] = []
    modal = NoiseRulesModal(
        _defaults(), lambda rules: applied.append(rules), spec=_spec(_Counter())
    )
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        mine = {
            "action": "hide",
            "kind": "host",
            "pattern": "doubleclick.net",
            "enabled": True,
        }
        assert modal.add_rule("hide", "host", " doubleclick.net ")
        assert applied[-1] == [*_defaults(), mine]
        assert not modal.add_rule("hide", "host", "doubleclick.net")  # duplicate
        assert not modal.add_rule("hide", "prefix", "/x/")  # a Files kind
        assert not modal.add_rule("group", "host", "x.com")  # a Files action
        assert len(applied) == 1

        modal.toggle_rule(2)  # the show exception: off
        assert applied[-1][2] == {**DEFAULTS[2], "enabled": False}
        modal.toggle_rule(2)
        assert applied[-1][2]["enabled"] is True

        # Delete on a default turns it off; on a saved rule removes it.
        modal.remove_rule(0)
        assert applied[-1][0] == {**DEFAULTS[0], "enabled": False}
        assert len(applied[-1]) == 5
        assert "u undoes" in _status(modal)
        modal.undo_remove()
        assert applied[-1][0]["enabled"] is True
        modal.remove_rule(4)
        assert applied[-1] == _defaults()
        modal.undo_remove()
        assert applied[-1] == [*_defaults(), mine]

        # A rule added here is "saved" (a default stays "default").
        table = modal.query_one("#rules-table", DataTable)
        assert str(table.get_row_at(4)[1]) == "saved"

        modal.reset_defaults()
        assert applied[-1] == _defaults()
        assert modal.rules == _defaults()

        # Keys: Space toggles, Delete removes, u undoes.
        table.focus()
        table.move_cursor(row=3)
        await pilot.press("space")
        await pilot.pause()
        assert applied[-1][3]["enabled"] is False
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is not modal)


@pytest.mark.asyncio
async def test_session_rules_are_marked_and_apply_comes_from_the_spec() -> None:
    applied: list[list[dict]] = []
    session = {
        "action": "hide",
        "kind": "host",
        "pattern": "tracker.example",
        "enabled": True,
        "session": True,
    }
    spec = _spec(apply=lambda rules: applied.append(rules) or "disk full")
    modal = NoiseRulesModal([*_defaults(), session], spec=spec)
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        table = modal.query_one("#rules-table", DataTable)
        labels = [str(c.label) for c in table.columns.values()]
        assert "flows" not in labels  # no counts: no count column
        assert str(table.get_row_at(4)[1]) == "session"
        modal.remove_rule(4)
        assert applied == [_defaults()]
        assert "not saved: disk full" in _status(modal)

    with pytest.raises(ValueError):
        NoiseRulesModal(_defaults(), spec=_spec())


def test_files_spec_is_the_default_and_has_no_count_column() -> None:
    modal = NoiseRulesModal([], lambda rules: None)
    assert modal.spec is FILES_SPEC
    assert FILES_SPEC.counts is None
    assert modal._fixed_cells() == NoiseRulesModal._FIXED_CELLS
    network = NoiseRulesModal([], lambda rules: None, spec=_spec(_Counter()))
    assert network._fixed_cells() == NoiseRulesModal._FIXED_CELLS + 5 + 2
    # Kind / action columns (7 / 6 cells) fit every network kind and action.
    spec = _spec()
    assert max(map(len, spec.kinds)) <= 7
    assert max(map(len, spec.actions)) <= 6
    assert MuteRowModal([], lambda rule, always: None).spec is FILES_SPEC


def test_fit_plain_cuts_at_the_end() -> None:
    assert fit_plain("a.example", 0) == "a.example"
    assert fit_plain("a.example", 20) == "a.example"
    assert fit_plain("abcdefghij", 5) == "abcd…"
    assert fit_plain("abcdefghij", 1) == "…"


def test_mute_choice_text_network_wording_and_plain_cut() -> None:
    spec = _spec()
    host = "very-long-subdomain-name.metrics.analytics.example.com"
    text = MuteRowModal.choice_text(("this host", host, {}, 3), 50, spec).plain
    assert len(text) <= 50
    assert text.startswith("this host     very-long")
    assert text.endswith("…  hides 3 flows")
    one = MuteRowModal.choice_text(("this app", "com.x", {}, 1), 0, spec).plain
    assert one == "this app      com.x  hides 1 flow"
    # The Files wording stays the default.
    assert MuteRowModal.choice_text(("this file", "/a", {}, 1)).plain.endswith(
        "hides 1 row"
    )


@pytest.mark.asyncio
async def test_mute_modal_network_words_enter_session_a_always_esc() -> None:
    applied: list[tuple[dict, bool]] = []
    host_rule = {"action": "hide", "kind": "host", "pattern": "t.example"}
    app_rule = {"action": "hide", "kind": "app", "pattern": "com.chatty"}
    choices = [
        ("this host", "t.example", host_rule, 4),
        ("this app", "com.chatty", app_rule, 9),
    ]

    def apply(rule: dict, always: bool) -> None:
        applied.append((rule, always))

    modal = MuteRowModal(choices, apply, spec=_spec())
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        assert str(modal.query_one(".modal-title").render()) == (
            "Hide flows like this one"
        )
        help_text = str(modal.query_one("#mute-help", Static).render())
        assert "tui.network_noise_rules" in help_text
        assert "rows" not in help_text
        await pilot.press("enter")
        await until(pilot, lambda: app.screen is not modal)
    assert applied == [(host_rule, False)]

    applied.clear()
    modal = MuteRowModal(choices, apply, spec=_spec())
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await pilot.press("down")
        await pilot.press("a")
        await until(pilot, lambda: app.screen is not modal)
    assert applied == [(app_rule, True)]

    applied.clear()
    modal = MuteRowModal(choices, apply, spec=_spec())
    app = _Harness(modal)
    async with app.run_test(size=(140, 40)) as pilot:
        await until(pilot, lambda: app.screen is modal)
        await pilot.press("escape")
        await until(pilot, lambda: app.screen is not modal)
    assert applied == []

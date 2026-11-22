"""Stray-typing guard: a destructive single-key command (App lens Kill /
Restart, quit) is not run from a fast-typed word, and asks first.

No device: Kill / Restart are only recorded.
"""

from __future__ import annotations

import pytest
from pilot_helpers import boot, settle

SIZE = (200, 50)
PKG = "org.example.app"


def _burst(app, *keys: str) -> None:
    """All keys queued at once, as a terminal delivers fast typing."""
    from textual import events

    app.KEY_SETTLE_SECONDS = 60.0  # never released early by a slow host
    for key in keys:
        app.post_message(events.Key(key, key if len(key) == 1 else None))


def _messages(app) -> list[str]:
    return [n.message for n in app._notifications]


@pytest.fixture
def app_lens(monkeypatch):
    """The App lens with a spotlight app; Kill / Restart only recorded."""
    from sandroid.tui.widgets.spotlight_panel import SpotlightPanel

    ran: list[str] = []
    monkeypatch.setattr(SpotlightPanel, "_current_package", lambda self: PKG)
    monkeypatch.setattr(
        SpotlightPanel, "_run_action_bg", lambda self, work, label: ran.append(label)
    )
    monkeypatch.setattr(
        SpotlightPanel,
        "_run_frida_action",
        lambda self, work, label, feature: ran.append(label),
    )
    return ran


async def test_kill_asks_first_and_a_typed_ahead_y_is_ignored(
    app_lens, monkeypatch
) -> None:
    from sandroid.tui.app import SandroidTUI
    from sandroid.tui.modals import ConfirmModal

    # The typed-ahead y always lands inside the arm window, however slow the
    # host; the window's end is simulated below.
    monkeypatch.setattr(ConfirmModal, "ARM_SECONDS", 60.0)
    app = SandroidTUI()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await boot(app, pilot)
        # Focus is on the App lens or one of its section tables (K bubbles up).
        panel = app.screen.query_one("#spotlight-panel")
        assert app.focused is panel or panel in app.focused.ancestors
        _burst(app, "K", "y")
        await settle(pilot)
        modal = app.screen
        assert isinstance(modal, ConfirmModal)
        assert modal.guard_typing
        assert app.focused.id == "no"  # Enter declines
        assert app_lens == []  # the typed-ahead y did not confirm
        modal._opened_at -= 61.0  # the arm window is over
        await pilot.press("y")
        await settle(pilot)
        assert app_lens == ["kill"]
        assert type(app.screen).__name__ == "MainScreen"


async def test_kill_confirm_cancels_on_typing_and_on_enter(app_lens) -> None:
    from sandroid.tui.app import SandroidTUI

    app = SandroidTUI()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await boot(app, pilot)
        _burst(app, "K", "x")
        await settle(pilot)
        assert type(app.screen).__name__ == "MainScreen"
        assert any("looked like typing" in m for m in _messages(app))
        app.screen._typing_until = 0.0
        await pilot.press("K")
        await settle(pilot)
        await pilot.press("enter")  # No has the focus
        await settle(pilot)
        assert type(app.screen).__name__ == "MainScreen"
        assert app_lens == []


async def test_restart_is_not_run_inside_the_stray_typing_window(
    monkeypatch, app_lens
) -> None:
    """``q x R`` in one burst: the quit is cancelled as typing and R, the rest
    of the word, does not restart the app (a notice says so).
    """
    from sandroid.tui.app import SandroidTUI

    app = SandroidTUI()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await boot(app, pilot)
        ms = app.screen
        monkeypatch.setattr(app, "exit", lambda *a, **k: app_lens.append("exit"))
        _burst(app, "q", "x", "R")
        await settle(pilot)
        assert type(app.screen).__name__ == "MainScreen"
        assert app_lens == []
        assert any("Restart not run" in m for m in _messages(app))
        # Also when the action is reached another way (click on the cell).
        assert ms.typing_guard_active()
        ms.lens_widget().dispatch_action_cell("act-restart")
        assert app_lens == []
        # The window is over: R asks first (N6-B2), R again restarts.
        ms._typing_until = 0.0
        await pilot.press("R")
        await settle(pilot)
        modal = app.screen
        assert type(modal).__name__ == "ConfirmModal"
        assert app.focused.id == "no"
        modal._opened_at -= 61.0  # the arm window is over
        await pilot.press("R")
        await settle(pilot)
        assert app_lens == ["restart"]
        assert type(app.screen).__name__ == "MainScreen"


async def test_a_typed_word_with_an_r_does_not_restart(app_lens) -> None:
    """N6-B2: "zRK" typed fast restarted Wikipedia. R now asks first, and
    the K after it closes the dialog as typing (no kill dialog either).
    """
    from sandroid.tui.app import SandroidTUI

    app = SandroidTUI()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await boot(app, pilot)
        _burst(app, "z", "R", "K")
        await settle(pilot)
        assert type(app.screen).__name__ == "MainScreen"
        assert app_lens == []
        assert any("looked like typing" in m for m in _messages(app))


async def test_a_key_pressed_on_purpose_in_the_guard_says_it_did_not_run(
    app_lens,
) -> None:
    """N6-B2 follow-up: q right after a dialog closed as typing opened no quit
    dialog and said nothing. A key after a pause names itself; the rest of a
    fast word stays silent.
    """
    from sandroid.tui.app import SandroidTUI

    app = SandroidTUI()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await boot(app, pilot)
        ms = app.screen
        ms.start_typing_guard()
        await pilot.press("x")  # the rest of the word: silent
        await settle(pilot)
        assert not any("not run" in m for m in _messages(app))
        ms._typing_last -= 1.0  # a pause, then q on purpose
        await pilot.press("q")
        await settle(pilot)
        assert type(app.screen).__name__ == "MainScreen"
        assert any(m.startswith("q not run") for m in _messages(app))


async def test_restart_now_dialog_takes_shift_r_as_restart(app_lens) -> None:
    """N6-B2: in "Restart … now?" (after arming a start-time bypass) Shift+R
    was called typing and closed the dialog; it restarts now, and starts no
    typing guard (the next q opens the quit dialog).
    """
    from sandroid.tui.app import SandroidTUI

    app = SandroidTUI()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        await boot(app, pilot)
        panel = app.screen.lens_widget()
        panel._safe_pid = lambda: 4242
        panel._offer_restart_for("emulator")
        await settle(pilot)
        modal = app.screen
        assert type(modal).__name__ == "ConfirmModal"
        modal._opened_at -= 61.0
        await pilot.press("R")
        await settle(pilot)
        assert app_lens == ["restart"]
        assert type(app.screen).__name__ == "MainScreen"
        assert not app.screen.typing_guard_active()
        assert not any("looked like typing" in m for m in _messages(app))

"""Base modal class for Sandroid TUI.

This module provides SandroidModal, the foundation for ALL Sandroid modals.
It enforces consistent keyboard navigation and dismiss behavior.
"""

from __future__ import annotations

import dataclasses
from typing import TYPE_CHECKING, Any, Generic, TypeVar

from textual.binding import Binding
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, Input

from sandroid.tui.utils import apply_compact_widgets

from .key_hint_footer import KeyHintFooter

if TYPE_CHECKING:
    from textual import events
    from textual.events import DescendantFocus

T = TypeVar("T")

#: The action a dialog's own priority Enter binding is routed through.
ENTER_ACTION = "enter_follows_focus"


def _enter_follows_focus(binding: Any) -> list[Any]:
    """A dialog's priority ``enter`` binding, routed through
    :meth:`SandroidModal.action_enter_follows_focus`.

    A priority binding runs before the focused widget sees the key, so
    ``Binding("enter", "confirm", priority=True)`` confirmed even while the
    Cancel button had the focus (the quit dialog highlighted Cancel and
    Enter quit). Other keys of the same binding (``"enter,y"``) keep the
    action unchanged.
    """
    if not isinstance(binding, Binding) or not binding.priority:
        return [binding]
    keys = [k.strip() for k in binding.key.split(",")]
    if "enter" not in keys or binding.action.startswith(ENTER_ACTION):
        return [binding]
    routed = dataclasses.replace(
        binding, key="enter", action=f"{ENTER_ACTION}({binding.action!r})"
    )
    others = [k for k in keys if k != "enter"]
    if not others:
        return [routed]
    return [dataclasses.replace(binding, key=",".join(others)), routed]


class SandroidModal(ModalScreen[T], Generic[T]):
    """Base class for ALL Sandroid modals.

    Enter follows the focus: on a focused button it presses that button;
    anywhere else it runs the dialog's own Enter action (see
    :func:`_enter_follows_focus`, applied to every subclass's BINDINGS).
    """

    def __init_subclass__(cls, **kwargs: Any) -> None:
        # Before Textual merges the bindings (DOMNode.__init_subclass__).
        own = cls.__dict__.get("BINDINGS")
        if own:
            cls.BINDINGS = [r for b in own for r in _enter_follows_focus(b)]
        super().__init_subclass__(**kwargs)

    # If True, pressing Enter while an Input is focused will press the primary button.
    ENTER_SUBMITS_FROM_INPUT = True

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", priority=True),
        Binding("tab", "modal_focus_next", "Next", show=False, priority=True),
        Binding(
            "shift+tab", "modal_focus_previous", "Previous", show=False, priority=True
        ),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
    ]

    AUTO_FOCUS = None  # CSS selector, override in subclass

    DEFAULT_CSS = """
    SandroidModal {
        align: center middle;
        background: $background 85%;
    }

    SandroidModal .modal-container {
        background: $surface;
        border: solid $primary;
        padding: 1 2;
        width: auto;
        min-width: 50;
        height: auto;
        max-width: 90%;
        max-height: 85%;
    }

    SandroidModal .modal-title {
        text-style: bold;
        color: $primary;
        text-align: center;
        content-align: center middle;
        width: 100%;
        height: 2;
        margin-bottom: 1;
    }

    SandroidModal .modal-message {
        color: $foreground-muted;
        text-align: center;
        margin-bottom: 1;
    }

    SandroidModal .modal-content {
        color: $foreground;
    }

    SandroidModal .modal-hint {
        color: $text-muted;
        text-align: center;
        margin-top: 1;
    }

    SandroidModal .button-row {
        align: center middle;
        width: 100%;
        height: 1;
        margin-top: 1;
    }

    /*
      1-line Button baseline:
      (No line-pad here; your Textual version rejects line-pad: 0.)
    */
    SandroidModal Button {
        height: 1;
        min-height: 1;
        min-width: 14;

        padding: 0 1;
        margin: 0 1;

        border: none;

        /* Safer than middle for 1-line widgets */
        content-align: center top;
        text-align: center;
    }

    /*
      CRITICAL OVERRIDE:
      Textual adds "-style-default" automatically and has a special rule
      for Button.-style-default.-primary that applies tall borders etc.
      That rule is MORE specific than "SandroidModal Button.-primary",
      so we override it with an even more specific selector -- for every
      button, not just -primary: a 1-line -secondary button kept Textual's
      tall top/bottom borders, which ate its only row and rendered e.g.
      "Cancel" as a blank bar.
    */
    SandroidModal Button.-style-default,
    SandroidModal Button.-style-default:hover,
    SandroidModal Button.-style-default:focus,
    SandroidModal Button.-style-default.-primary,
    SandroidModal Button.-style-default.-primary:hover,
    SandroidModal Button.-style-default.-primary:focus {
        border: none;
        padding: 0 1;
        height: 1;
        min-height: 1;
        content-align: center top;
        text-align: center;
    }

    /* Zero out padding/margins on internals regardless of structure */
    SandroidModal Button * {
        padding: 0 0;
        margin: 0 0;
    }

    /* Your variants */
    SandroidModal Button.-primary {
        background: $primary;
        color: $text-primary;
    }
    SandroidModal Button.-primary:hover {
        background: $primary-lighten-1;
    }

    SandroidModal Button.-secondary {
        background: $panel;
        color: $foreground;
    }
    SandroidModal Button.-secondary:hover {
        background: $panel-lighten-1;
    }

    SandroidModal Input {
        background: $surface;
        border: solid $primary;
        color: $foreground;
        margin: 1 0;
    }
    SandroidModal Input:focus {
        border: solid $primary-lighten-1;
    }

    /*
      Switch has no built-in "compact" mode (unlike Input/Select/RadioSet/
      Button) -- its stock border+padding wraps a 4x1 content box in a much
      bigger box, so it's slimmed by hand here instead.
    */
    SandroidModal Switch {
        background: $panel;
        border: none;
        padding: 0 1;
        height: 1;
        min-height: 1;
    }
    SandroidModal Switch:focus {
        background: $panel-lighten-1;
        border: none;
    }

    /* Disabled state styling - consistent across all themes */
    SandroidModal Button:disabled {
        background: $surface;
        color: $foreground-disabled;
        border: none;
    }

    SandroidModal Button:disabled:hover {
        /* No hover effect when disabled */
        background: $surface;
    }

    SandroidModal Input:disabled {
        background: $surface;
        color: $foreground-disabled;
        border: solid $foreground-muted;
    }

    SandroidModal Checkbox:disabled {
        color: $foreground-disabled;
    }

    /* Also override the primary button disabled state */
    SandroidModal Button.-style-default.-primary:disabled,
    SandroidModal Button.-style-default.-primary:disabled:hover {
        background: $surface;
        color: $foreground-disabled;
        border: none;
    }
    """

    def _dismiss_with_refresh(self, result: T | None = None) -> None:
        self.app.call_later(self._refresh_app)
        self.dismiss(result)

    def _refresh_app(self) -> None:
        try:
            self.app.refresh(layout=True)
        except Exception:
            pass

    def action_cancel(self) -> None:
        self._dismiss_with_refresh(None)

    async def action_enter_follows_focus(self, action: str) -> None:
        """Enter on a focused button presses it (a focused Cancel cancels);
        anywhere else Enter runs the dialog's own Enter ``action``.
        """
        focused = self.focused
        if isinstance(focused, Button) and not focused.disabled:
            focused.press()
            return
        await self.run_action(action)

    def on_mount(self) -> None:
        apply_compact_widgets(self)
        self._auto_focus()

    def on_key(self, event: events.Key) -> None:
        """Handle Tab and Enter keys for modal navigation."""
        key = event.key.lower() if event.key else ""

        if key == "tab" or event.character == "\t":
            event.stop()
            event.prevent_default()
            self.focus_next()
            return

        if key == "shift+tab":
            event.stop()
            event.prevent_default()
            self.focus_previous()
            return

        if key in ("left", "right") and self._focus_sibling_button(
            -1 if key == "left" else 1
        ):
            event.stop()
            event.prevent_default()
            return

        if (
            self.ENTER_SUBMITS_FROM_INPUT
            and key in ("enter", "return")
            and isinstance(self.app.focused, Input)
        ):
            event.prevent_default()
            event.stop()
            self._press_primary_button()
            return

    # Multiple handler names needed because Textual resolves key/action
    # handlers differently depending on context (binding vs direct key).
    def key_tab(self) -> None:
        self.focus_next()

    def key_shift_tab(self) -> None:
        self.focus_previous()

    def action_modal_focus_next(self) -> None:
        self.focus_next()

    def action_modal_focus_previous(self) -> None:
        self.focus_previous()

    def action_focus_next(self) -> None:
        self.focus_next()

    def action_focus_previous(self) -> None:
        self.focus_previous()

    def _focus_sibling_button(self, step: int) -> bool:
        """←/→ on a focused button: focus the neighbouring button in its row.

        Returns:
            Whether the key was used (a button had the focus).
        """
        focused = self.focused
        if not isinstance(focused, Button) or focused.parent is None:
            return False
        row = [
            child
            for child in focused.parent.children
            if isinstance(child, Button)
            and child.focusable
            and child.display
            and child.visible
        ]
        if focused not in row:
            return False
        index = row.index(focused) + step
        if 0 <= index < len(row):
            row[index].focus()
        return True

    def _press_primary_button(self) -> None:
        """Press the modal's primary button if present, else fall back to the first button."""
        for selector in (
            ".button-row Button.-primary",
            "Button.-primary",
            ".button-row Button",
            "Button",
        ):
            try:
                button = self.query_one(selector, Button)
                button.press()
                return
            except NoMatches:
                continue

    def _auto_focus(self) -> None:
        if self.AUTO_FOCUS:
            try:
                widget = self.query_one(self.AUTO_FOCUS)
                widget.focus()
                return
            except NoMatches:
                pass

        for selector in ("Input", "OptionList", "Button", ".modal-container"):
            try:
                widget = self.query_one(selector)
                widget.focus()
                return
            except NoMatches:
                continue

    def on_descendant_focus(self, event: DescendantFocus) -> None:
        try:
            hint_footer = self.query_one(KeyHintFooter)
            hint_footer.update_for_widget(event.widget)
        except NoMatches:
            pass

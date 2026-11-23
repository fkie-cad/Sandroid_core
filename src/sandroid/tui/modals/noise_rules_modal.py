"""Live editor for a lens's hide rules (Files: ``tui.files_noise_rules``).

Opened with ``R`` on the Files lens. Shows every hide / group rule in order
and applies each change at once: the lens re-draws and the rules are saved to
the config (``sandroid.config.update_config``, the same mechanism as the
Settings screen; only the changes to the shipped defaults are saved, see
``merge_files_noise_rules``). Keys: Space toggles the highlighted rule,
Delete (or ``d``) removes it (a default rule is turned off instead; ``u``
undoes the last Delete of either kind), Home/End jump to the first/last rule, the row
below adds one (action, kind, pattern, Enter), "Reset to defaults" restores
the shipped rules. Esc closes.

Rule kinds: ``prefix`` (absolute path starts with), ``segment`` (a
directory named so), ``suffix`` (file name ends with), ``glob`` (``fnmatch``
on the absolute or app-relative path). Actions: ``hide`` (``N`` in the lens
still shows the rows) and ``group`` (one expandable row per folder).

Rules added with ``M`` for this session only are listed too, marked
"session" in the "kept" column (``default`` / ``saved`` / ``session``); they
apply but are never saved (removing one here undoes it).

:class:`MuteRowModal` is that ``M`` chooser: this folder / parent folder /
this file with the number of rows each would hide; Enter hides for this
session, ``a`` always (a saved rule).

Both modals take an optional ``spec`` (:class:`RulesSpec`): the wording,
kinds, actions, defaults and value formatting of one lens. It defaults to
:data:`FILES_SPEC`; :func:`network_rules_spec` builds the Network lens's
(kinds ``app`` / ``host`` / ``glob``, actions ``hide`` / ``show``). A spec
with ``counts`` adds a column of how many rows / flows each rule matches.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rich.text import Text
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    DataTable,
    Input,
    Label,
    OptionList,
    Select,
    Static,
)
from textual.widgets.option_list import Option

from sandroid.config.schema import (
    FILES_RULE_ACTIONS,
    FILES_RULE_KINDS,
    default_files_noise_rules,
)
from sandroid.tui.themes import lens_palette
from sandroid.tui.widgets.monitor_view import app_relative

from .base import ForensicModal, KeyHintFooter

if TYPE_CHECKING:
    from textual.app import ComposeResult

logger = logging.getLogger(__name__)

#: ``apply(rules) -> error text | None`` (the Files lens's ``apply_noise_rules``).
ApplyRules = Callable[[list[dict]], "str | None"]
#: ``counts(rules) -> [matches per rule]``, aligned with ``rules``; each rule
#: is counted on its own (not first-match), ``None`` for "not known".
CountRules = Callable[[list[dict]], "list[int | None]"]
#: ``format(value, width) -> text`` in at most ``width`` cells (0: no limit).
FormatValue = Callable[[str, int], str]

_KIND_HELP = {
    "prefix": "absolute path starts with, e.g. /data/misc/",
    "segment": "a folder of the path is named, e.g. cache",
    "suffix": "file name ends with, e.g. -shm",
    "glob": "fnmatch on the full or app path, e.g. */files/*.log",
}


def fit_path(path: str, width: int) -> str:
    """``path`` in ``width`` cells, cut only at ``/``: the first part and
    as many trailing parts as fit (``/data/…/default/https+++x.com/``).
    Only a last part longer than ``width`` loses its start.
    """
    if width <= 1:
        return "…" if path else ""
    if len(path) <= width:
        return path
    trail = "/" if path.endswith("/") else ""
    parts = path.rstrip("/").split("/")
    head = parts[0] + "/" if len(parts) > 2 else ""
    tail = parts[-1] + trail
    middle = parts[1:-1] if head else parts[:-1]
    for part in reversed(middle):
        candidate = f"{part}/{tail}"
        if len(head) + 2 + len(candidate) > width:
            break
        tail = candidate
    shown = f"{head}…/{tail}"
    if len(shown) <= width:
        return shown
    return "…" + path[-(width - 1) :]


def fit_plain(value: str, width: int) -> str:
    """``value`` in ``width`` cells (0: no limit), cut at the end with ``…``
    (hosts, globs, app names: no path structure to keep).
    """
    if width <= 0 or len(value) <= width:
        return value
    if width == 1:
        return "…"
    return value[: width - 1] + "…"


def _files_choice_value(shown: str, width: int) -> str:
    """A Files ``M`` choice: app-relative like the lens rows, a folder keeps
    its trailing ``/``, cut at ``/`` for ``width`` (0: no limit).
    """
    rel = app_relative(shown)
    if rel != shown and shown.endswith("/") and not rel.endswith("/"):
        rel += "/"
    return fit_path(rel, width) if width else rel


def _rule_ident(rule: dict) -> tuple:
    return (rule.get("action"), rule.get("kind"), rule.get("pattern"))


@dataclass(frozen=True)
class RulesSpec:
    """What :class:`NoiseRulesModal` and :class:`MuteRowModal` show for one
    lens. Only the wording, choices and formatting differ between lenses;
    the editing (toggle, delete, undo, add, reset) is the same.
    """

    #: The editor's title line.
    title: str
    #: The editor's help paragraph (Rich markup).
    help: str
    #: The rule kinds and actions the add row offers (the first is preset).
    kinds: tuple[str, ...]
    actions: tuple[str, ...]
    #: The pattern field's placeholder per kind.
    kind_help: Mapping[str, str]
    #: The shipped rules ("Reset to defaults", the "kept" column).
    default_rules: Callable[[], list[dict]]
    #: A rule's identity: equal identities are one rule (duplicates, defaults).
    ident: Callable[[dict], tuple] = _rule_ident
    #: What the lens lists: "rows" / "flows" (the count column, ``M`` tails).
    noun: str = "rows"
    #: Where the rules are saved, as the help texts name it.
    config_key: str = "tui.files_noise_rules"
    #: Optional matches per rule: adds a count column headed :attr:`noun`.
    #: Called when the editor opens and after each change, never on resize.
    counts: CountRules | None = None
    #: A rule's pattern in the editor's pattern column.
    format_value: FormatValue = fit_path
    #: Used when the modal is given no ``apply`` of its own.
    apply: ApplyRules | None = None
    #: The ``M`` / hide-this chooser: title, help and a choice's value.
    mute_title: str = "Hide rows like this one"
    mute_help: str = ""
    mute_format: FormatValue = _files_choice_value


FILES_SPEC = RulesSpec(
    title="Files lens — hide & group rules",
    help=(
        "Applies at once and is saved in your config "
        "(tui.files_noise_rules). [b]hide[/b] drops matching rows "
        "(N in the lens shows everything raw), [b]group[/b] collapses "
        "them into one row per folder. Open-only rows are hidden by "
        "tui.monitor_event_visibility (noise = verbose, Settings). "
        "Rules kept for this [b]session[/b] (from M) are not saved."
    ),
    kinds=FILES_RULE_KINDS,
    actions=FILES_RULE_ACTIONS,
    kind_help=_KIND_HELP,
    default_rules=default_files_noise_rules,
    noun="rows",
    config_key="tui.files_noise_rules",
    format_value=fit_path,
    mute_title="Hide rows like this one",
    mute_help=(
        "For this session only, or always (saved in "
        "tui.files_noise_rules). Watched rows stay. R lists the rules "
        "and removes one."
    ),
    mute_format=_files_choice_value,
)

#: The Network lens's rule kinds and actions (step C may point these at
#: ``sandroid.tui.widgets.network_rules``).
NETWORK_RULE_KINDS: tuple[str, ...] = ("app", "host", "glob")
NETWORK_RULE_ACTIONS: tuple[str, ...] = ("hide", "show")

_NETWORK_KIND_HELP = {
    "app": "the exact app package, e.g. com.google.android.gms",
    "host": "the host or any subdomain, e.g. doubleclick.net",
    "glob": "fnmatch on host + path, e.g. *-pa.googleapis.com/*",
}


def network_rules_spec(
    *,
    default_rules: Callable[[], list[dict]],
    ident: Callable[[dict], tuple] = _rule_ident,
    counts: CountRules | None = None,
    apply: ApplyRules | None = None,
) -> RulesSpec:
    """The Network lens's spec: kinds ``app`` / ``host`` / ``glob``,
    actions ``hide`` / ``show`` (last match wins), saved as
    ``tui.network_noise_rules``, a "flows" count column when ``counts`` is
    given, hosts and globs cut plainly at the end.
    """
    return RulesSpec(
        title="Network lens — hide & show rules",
        help=(
            "Applies at once and is saved in your config "
            "(tui.network_noise_rules). [b]hide[/b] matches flows, "
            "[b]show[/b] makes an exception; the last matching rule wins. "
            "N hides or shows all rule matches at once. Always kept: the "
            "spotlight app's flows skip the default rules, flows with "
            "profile values and AI-highlighted flows are never hidden. "
            "Rules kept for this [b]session[/b] (from Z) are not saved."
        ),
        kinds=NETWORK_RULE_KINDS,
        actions=NETWORK_RULE_ACTIONS,
        kind_help=_NETWORK_KIND_HELP,
        default_rules=default_rules,
        ident=ident,
        noun="flows",
        config_key="tui.network_noise_rules",
        counts=counts,
        format_value=fit_plain,
        apply=apply,
        mute_title="Hide flows like this one",
        mute_help=(
            "For this session only, or always (saved in "
            "tui.network_noise_rules). Flows with profile values and "
            "AI-highlighted flows stay. R lists the rules and removes one."
        ),
        mute_format=fit_plain,
    )


class _RulesTable(DataTable):
    """The rule list: Space toggles, Delete / d removes, u undoes."""

    BINDINGS = [
        Binding("space", "toggle_rule", "On/off", show=False),
        Binding("delete", "remove_rule", "Remove", show=False),
        Binding("d", "remove_rule", "Remove", show=False),
        Binding("u", "undo_remove", "Undo", show=False),
    ]

    # Home/End move the cursor to the first/last rule (DataTable's own
    # scroll the table sideways in row mode).
    def action_scroll_home(self) -> None:
        self.action_scroll_top()

    def action_scroll_end(self) -> None:
        self.action_scroll_bottom()

    def action_undo_remove(self) -> None:
        screen = self.screen
        if isinstance(screen, NoiseRulesModal):
            screen.undo_remove()

    def action_toggle_rule(self) -> None:
        screen = self.screen
        if isinstance(screen, NoiseRulesModal):
            screen.toggle_rule(self.cursor_row)

    def action_remove_rule(self) -> None:
        screen = self.screen
        if isinstance(screen, NoiseRulesModal):
            screen.remove_rule(self.cursor_row)


class NoiseRulesModal(ForensicModal[None]):
    """See the module docstring."""

    DEFAULT_CSS = """
    NoiseRulesModal .modal-container {
        width: 96;
        max-width: 96%;
        height: 92%;
        max-height: 34;
        padding: 0 2;
    }
    NoiseRulesModal .modal-title {
        height: 1;
        margin-bottom: 0;
    }
    NoiseRulesModal #rules-help {
        color: $text-muted;
        margin-bottom: 1;
    }
    NoiseRulesModal #rules-table {
        height: 1fr;
        min-height: 3;
        overflow-x: hidden;
    }
    NoiseRulesModal #rules-add {
        height: auto;
    }
    NoiseRulesModal #rules-add Select {
        width: 14;
    }
    NoiseRulesModal #rules-pattern {
        width: 1fr;
        margin: 0 0;
    }
    NoiseRulesModal #rules-status {
        color: $text-muted;
        height: auto;
    }
    """

    AUTO_FOCUS = "#rules-table"

    def __init__(
        self,
        rules: list[dict],
        apply: ApplyRules | None = None,
        *,
        spec: RulesSpec | None = None,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self._spec = spec or FILES_SPEC
        apply = apply if apply is not None else self._spec.apply
        if apply is None:
            raise ValueError("NoiseRulesModal needs apply (or a spec with one)")
        self._rules: list[dict] = [dict(r) for r in rules]
        self._apply = apply
        self._default_idents = {self._spec.ident(r) for r in self._spec.default_rules()}
        #: Matches per rule (``spec.counts``), aligned with ``_rules``;
        #: refreshed on open and after each change, not in ``_fill``.
        self._counts: list[int | None] | None = None
        #: The last Delete: where the rule was, the rule, and whether it was
        #: turned off (a default) rather than removed (``u`` undoes either).
        self._removed: tuple[int, dict, bool] | None = None

    @property
    def spec(self) -> RulesSpec:
        return self._spec

    @property
    def rules(self) -> list[dict]:
        return [dict(r) for r in self._rules]

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-container"):
            spec = self._spec
            yield Label(spec.title, classes="modal-title")
            yield Static(spec.help, id="rules-help")
            table = _RulesTable(id="rules-table", cursor_type="row")
            table.add_column("on", width=2, key="on")
            table.add_column("kept", width=7, key="kept")
            table.add_column("action", width=6, key="action")
            table.add_column("kind", width=7, key="kind")
            table.add_column("pattern", width=self._PATTERN_MIN, key="pattern")
            if spec.counts is not None:
                table.add_column(spec.noun, width=self._count_width(), key="count")
            yield table
            with Horizontal(id="rules-add"):
                yield Select(
                    [(a, a) for a in spec.actions],
                    value=spec.actions[0],
                    allow_blank=False,
                    id="rules-action",
                )
                yield Select(
                    [(k, k) for k in spec.kinds],
                    value=spec.kinds[0],
                    allow_blank=False,
                    id="rules-kind",
                )
                yield Input(
                    placeholder=spec.kind_help.get(spec.kinds[0], ""),
                    id="rules-pattern",
                )
            yield Static("", id="rules-status")
            with Horizontal(classes="button-row"):
                yield Button("Add rule", id="rules-add-btn", classes="-primary")
                yield Button("Reset to defaults", id="rules-reset")
                yield Button("Close", id="rules-close")
            yield KeyHintFooter(
                hints={
                    "default": "[dim]Space on/off  Del remove  u undo  Tab to "
                    "the add row  Enter add  Esc close[/dim]"
                }
            )

    def on_mount(self) -> None:
        super().on_mount()
        self._recount()
        self._fill()
        self._mark_focused_button()

    def on_descendant_focus(self, _event) -> None:
        self._mark_focused_button()

    def on_descendant_blur(self, _event) -> None:
        self.call_after_refresh(self._mark_focused_button)

    def _mark_focused_button(self) -> None:
        """Make the focused button stand out (E2E: the theme painted all
        three alike, so Tab gave no visible cue). Inline styles: they beat
        every theme's ``Button`` rules.
        """
        for button in self.query(".button-row Button"):
            focused = button.has_focus
            button.styles.text_style = "bold reverse" if focused else "none"
            button.styles.opacity = 1.0 if focused else 0.75

    # -- table ---------------------------------------------------------------

    #: Cells of the columns before the pattern, DataTable's cell padding
    #: (1 each side) and the vertical scrollbar. The kind and action columns
    #: fit every kind / action of both specs (at most 7 / 6 cells).
    _FIXED_CELLS = (2 + 7 + 6 + 7) + 5 * 2 + 2
    _PATTERN_MIN = 30
    #: The count column holds at least 5 digits.
    _COUNT_MIN = 5

    def _count_width(self) -> int:
        return max(self._COUNT_MIN, len(self._spec.noun))

    def _fixed_cells(self) -> int:
        """:attr:`_FIXED_CELLS` plus the count column and its padding."""
        if self._spec.counts is None:
            return self._FIXED_CELLS
        return self._FIXED_CELLS + self._count_width() + 2

    def _pattern_width(self) -> int:
        table = self.query_one("#rules-table", DataTable)
        width = table.size.width or 0
        return max(self._PATTERN_MIN, width - self._fixed_cells())

    def on_resize(self, _event) -> None:
        self._fill()

    def _ident(self, rule: dict) -> tuple:
        return self._spec.ident(rule)

    def _kept(self, rule: dict) -> str:
        """``session`` (M, not saved), ``default`` (shipped) or ``saved``."""
        if rule.get("session"):
            return "session"
        return "default" if self._ident(rule) in self._default_idents else "saved"

    def _recount(self) -> None:
        """Ask ``spec.counts`` for the matches per rule (once per change:
        ``_fill`` also runs on every resize and only reads the result).
        """
        counts = self._spec.counts
        if counts is None:
            self._counts = None
            return
        try:
            result = list(counts(self.rules))
        except Exception:
            logger.debug("rule counts failed", exc_info=True)
            result = []
        if len(result) != len(self._rules):
            result = (result + [None] * len(self._rules))[: len(self._rules)]
        self._counts = result

    @property
    def counts(self) -> list[int | None] | None:
        """The count column's numbers (``None``: the spec has no counts)."""
        return None if self._counts is None else list(self._counts)

    def _fill(self, cursor: int | None = None) -> None:
        table = self.query_one("#rules-table", DataTable)
        keep = table.cursor_row if cursor is None else cursor
        width = self._pattern_width()
        column = table.columns.get("pattern")  # type: ignore[call-overload]
        if column is not None:
            column.width = width
        table.clear()
        pal = lens_palette()
        fmt = self._spec.format_value
        counts = self._counts
        for i, rule in enumerate(self._rules):
            on = rule.get("enabled", True)
            style = "" if on else pal.dim
            kept = self._kept(rule)
            # Its own short column: a long pattern can no longer hide the
            # "session" mark.
            kept_style = pal.accent if kept == "session" else pal.muted
            cells = [
                # The header says "on": ● on, ○ off (muted).
                Text("●" if on else "○", style=pal.ok if on else pal.muted),
                Text(kept, style=kept_style),
                Text(rule.get("action", ""), style=style or pal.accent),
                Text(rule.get("kind", ""), style=style),
                Text(fmt(str(rule.get("pattern", "")), width), style=style),
            ]
            if counts is not None:
                n = counts[i] if i < len(counts) else None
                shown = "" if n is None else str(n)
                count_style = style or (pal.muted if not n else "")
                cells.append(Text(shown, style=count_style, justify="right"))
            table.add_row(*cells, key=str(i))
        if self._rules:
            table.move_cursor(row=max(0, min(keep, len(self._rules) - 1)))

    def _commit(self, message: str, cursor: int | None = None) -> None:
        """Apply the rules (the lens saves them), recount, re-draw with the
        cursor on ``cursor`` and say ``message`` (or why it was not saved).
        """
        error = self._apply(self.rules)
        self._recount()
        self._fill(cursor)
        status = self.query_one("#rules-status", Static)
        if error:
            status.update(Text(f"Applied, but not saved: {error}", style="#fb7185"))
        else:
            status.update(Text(message, style="#8f9bb3"))

    def toggle_rule(self, index: int) -> None:
        if not 0 <= index < len(self._rules):
            return
        rule = self._rules[index]
        rule["enabled"] = not rule.get("enabled", True)
        state = "on" if rule["enabled"] else "off"
        self._commit(
            f"{rule['action']} {rule['kind']} {rule['pattern']} — {state}", index
        )

    def remove_rule(self, index: int) -> None:
        """Remove the rule at ``index`` (the highlighted row); ``u`` puts it
        back. A shipped default is turned off instead (Space turns it on).
        """
        if not 0 <= index < len(self._rules):
            return
        rule = self._rules[index]
        label = f"{rule['action']} {rule['kind']} {rule['pattern']}"
        if self._kept(rule) == "default":
            if rule.get("enabled", True):
                rule["enabled"] = False
                self._removed = (index, rule, True)
                self._commit(f"{label} — off (a default rule; u undoes)", index)
            return
        self._rules.pop(index)
        self._removed = (index, rule, False)
        self._commit(f"Removed {label} — u undoes", index)

    def undo_remove(self) -> None:
        """``u``: undo the last Delete -- put a removed rule back where it
        was, or turn a default it turned off on again (R1-B4).
        """
        if self._removed is None:
            return
        index, rule, turned_off = self._removed
        self._removed = None
        if turned_off:
            at = next((i for i, r in enumerate(self._rules) if r is rule), None)
            if at is not None and not rule.get("enabled", True):
                rule["enabled"] = True
                self._commit(
                    f"{rule['action']} {rule['kind']} {rule['pattern']} — on again",
                    at,
                )
            return
        if any(self._ident(r) == self._ident(rule) for r in self._rules):
            return
        index = min(index, len(self._rules))
        self._rules.insert(index, rule)
        self._commit(
            f"Restored {rule['action']} {rule['kind']} {rule['pattern']}", index
        )

    def add_rule(self, action: str, kind: str, pattern: str) -> bool:
        pattern = pattern.strip()
        status = self.query_one("#rules-status", Static)
        if not pattern:
            status.update(Text("Type a pattern first.", style="#facc15"))
            return False
        if action not in self._spec.actions or kind not in self._spec.kinds:
            return False
        rule = {"action": action, "kind": kind, "pattern": pattern, "enabled": True}
        if any(self._ident(r) == self._ident(rule) for r in self._rules):
            status.update(Text("That rule is already in the list.", style="#facc15"))
            return False
        self._rules.append(rule)
        self._commit(f"Added {action} {kind} {pattern}", len(self._rules) - 1)
        return True

    def reset_defaults(self) -> None:
        self._removed = None
        self._rules = [dict(r) for r in self._spec.default_rules()]
        self._commit("Default rules restored.", 0)

    # -- events --------------------------------------------------------------

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "rules-kind" and isinstance(event.value, str):
            self.query_one(
                "#rules-pattern", Input
            ).placeholder = self._spec.kind_help.get(event.value, "")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        button = event.button.id
        if button == "rules-add-btn":
            field = self.query_one("#rules-pattern", Input)
            action = self.query_one("#rules-action", Select).value
            kind = self.query_one("#rules-kind", Select).value
            if self.add_rule(str(action), str(kind), field.value):
                field.value = ""
        elif button == "rules-reset":
            self.reset_defaults()
        elif button == "rules-close":
            self._dismiss_with_refresh(None)


#: ``(label, shown value, hide rule, rows it would hide)`` (``FilesPanel``:
#: a path; the Network lens: a host, domain or app).
MuteChoice = tuple[str, str, dict, int]
#: ``apply(rule, always)`` (the Files lens's ``apply_mute``).
ApplyMute = Callable[[dict, bool], None]


class MuteRowModal(ForensicModal[None]):
    """``M`` in the Files lens: hide rows like the selected one (another
    lens passes its ``spec`` for the wording and the value format).
    """

    DEFAULT_CSS = """
    MuteRowModal .modal-container {
        width: 90;
        max-width: 96%;
        height: auto;
        padding: 0 2;
    }
    MuteRowModal .modal-title {
        height: 1;
        margin-bottom: 0;
    }
    MuteRowModal #mute-help {
        color: $text-muted;
        margin-bottom: 1;
    }
    MuteRowModal #mute-choices {
        height: auto;
    }
    """

    BINDINGS = [Binding("a", "always", "Hide always (saved)", show=False)]

    AUTO_FOCUS = "#mute-choices"

    def __init__(
        self,
        choices: list[MuteChoice],
        apply: ApplyMute,
        *,
        spec: RulesSpec | None = None,
        **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        self.choices = list(choices)
        self._apply = apply
        self._spec = spec or FILES_SPEC

    @property
    def spec(self) -> RulesSpec:
        return self._spec

    #: Cells around an option's text: the container's border and padding,
    #: the list's border and padding, and its scrollbar.
    _CHROME = 2 + 4 + 2 + 2 + 2

    @staticmethod
    def choice_text(
        choice: MuteChoice, width: int = 0, spec: RulesSpec | None = None
    ) -> Text:
        """One line per scope: ``label  value  hides N rows`` (``flows``
        for the Network spec). Files: the path is app-relative (like the
        lens rows) and, for ``width`` (0: no limit), shortened at ``/`` so
        the line fits; ``spec.mute_format`` decides for other lenses.
        """
        spec = spec or FILES_SPEC
        label, shown, _rule, count = choice
        pal = lens_palette()
        noun = spec.noun
        if count == 1 and noun.endswith("s"):
            noun = noun[:-1]
        tail = f"  hides {count} {noun}"
        room = max(12, width - 14 - len(tail)) if width else 0
        value = spec.mute_format(shown, room)
        text = Text(no_wrap=True, overflow="ellipsis")
        text.append(f"{label:<14}", style="bold")
        text.append(value)
        text.append(tail, style=pal.muted)
        return text

    def _line_width(self) -> int:
        """The cells an option's text has in the container (width 90, at
        most 96 % of the screen).
        """
        try:
            screen = self.app.size.width
        except Exception:
            screen = 0
        container = min(90, int((screen or 100) * 0.96))
        return max(30, container - self._CHROME)

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-container"):
            yield Label(self._spec.mute_title, classes="modal-title")
            yield Static(self._spec.mute_help, id="mute-help")
            width = self._line_width()
            yield OptionList(
                *(
                    Option(self.choice_text(c, width, self._spec), id=str(i))
                    for i, c in enumerate(self.choices)
                ),
                id="mute-choices",
            )
            with Horizontal(classes="button-row"):
                yield Button("This session", id="mute-session", classes="-primary")
                yield Button("Always", id="mute-always")
                yield Button("Cancel", id="mute-cancel")
            hint = (
                "[dim]Up/Down choose  Enter this session  a always (saved)  "
                "Esc cancel[/dim]"
            )
            # The focused list showed the generic "j/k=Navigate" hint.
            yield KeyHintFooter(hints={"default": hint, "list": hint})

    def on_mount(self) -> None:
        super().on_mount()
        choices = self.query_one("#mute-choices", OptionList)
        # One line per scope, all of them visible (+2: the list's border).
        choices.styles.max_height = max(1, len(self.choices)) + 2
        if self.choices:
            choices.highlighted = 0  # Enter acts on the first scope at once

    def _highlighted(self) -> int:
        index = self.query_one("#mute-choices", OptionList).highlighted
        return index if index is not None else 0

    def choose(self, index: int, always: bool = False) -> None:
        if not 0 <= index < len(self.choices):
            return
        rule = dict(self.choices[index][2])
        self._dismiss_with_refresh(None)
        self._apply(rule, always)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        self.choose(event.option_index)

    def action_always(self) -> None:
        self.choose(self._highlighted(), always=True)

    # j/k (SandroidModal's bindings) move through the scopes like Up/Down.
    def action_cursor_down(self) -> None:
        self.query_one("#mute-choices", OptionList).action_cursor_down()

    def action_cursor_up(self) -> None:
        self.query_one("#mute-choices", OptionList).action_cursor_up()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "mute-session":
            self.choose(self._highlighted())
        elif event.button.id == "mute-always":
            self.choose(self._highlighted(), always=True)
        else:
            self._dismiss_with_refresh(None)


__all__ = [
    "FILES_SPEC",
    "NETWORK_RULE_ACTIONS",
    "NETWORK_RULE_KINDS",
    "MuteRowModal",
    "NoiseRulesModal",
    "RulesSpec",
    "fit_path",
    "fit_plain",
    "network_rules_spec",
]

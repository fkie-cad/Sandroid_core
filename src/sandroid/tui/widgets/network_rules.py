"""Network lens flow rules: which flows count as noise.

A pure module (no Textual): the Network lens and the AI's row tools share
it. The rules are an ordered list; the LAST enabled rule that matches a
flow decides (``hide`` it, or ``show`` it again), so a rule later in the
list beats an earlier one, and the user's rules (saved or session-only),
which come after the shipped defaults, beat the defaults.

Kinds:

- ``app``: the flow's app string exactly (a shared UID's ``"a.b,c.d"``
  is one string).
- ``host``: the host or any subdomain of it (``google.com`` matches
  ``mtalk.google.com``).
- ``glob``: ``fnmatch`` on ``host/path``, the query left out. The part of
  the pattern before its first ``/`` must also match the host alone, so
  ``*-pa.googleapis.com/*`` never matches a path that merely contains that
  text; ``*/generate_204`` is any host, a path ending in ``/generate_204``.
  A pattern without ``/`` is a host glob (any path). Hosts compare
  lowercased; paths keep their case.

The defaults (``tui.network_noise_rules``) live in
:mod:`sandroid.config.schema`, next to the merge/overrides helpers.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from typing import TYPE_CHECKING

from sandroid.config.schema import (
    NETWORK_RULE_ACTIONS,
    NETWORK_RULE_KINDS,
    default_network_noise_rules,
    merge_network_noise_rules,
    network_noise_rules_overrides,
)

if TYPE_CHECKING:
    from collections.abc import Iterable

__all__ = [
    "CACHE_MAX",
    "DEFAULT_NETWORK_RULES",
    "NETWORK_RULE_ACTIONS",
    "NETWORK_RULE_KINDS",
    "NetworkRule",
    "NetworkRules",
    "default_rules",
    "normalise_flow",
]

#: The shipped default rules (dicts, in order).
DEFAULT_NETWORK_RULES: tuple[dict, ...] = tuple(default_network_noise_rules())

#: :meth:`NetworkRules.classify` clears its cache above this many entries.
CACHE_MAX = 20000


def normalise_flow(
    host: str | None, path: str | None, app: str | None
) -> tuple[str, str, str]:
    """A flow as the rules see it: ``(host, path, app)``.

    The host lowercased without a trailing dot; the path without its query
    and starting with ``/``; a missing app is ``""``.

    Args:
        host: The flow's host.
        path: The flow's path (with or without a query).
        app: The app the flow is attributed to.

    Returns:
        The normalised ``(host, path, app)``.
    """
    h = (host or "").lower().rstrip(".")
    p = (path or "").split("?", 1)[0]
    if not p.startswith("/"):
        p = "/" + p
    return h, p, app or ""


@dataclass
class NetworkRule:
    """One flow rule of the Network lens.

    Attributes:
        action: ``hide`` the flow, or ``show`` it (an exception to an
            earlier ``hide``).
        kind: ``app``, ``host`` or ``glob`` (see the module docstring).
        pattern: What the kind matches against.
        enabled: Off rules never match.
        session: A rule for this session only: never saved.
    """

    action: str
    kind: str
    pattern: str
    enabled: bool = True
    session: bool = False

    @classmethod
    def from_dict(cls, data: dict) -> NetworkRule | None:
        """A rule from its config form (``None`` if it is not a valid rule).

        Args:
            data: ``{action, kind, pattern, enabled, session}``.

        Returns:
            The rule, or ``None`` for an unknown action/kind or an empty
            pattern.
        """
        try:
            action = str(data.get("action", "hide"))
            kind = str(data.get("kind", ""))
            pattern = str(data.get("pattern", ""))
        except AttributeError:
            return None
        if (
            action not in NETWORK_RULE_ACTIONS
            or kind not in NETWORK_RULE_KINDS
            or not pattern.strip()
        ):
            return None
        return cls(
            action,
            kind,
            pattern,
            bool(data.get("enabled", True)),
            bool(data.get("session", False)),
        )

    def to_dict(self) -> dict:
        """The rule's config form (``session`` only when set)."""
        out = {
            "action": self.action,
            "kind": self.kind,
            "pattern": self.pattern,
            "enabled": self.enabled,
        }
        if self.session:
            out["session"] = True
        return out

    def ident(self) -> tuple:
        """The rule's identity in a list: ``(action, kind, pattern)``."""
        return (self.action, self.kind, self.pattern)

    def label(self) -> str:
        """``"<kind> <pattern>"``."""
        return f"{self.kind} {self.pattern}"

    def matches(self, host: str, path: str, app: str) -> bool:
        """Whether the rule matches a flow (``enabled`` is not checked).

        Args:
            host: The flow's host, as :func:`normalise_flow` returns it.
            path: The flow's path, as :func:`normalise_flow` returns it.
            app: The flow's app, as :func:`normalise_flow` returns it.

        Returns:
            True if the flow matches the pattern.
        """
        if self.kind == "app":
            return app == self.pattern
        if self.kind == "host":
            want = self.pattern.lower().rstrip(".")
            return host == want or host.endswith("." + want)
        if self.kind == "glob":
            host_pat, sep, path_pat = self.pattern.partition("/")
            host_pat = host_pat.lower()
            if not fnmatch.fnmatchcase(host, host_pat):
                return False
            if not sep:
                return True
            return fnmatch.fnmatchcase(host + path, f"{host_pat}/{path_pat}")
        return False


class NetworkRules:
    """The ordered rule list; :meth:`classify` answers per flow (cached).

    Attributes:
        rules: The rules in order (defaults first, then the user's).
    """

    def __init__(self, rules: Iterable[NetworkRule | dict] | None = None) -> None:
        """Parse ``rules`` (``None``: the shipped defaults).

        Args:
            rules: Rules or their config dicts; invalid entries are skipped.
        """
        parsed: list[NetworkRule] = []
        source = DEFAULT_NETWORK_RULES if rules is None else rules
        for rule in source:
            if isinstance(rule, dict):
                rule = NetworkRule.from_dict(rule)
            if isinstance(rule, NetworkRule):
                parsed.append(rule)
        self.rules: list[NetworkRule] = parsed
        self._defaults: frozenset[tuple] = frozenset(
            (r["action"], r["kind"], r["pattern"]) for r in DEFAULT_NETWORK_RULES
        )
        self._cache: dict[tuple, tuple[str, NetworkRule] | None] = {}

    @classmethod
    def from_config(cls) -> NetworkRules:
        """``tui.network_noise_rules`` of the live config (defaults on error)."""
        try:
            from sandroid.config import get_config

            return cls(merge_network_noise_rules(get_config().tui.network_noise_rules))
        except Exception:
            return cls()

    def to_list(self) -> list[dict]:
        """Every rule's config form, in order (session rules included)."""
        return [rule.to_dict() for rule in self.rules]

    def saved_list(self) -> list[dict]:
        """What to save in the config: the user's changes to the defaults
        (own rules, defaults turned off or removed); session rules left out.
        """
        return network_noise_rules_overrides(
            [rule.to_dict() for rule in self.rules if not rule.session]
        )

    def is_default(self, rule: NetworkRule) -> bool:
        """Whether ``rule`` is one of the shipped defaults (not session-only)."""
        return not rule.session and rule.ident() in self._defaults

    def invalidate(self) -> None:
        """Forget cached answers (call after changing :attr:`rules`)."""
        self._cache.clear()

    def classify(
        self,
        host: str | None,
        path: str | None,
        app: str | None,
        *,
        skip_defaults: bool = False,
    ) -> tuple[str, NetworkRule] | None:
        """The rule that decides a flow: the last enabled matching one.

        Args:
            host: The flow's host.
            path: The flow's path (the query is ignored).
            app: The app the flow is attributed to.
            skip_defaults: Only the user's rules (saved or session) count,
                e.g. for the spotlight app's flows, which the defaults never
                hide.

        Returns:
            ``("hide", rule)`` / ``("show", rule)``, or ``None`` when no
            rule matches.
        """
        h, p, a = normalise_flow(host, path, app)
        key = (h, p, a, skip_defaults)
        if key in self._cache:
            return self._cache[key]
        result = None
        for rule in reversed(self.rules):
            if not rule.enabled or (skip_defaults and self.is_default(rule)):
                continue
            if rule.matches(h, p, a):
                result = (rule.action, rule)
                break
        if len(self._cache) > CACHE_MAX:
            self._cache.clear()
        self._cache[key] = result
        return result

    def hides(
        self,
        host: str | None,
        path: str | None,
        app: str | None,
        *,
        skip_defaults: bool = False,
    ) -> bool:
        """Whether the deciding rule (see :meth:`classify`) hides the flow."""
        hit = self.classify(host, path, app, skip_defaults=skip_defaults)
        return hit is not None and hit[0] == "hide"


_DEFAULT_RULES: NetworkRules | None = None


def default_rules() -> NetworkRules:
    """The shared rule set of the shipped defaults (do not modify it)."""
    global _DEFAULT_RULES
    if _DEFAULT_RULES is None:
        _DEFAULT_RULES = NetworkRules()
    return _DEFAULT_RULES

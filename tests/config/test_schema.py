"""Unit tests for config/schema.py's TUIConfig -- the monitor_event_visibility
field/validator (per-category Monitor visibility, configurable in Settings)
added alongside monitor_max_lines, the monitor_backend validator, and the
legacy ``fsmon_*`` -> ``monitor_*`` back-fill.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sandroid.config.schema import AnalysisConfig, TUIConfig


class TestMonitorEventVisibility:
    def test_default_value(self):
        config = TUIConfig()

        assert config.monitor_event_visibility == {
            "create": "always",
            "modify": "always",
            "delete": "always",
            "rename": "always",
            "attrs": "always",
            "noise": "verbose",
        }

    def test_invalid_mode_raises_validation_error(self):
        with pytest.raises(ValidationError):
            TUIConfig(monitor_event_visibility={"create": "bogus"})

    def test_valid_partial_override_round_trips(self):
        config = TUIConfig(monitor_event_visibility={"noise": "never"})

        assert config.monitor_event_visibility == {"noise": "never"}


class TestMonitorBackend:
    def test_default_value(self):
        assert TUIConfig().monitor_backend == "kprobe"

    def test_invalid_backend_raises_validation_error(self):
        with pytest.raises(ValidationError):
            TUIConfig(monitor_backend="bogus")

    @pytest.mark.parametrize("backend", ["fsmon", "kprobe"])
    def test_valid_backends_round_trip(self, backend):
        assert TUIConfig(monitor_backend=backend).monitor_backend == backend

    def test_legacy_auto_migrates_to_kprobe(self):
        """A config carrying the dropped ``"auto"`` value normalizes in-memory
        to ``"kprobe"``, while an unknown value still raises.
        """
        assert TUIConfig(monitor_backend="auto").monitor_backend == "kprobe"
        with pytest.raises(ValidationError):
            TUIConfig(monitor_backend="bogus")


class TestAnalysisCaptureKeys:
    """The automated-analysis-run toggles were renamed ``monitor_*`` ->
    ``capture_*``; new-name construction works with the documented defaults and
    a config dict carrying the legacy ``monitor_*`` keys back-fills them.
    """

    def test_new_name_defaults(self):
        config = AnalysisConfig()

        assert config.capture_processes is True
        assert config.capture_sockets is False
        assert config.capture_network is False

    def test_new_name_construction_round_trips(self):
        config = AnalysisConfig(
            capture_processes=False,
            capture_sockets=True,
            capture_network=True,
        )

        assert config.capture_processes is False
        assert config.capture_sockets is True
        assert config.capture_network is True

    def test_legacy_monitor_keys_backfill(self):
        config = AnalysisConfig(
            monitor_processes=False,
            monitor_sockets=True,
            monitor_network=True,
        )

        assert config.capture_processes is False
        assert config.capture_sockets is True
        assert config.capture_network is True

    def test_new_key_wins_when_both_present(self):
        config = AnalysisConfig(
            monitor_network=True,
            capture_network=False,
        )

        assert config.capture_network is False


class TestLegacyMonitorKeyBackfill:
    """Existing configs still carrying the old ``fsmon_*`` keys must have those
    values copied onto the new ``monitor_*`` fields (sub-models default to
    ``extra="ignore"``, so without the back-fill they would be silently lost).
    """

    def test_all_three_legacy_keys_backfill(self):
        config = TUIConfig(
            fsmon_buffer_interval=0.42,
            fsmon_max_lines=1234,
            fsmon_event_visibility={"noise": "never"},
        )

        assert config.monitor_buffer_interval == 0.42
        assert config.monitor_max_lines == 1234
        assert config.monitor_event_visibility == {"noise": "never"}

    def test_new_key_wins_when_both_present(self):
        config = TUIConfig(
            fsmon_max_lines=1234,
            monitor_max_lines=777,
        )

        assert config.monitor_max_lines == 777


class TestFilesNoiseRulesMigration:
    """Android's /data folders moved from "hide" to "group" (one collapsed
    row per folder). A stored config is migrated rule by rule.
    """

    MISC_HIDE = {"action": "hide", "kind": "prefix", "pattern": "/data/misc/"}
    MISC_GROUP = {"action": "group", "kind": "prefix", "pattern": "/data/misc/"}

    @staticmethod
    def _state(rules, rule):
        ident = (rule["action"], rule["kind"], rule["pattern"])
        found = [r for r in rules if (r["action"], r["kind"], r["pattern"]) == ident]
        return found[0]["enabled"] if found else None

    def test_the_defaults_group_android_folders_and_hide_os_paths(self):
        from sandroid.config.schema import FILES_OS_PREFIXES, default_files_noise_rules

        rules = default_files_noise_rules()
        assert self._state(rules, self.MISC_GROUP) is True
        assert self._state(rules, self.MISC_HIDE) is None
        assert self._state(
            rules, {"action": "hide", "kind": "prefix", "pattern": "/proc/"}
        )
        # The union stays exported (the Files lens imports it).
        assert "/data/misc/" in FILES_OS_PREFIXES
        assert "/proc/" in FILES_OS_PREFIXES

    def test_never_edited_gets_the_new_default(self):
        from sandroid.config.schema import (
            default_files_noise_rules,
            merge_files_noise_rules,
        )

        assert merge_files_noise_rules([]) == default_files_noise_rules()
        assert merge_files_noise_rules(None) == default_files_noise_rules()

    def test_an_old_full_list_with_the_hide_rule_on_gets_the_new_default(self):
        from sandroid.config.schema import (
            default_files_noise_rules,
            merge_files_noise_rules,
        )

        old = [{**self.MISC_HIDE, "enabled": True}]
        merged = merge_files_noise_rules(old)
        assert merged == default_files_noise_rules()
        assert self._state(merged, self.MISC_HIDE) is None

    def test_a_hide_rule_turned_off_turns_the_group_rule_off(self):
        """The user wanted to see those files one by one: still so."""
        from sandroid.config.schema import (
            files_noise_rules_overrides,
            merge_files_noise_rules,
        )

        merged = merge_files_noise_rules([{**self.MISC_HIDE, "enabled": False}])
        assert self._state(merged, self.MISC_GROUP) is False
        assert self._state(merged, self.MISC_HIDE) is None
        other = {"action": "group", "kind": "prefix", "pattern": "/data/app/"}
        assert self._state(merged, other) is True
        # Saved again, it is stored in the new form.
        assert files_noise_rules_overrides(merged) == [
            {**self.MISC_GROUP, "enabled": False}
        ]

    def test_the_users_own_rules_stay_theirs(self):
        from sandroid.config.schema import merge_files_noise_rules

        mine = {"action": "hide", "kind": "prefix", "pattern": "/data/misc/keys/"}
        own_group = {**self.MISC_GROUP, "enabled": True}
        merged = merge_files_noise_rules(
            [{**self.MISC_HIDE, "enabled": False}, own_group, {**mine, "enabled": True}]
        )
        # An explicit rule about the new default wins over the migration.
        assert self._state(merged, self.MISC_GROUP) is True
        assert merged[-1] == {**mine, "enabled": True}

    def test_a_list_saved_in_the_new_form_is_never_migrated_again(self):
        """The user turned the group rule off and added the hide rule with
        R: saved with the version marker, the hide rule stays.
        """
        from sandroid.config.schema import (
            FILES_RULES_VERSION,
            merge_files_noise_rules,
        )

        stored = [
            {**self.MISC_GROUP, "enabled": False},
            {**self.MISC_HIDE, "enabled": True},
        ]
        merged = merge_files_noise_rules(stored, FILES_RULES_VERSION)
        assert self._state(merged, self.MISC_GROUP) is False
        assert self._state(merged, self.MISC_HIDE) is True
        # Without the marker (an older release saved it): migrated.
        assert self._state(merge_files_noise_rules(stored), self.MISC_HIDE) is None
        assert TUIConfig().files_noise_rules_version is None

    def test_the_setting_for_only_files_defaults_on(self):
        assert TUIConfig().monitor_files_only is True
        assert TUIConfig(monitor_files_only=False).monitor_files_only is False


class TestNetworkNoiseRules:
    """``tui.network_noise_rules``: stored as changes to the defaults."""

    MTALK = {"action": "hide", "kind": "host", "pattern": "mtalk.google.com"}
    MINE = {"action": "hide", "kind": "glob", "pattern": "*.tracker.io/*"}

    @staticmethod
    def _state(rules, rule):
        ident = (rule["action"], rule["kind"], rule["pattern"])
        found = [r for r in rules if (r["action"], r["kind"], r["pattern"]) == ident]
        return found[0]["enabled"] if found else None

    def test_defaults(self):
        from sandroid.config.schema import (
            default_network_noise_rules,
            merge_network_noise_rules,
            network_noise_rules_overrides,
        )

        defaults = default_network_noise_rules()
        assert merge_network_noise_rules(None) == defaults
        assert merge_network_noise_rules([]) == defaults
        assert TUIConfig().network_noise_rules == defaults
        assert TUIConfig().network_hide_noise is False
        assert network_noise_rules_overrides(defaults) == []
        assert self._state(defaults, self.MTALK) is True
        # The Firebase exception comes after the "-pa" glob, the apps last.
        idents = [(r["action"], r["pattern"]) for r in defaults]
        assert idents.index(("show", "firebaselogging-pa.googleapis.com")) == (
            idents.index(("hide", "*-pa.googleapis.com/*")) + 1
        )
        assert defaults[-1]["kind"] == "app"

    def test_an_own_rule_round_trips_after_the_defaults(self):
        from sandroid.config.schema import (
            default_network_noise_rules,
            merge_network_noise_rules,
            network_noise_rules_overrides,
        )

        merged = merge_network_noise_rules([{**self.MINE, "enabled": True}])
        assert merged[-1] == {**self.MINE, "enabled": True}
        assert len(merged) == len(default_network_noise_rules()) + 1
        saved = network_noise_rules_overrides(merged)
        assert saved == [{**self.MINE, "enabled": True}]
        assert merge_network_noise_rules(saved) == merged
        # Through the config model too.
        stored = TUIConfig(network_noise_rules=saved).network_noise_rules
        assert merge_network_noise_rules(stored) == merged

    def test_a_default_turned_off_stays_off(self):
        from sandroid.config.schema import (
            merge_network_noise_rules,
            network_noise_rules_overrides,
        )

        merged = merge_network_noise_rules([{**self.MTALK, "enabled": False}])
        assert self._state(merged, self.MTALK) is False
        saved = network_noise_rules_overrides(merged)
        assert saved == [{**self.MTALK, "enabled": False}]
        assert merge_network_noise_rules(saved) == merged

    def test_a_default_removed_comes_back_off(self):
        from sandroid.config.schema import (
            default_network_noise_rules,
            merge_network_noise_rules,
            network_noise_rules_overrides,
        )

        rules = [
            r
            for r in default_network_noise_rules()
            if r != {**self.MTALK, "enabled": True}
        ]
        saved = network_noise_rules_overrides(rules)
        assert saved == [{**self.MTALK, "enabled": False}]
        assert self._state(merge_network_noise_rules(saved), self.MTALK) is False

    @pytest.mark.parametrize(
        "rule",
        [
            {"action": "keep", "kind": "host", "pattern": "a.com"},
            {"action": "group", "kind": "host", "pattern": "a.com"},
            {"action": "hide", "kind": "prefix", "pattern": "/x"},
            {"action": "hide", "kind": "host", "pattern": ""},
            {"action": "hide", "kind": "host", "pattern": "   "},
            {"action": "hide", "kind": "host"},
            "host a.com",
        ],
    )
    def test_invalid_rules_are_rejected(self, rule):
        with pytest.raises(ValidationError):
            TUIConfig(network_noise_rules=[rule])

    def test_valid_rules_are_cleaned(self):
        config = TUIConfig(
            network_noise_rules=[
                {"kind": "app", "pattern": "com.a", "session": True, "x": 1},
                {"action": "show", "kind": "glob", "pattern": "*/x", "enabled": 0},
            ]
        )
        assert config.network_noise_rules == [
            {"action": "hide", "kind": "app", "pattern": "com.a", "enabled": True},
            {"action": "show", "kind": "glob", "pattern": "*/x", "enabled": False},
        ]

    def test_files_rules_keep_their_kinds(self):
        """The shared validator keeps each list's own kinds and actions."""
        with pytest.raises(ValidationError, match="files_noise_rules kind"):
            TUIConfig(files_noise_rules=[{"kind": "host", "pattern": "a.com"}])
        with pytest.raises(ValidationError, match="network_noise_rules action"):
            TUIConfig(
                network_noise_rules=[
                    {"action": "group", "kind": "host", "pattern": "a"}
                ]
            )

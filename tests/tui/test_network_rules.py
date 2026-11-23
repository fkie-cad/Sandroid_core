"""Network lens flow rules (``network_rules``): the model and parity.

The shipped defaults must decide exactly like the hard-coded ``is_noise``
they replaced: :func:`_old_is_noise` below is that function, copied
verbatim (constants included) as the oracle of a table test.
"""

from __future__ import annotations

import itertools

import pytest

from sandroid.config.schema import (
    default_network_noise_rules,
    merge_network_noise_rules,
)
from sandroid.tui.widgets import network_rules as nr
from sandroid.tui.widgets.network_panel import is_noise
from sandroid.tui.widgets.network_rules import (
    NetworkRule,
    NetworkRules,
    default_rules,
    normalise_flow,
)

PKG = "de.fittrack.pro"
GMS = "com.google.android.gms"

# --------------------------------------------------------------------------
# the oracle: is_noise as it was before the rules (copied verbatim)
# --------------------------------------------------------------------------

_NOISE_SUFFIXES: tuple[str, ...] = (
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "play.googleapis.com",
    "play-fe.googleapis.com",
    "android.clients.google.com",
    "android.googleapis.com",
    "android.apis.google.com",
    "mtalk.google.com",
    "gvt1.com",
    "gvt2.com",
    "gvt3.com",
    "time.android.com",
    "ota.googlezip.net",
    "update.googleapis.com",
    "digitalassetlinks.googleapis.com",
    "instantmessaging-pa.googleapis.com",
    "people-pa.googleapis.com",
    "semanticlocation-pa.googleapis.com",
    "cryptauthenrollment.googleapis.com",
    "cryptauthdevicesync.googleapis.com",
    "mobilenetworkscoring-pa.googleapis.com",
    "growth-pa.googleapis.com",
    "notifications-pa.googleapis.com",
    "youtubei.googleapis.com",
    "lamssettings-pa.googleapis.com",
    "play-lh.googleusercontent.com",
    "android-safebrowsing.google.com",
    "safebrowsing.googleapis.com",
    "remoteprovisioning.googleapis.com",
    "dl.google.com",
    "mitm.it",
)
_PA_SUFFIX = "-pa.googleapis.com"
_PA_NOT_NOISE = ("firebaselogging-pa.googleapis.com",)
_NOISE_GOOGLEAPIS_PATHS = (
    "/experimentsandconfigs/",
    "/androidantiabuse/",
    "/androidcheck/",
    "/checkin",
    "/playatoms/",
)
_NOISE_HOST_PREFIXES = ("clients1.", "clients2.", "clients3.", "clients4.")
_NOISE_APPS = frozenset(
    {"com.google.android.gms", "com.android.vending", "com.google.android.gsf"}
)
_NOISE_PATHS = ("/generate_204", "/gen_204")


def _host_matches(host: str, suffix: str) -> bool:
    return host == suffix or host.endswith("." + suffix)


def _old_is_noise(host: str, path: str, app: str, focus_app: str | None = None) -> bool:
    if focus_app and app == focus_app:
        return False
    if app in _NOISE_APPS:
        return True
    h = (host or "").lower().rstrip(".")
    if any(_host_matches(h, s) for s in _NOISE_SUFFIXES):
        return True
    if h.endswith(_PA_SUFFIX) and not any(_host_matches(h, s) for s in _PA_NOT_NOISE):
        return True
    if h.startswith(_NOISE_HOST_PREFIXES) and h.endswith(".google.com"):
        return True
    p = (path or "").split("?", 1)[0]
    if h == "www.googleapis.com" and p.startswith(_NOISE_GOOGLEAPIS_PATHS):
        return True
    return p.endswith(_NOISE_PATHS)


# --------------------------------------------------------------------------
# parity: the default rules decide like the oracle
# --------------------------------------------------------------------------

#: Hand-picked cases: (host, path, app, focus_app, noise).
PARITY_CASES: list[tuple[str, str, str, str | None, bool]] = [
    ("clients5.google.com", "/x", "", None, False),
    ("clients1.google.com", "/x", "", None, True),
    ("clients1.a.google.com", "/x", "", None, True),
    ("clients3.l.google.com", "/", "", None, True),
    ("clients4.a.b.google.com", "/x", "", None, True),
    ("clients1.xgoogle.com", "/x", "", None, False),
    ("clients1.com", "/x", "", None, False),
    ("www.googleapis.com", "/checkin", "", None, True),
    ("www.googleapis.com", "/checkinx", "", None, True),
    ("www.googleapis.com", "/androidcheck/v1/attestations/adAttest", "", None, True),
    ("www.googleapis.com", "/androidcheck", "", None, False),
    ("www.googleapis.com", "/youtube/v3/videos", "", None, False),
    ("sub.www.googleapis.com", "/checkin", "", None, False),
    ("firebaselogging-pa.googleapis.com", "/v1/log", "", None, False),
    ("x.firebaselogging-pa.googleapis.com", "/v1/log", "", None, False),
    ("firebaselogging-pa.googleapis.com", "/v1/log", GMS, None, True),
    ("firebaselogging-pa.googleapis.com", "/generate_204", "", None, True),
    ("firebaselogging-pa.googleapis.com", "/v1/log", GMS, GMS, False),
    ("play.googleapis.com", "/log", GMS, GMS, False),
    ("play.googleapis.com", "/log", PKG, PKG, False),
    ("play.googleapis.com", "/log", PKG, None, True),
    ("example.org", "/x", GMS, None, True),
    ("example.org", "/x", GMS + ",com.x", None, False),
    ("geller-pa.googleapis.com", "", "", None, True),
    ("geller-pa.googleapis.com", "/v1?x=1", "", None, True),
    ("a.com", "/x-pa.googleapis.com/y", "", None, False),
    ("a.com", "/clients1.x.google.com/y", "", None, False),
    ("www.google.com", "/gen_204?x=1", "", None, True),
    ("www.google.com", "/x?next=/gen_204", "", None, False),
    ("www.google.com", "/a/b/generate_204", "", None, True),
    ("www.google.com", "/generate_2045", "", None, False),
    ("www.google.com", "/Generate_204", "", None, False),
    ("CONNECTIVITYCHECK.GSTATIC.COM", "/generate_204", "", None, True),
    ("Play.GoogleAPIs.com.", "/x", "", None, True),
    ("mtalk.google.com.", "", "", None, True),
    ("GELLER-PA.googleapis.com", "/v1", "", None, True),
    ("WWW.googleapis.com", "/checkin", "", None, True),
    ("www.googleapis.com", "/CHECKIN", "", None, False),
    ("notplay.googleapis.com", "/x", "", None, False),
    ("play.googleapis.com.evil.com", "/x", "", None, False),
    ("mitm.it", "/", "", None, True),
    ("api.fittrack.de", "/v2/profile", PKG, None, False),
    ("", "", "", None, False),
]


@pytest.mark.parametrize(("host", "path", "app", "focus", "noise"), PARITY_CASES)
def test_parity_hand_picked(host, path, app, focus, noise):
    assert _old_is_noise(host, path, app, focus) is noise  # the table is right
    assert is_noise(host, path, app, focus) is noise


def test_parity_cross_product():
    """Every combination of tricky hosts, paths and apps: same answer."""
    hosts = [
        *_NOISE_SUFFIXES,
        *(f"a.{h}" for h in _NOISE_SUFFIXES),
        *(f"x{h}" for h in _NOISE_SUFFIXES),
        *(f"{h}.evil.com" for h in _NOISE_SUFFIXES),
        "geller-pa.googleapis.com",
        "-pa.googleapis.com",
        "pa.googleapis.com",
        "x-pa.googleapis.com.evil.com",
        "firebaselogging-pa.googleapis.com",
        "a.firebaselogging-pa.googleapis.com",
        "xfirebaselogging-pa.googleapis.com",
        "clients1.google.com",
        "clients2.a.google.com",
        "clients4.a.b.google.com",
        "clients5.google.com",
        "clients.google.com",
        "clients1.google.com.evil.com",
        "www.googleapis.com",
        "WWW.GOOGLEAPIS.COM.",
        "googleapis.com",
        "www.google.com",
        "api.fittrack.de",
        "",
    ]
    paths = [
        "",
        "/",
        "/x",
        "/generate_204",
        "/a/gen_204",
        "/gen_204?x=1",
        "/x?y=/generate_204",
        "/Generate_204",
        "/checkin",
        "/checkinx",
        "/androidcheck/",
        "/androidcheck",
        "/experimentsandconfigs/v1",
        "/androidantiabuse/v1",
        "/playatoms/a",
        "/x-pa.googleapis.com/y",
        "/a.firebaselogging-pa.googleapis.com",
    ]
    apps = ["", GMS, "com.android.vending", "com.google.android.gsf", PKG, "a,b"]
    focuses = [None, PKG, GMS]
    mismatches = [
        case
        for case in itertools.product(hosts, paths, apps, focuses)
        if is_noise(*case) != _old_is_noise(*case)
    ]
    assert mismatches == []


# --------------------------------------------------------------------------
# the model
# --------------------------------------------------------------------------


def _rules(*specs: tuple[str, str, str]) -> NetworkRules:
    return NetworkRules([NetworkRule(a, k, p) for a, k, p in specs])


def test_normalise_flow():
    assert normalise_flow("A.Example.COM.", "/X/y?q=1", None) == (
        "a.example.com",
        "/X/y",
        "",
    )
    assert normalise_flow(None, "", "pkg") == ("", "/", "pkg")


def test_kind_app_is_exact():
    rules = _rules(("hide", "app", "com.a"))
    assert rules.hides("h.com", "/", "com.a")
    assert not rules.hides("h.com", "/", "com.ab")
    assert not rules.hides("h.com", "/", "com.a,com.b")  # shared UID string
    assert not rules.hides("h.com", "/", "COM.A")
    assert not rules.hides("h.com", "/", "")


def test_kind_host_matches_host_and_subdomains():
    rules = _rules(("hide", "host", "Tracker.COM."))
    assert rules.hides("tracker.com", "/", "")
    assert rules.hides("a.b.TRACKER.com.", "/x", "")
    assert not rules.hides("xtracker.com", "/", "")
    assert not rules.hides("tracker.com.evil.org", "/", "")


def test_kind_glob():
    rules = _rules(("hide", "glob", "*.ads.example/v1/*"))
    assert rules.hides("x.ads.example", "/v1/track?id=1", "")
    assert not rules.hides("x.ads.example", "/v2/track", "")
    # The host part matches the host alone: a path with that text is not it.
    assert not rules.hides("a.com", "/x.ads.example/v1/y", "")
    # Without "/": a host glob, any path.
    host_only = _rules(("hide", "glob", "*.doubleclick.net"))
    assert host_only.hides("ad.DoubleClick.net", "/any/thing", "")
    assert host_only.hides("ad.doubleclick.net", "", "")
    assert not host_only.hides("doubleclick.net.evil", "/", "")
    # Paths keep their case; the query never takes part.
    path = _rules(("hide", "glob", "*/Track"))
    assert path.hides("h.com", "/a/Track?x=1", "")
    assert not path.hides("h.com", "/a/track", "")
    assert not path.hides("h.com", "/a?next=/Track", "")


def test_last_match_wins_and_show_beats_an_earlier_hide():
    rules = _rules(("hide", "host", "a.com"), ("show", "host", "x.a.com"))
    assert rules.hides("y.a.com", "/", "")
    assert not rules.hides("x.a.com", "/", "")
    assert rules.classify("x.a.com", "/", "")[0] == "show"
    assert rules.classify("other.org", "/", "") is None
    # The other order: the later hide wins over the show.
    flipped = _rules(("show", "host", "x.a.com"), ("hide", "host", "a.com"))
    assert flipped.hides("x.a.com", "/", "")
    hit = flipped.classify("x.a.com", "/", "")
    assert hit is not None
    assert hit[1].pattern == "a.com"


def test_disabled_rules_never_match():
    rules = NetworkRules(
        [NetworkRule("hide", "host", "a.com"), NetworkRule("show", "host", "a.com")]
    )
    rules.rules[1].enabled = False
    rules.invalidate()
    assert rules.hides("a.com", "/", "")


def test_user_rules_after_the_defaults_beat_them():
    mine = [
        {"action": "show", "kind": "host", "pattern": "play.googleapis.com"},
        {
            "action": "hide",
            "kind": "host",
            "pattern": "firebaselogging-pa.googleapis.com",
        },
        {"action": "hide", "kind": "glob", "pattern": "api.fittrack.de/v2/ads*"},
    ]
    rules = NetworkRules(merge_network_noise_rules(mine))
    assert not rules.hides("play.googleapis.com", "/log", "")
    assert rules.hides("firebaselogging-pa.googleapis.com", "/v1/log", "")
    assert rules.hides("api.fittrack.de", "/v2/ads/x", PKG)
    assert not rules.hides("api.fittrack.de", "/v2/profile", PKG)
    # Untouched defaults still apply.
    assert rules.hides("mtalk.google.com", "/", "")


def test_skip_defaults_leaves_only_the_users_rules():
    """The spotlight app: user rules apply, the defaults do not."""
    session = NetworkRule("hide", "host", "tracker.io", session=True)
    rules = NetworkRules([*default_network_noise_rules(), session])
    assert rules.hides("play.googleapis.com", "/", PKG)
    assert not rules.hides("play.googleapis.com", "/", PKG, skip_defaults=True)
    assert rules.hides("tracker.io", "/", PKG, skip_defaults=True)
    assert rules.is_default(rules.rules[0])
    assert not rules.is_default(session)


def test_the_cache_is_keyed_on_the_normalised_flow_and_bounded(monkeypatch):
    rules = NetworkRules()
    rules.classify("Play.googleapis.com", "/x?a=1", GMS)
    rules.classify("play.googleapis.com.", "/x?b=2", GMS)
    assert len(rules._cache) == 1
    monkeypatch.setattr(nr, "CACHE_MAX", 50)
    for i in range(500):
        rules.classify(f"h{i}.example", "/", "")
        assert len(rules._cache) <= 51
    rules.invalidate()
    assert rules._cache == {}


def test_from_dict_rejects_invalid_rules():
    assert NetworkRule.from_dict({"kind": "host", "pattern": "a.com"}) == NetworkRule(
        "hide", "host", "a.com"
    )
    assert (
        NetworkRule.from_dict({"action": "keep", "kind": "host", "pattern": "a"})
        is None
    )
    assert (
        NetworkRule.from_dict({"action": "hide", "kind": "path", "pattern": "a"})
        is None
    )
    assert (
        NetworkRule.from_dict({"action": "hide", "kind": "host", "pattern": " "})
        is None
    )
    assert NetworkRule.from_dict("nope") is None  # type: ignore[arg-type]
    rules = NetworkRules(
        [{"kind": "bad", "pattern": "x"}, {"kind": "app", "pattern": "a"}]
    )
    assert [r.label() for r in rules.rules] == ["app a"]


def test_saved_list_keeps_changes_and_drops_session_rules():
    rules = NetworkRules()
    rules.rules[0].enabled = False
    mine = NetworkRule("hide", "host", "tracker.io")
    rules.rules.append(mine)
    rules.rules.append(NetworkRule("hide", "host", "session.io", session=True))
    first = rules.rules[0]
    assert rules.saved_list() == [
        {**first.to_dict()},
        mine.to_dict(),
    ]
    assert NetworkRule("hide", "app", "a", session=True).to_dict()["session"] is True
    assert "session" not in mine.to_dict()


def test_from_config_reads_the_saved_rules(monkeypatch):
    import sandroid.config as config_mod
    from sandroid.config.schema import TUIConfig

    class _Cfg:
        tui = TUIConfig(
            network_noise_rules=[{"action": "show", "kind": "app", "pattern": GMS}]
        )

    monkeypatch.setattr(config_mod, "get_config", lambda: _Cfg())
    rules = NetworkRules.from_config()
    assert not rules.hides("example.org", "/", GMS)
    assert rules.hides("mtalk.google.com", "/", "")

    def _boom():
        raise RuntimeError

    monkeypatch.setattr(config_mod, "get_config", _boom)
    assert NetworkRules.from_config().to_list() == default_network_noise_rules()


def test_default_rules_is_shared_and_the_shipped_defaults():
    assert default_rules() is default_rules()
    assert default_rules().to_list() == default_network_noise_rules()

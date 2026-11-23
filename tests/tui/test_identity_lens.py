"""Identity lens (lens 6) and the header privacy indicator.

The identity and privacy scan services are fakes (the getters are patched);
the profile itself is a real generated one, so the lens's library calls,
``describe`` and ``validate`` run for real. No device is touched.
"""

from __future__ import annotations

import threading
import time
from types import SimpleNamespace

import pytest
from pilot_helpers import boot, settle, until
from textual.widgets.data_table import ColumnKey

from sandroid.services import identity as identity_mod
from sandroid.services import privacy_scan as privacy_mod
from sandroid.services.identity import (
    IdentityPlan,
    IdentityService,
    Step,
    generate_profile,
)
from sandroid.services.privacy_scan import HitRecord, PrivacySummary
from sandroid.tui.widgets import identity_lens as il
from sandroid.tui.widgets.identity_lens import (
    IdentityLens,
    ValueEditModal,
    describe_transform,
    part_words,
    row_id_for_marker,
)

SIZE = (160, 45)
SERIAL = "emulator-5580"
PKG = "de.fittrack.pro"
FP = "fp-1"
GLYPHS = "■▲◆●✓✗⚑⌁"


# --------------------------------------------------------------------------
# fakes
# --------------------------------------------------------------------------


class FakeIdentity:
    """The identity service surface the lens and the app use."""

    def __init__(self) -> None:
        self.profile = generate_profile("de", profile_id="mara-de")
        self.profile.revision = 3
        self.cfg = SimpleNamespace(profile="mara-de", mode="profile", restart="ask")
        self.real = IdentityService()
        self.listeners: list = []
        self.saves = 0
        self.regenerated: list[str] = []
        self.applied: list[tuple] = []
        self.verified: list[str] = []
        self.disruptive = False
        #: SIM values wait for an emulator start (the phone number).
        self.sim_waiting = False
        self.block: threading.Event | None = None
        #: What ``last_apply`` answers (the service keeps every apply/verify).
        self.times: tuple[float, float] | None = None
        self.clock = 1_700_000_000.0
        self.status_over: dict[str, str] = {
            "gaid": "verified",
            "device_name": "applied",
            "android_id": "failed",
        }

    # library
    def list_profiles(self):
        return [
            SimpleNamespace(
                id=self.profile.id,
                name=self.profile.name,
                revision=self.profile.revision,
                error="",
            )
        ]

    def load(self, profile_id):
        if profile_id != self.profile.id:
            raise identity_mod.ProfileError(f"no profile {profile_id!r}")
        return self.profile

    def save(self, profile):
        self.saves += 1
        profile.revision += 1
        self.profile = profile
        return profile

    def regenerate(self, profile_id):
        self.regenerated.append(profile_id)
        return self.save(self.profile)

    def describe(self, profile):
        return self.real.describe(profile)

    def validate(self, profile):
        return self.real.validate(profile)

    def config(self):
        return self.cfg

    def set_active(self, profile_id=None, mode=None, restart=None):
        if profile_id is not None:
            self.cfg.profile = profile_id
        if mode is not None:
            self.cfg.mode = mode

    def active_markers(self, *, load=True):
        return None

    def install_pre_start_step(self):
        return False

    # statuses
    def add_status_listener(self, cb):
        self.listeners.append(cb)

    def remove_status_listener(self, cb):
        if cb in self.listeners:
            self.listeners.remove(cb)

    def _infos(self, over=None):
        infos = {i.id: i for i in self.real.describe(self.profile)}
        for vid, status in (over or self.status_over).items():
            if vid in infos:
                infos[vid].status = status
                infos[vid].current = "on device"
        infos["android_id"].reason = "adbd is not root"
        return infos

    def statuses(self):
        return list(self._infos().values())

    def _plan(self, over=None):
        steps = []
        if self.disruptive:
            steps.append(Step("locale", "framework", "de-DE"))
        infos = self._infos(over)
        if self.sim_waiting and over is None:
            phone = infos["phone_number"]
            phone.status = "pending"
            phone.reason = identity_mod.NEEDS_EMULATOR_START
            phone.current = "+15551234567"
        return IdentityPlan(SERIAL, (PKG,), self.profile.id, FP, steps, infos)

    # device
    def plan(self, serial, package=None, **_kw):
        if self.block is not None:
            self.block.wait(10)
        return self._plan()

    def last_apply(self, serial, fp=None):
        return self.times

    def apply(self, serial, package=None, allow_restart=None):
        self.applied.append((serial, package, allow_restart))
        self.times = (self.clock, self.clock)
        over = dict.fromkeys(self.status_over, "verified")
        return self._plan(over)

    def verify(self, serial):
        self.verified.append(serial)
        self.times = ((self.times or (0.0, 0.0))[0], self.clock)
        return self._plan()


def _hit(marker_id, direction="sent", *, t=0.0, **kw) -> HitRecord:
    source = kw.pop("source", None) or {
        "type": "flow",
        "flow_id": kw.pop("flow_id", "f1"),
        "host": kw.pop("host", "t.appsflyer.com"),
        "method": "POST",
        "path": "/api/v1/track",
        "app": kw.pop("app", ""),
    }
    recipient = kw.pop("recipient", None)
    if recipient is None and source.get("type") == "flow":
        recipient = {"label": source["host"], "party": "third"}
    return HitRecord(
        v=1,
        at=time.time() + t,
        t=time.time() + t,
        fp=FP,
        engine=1,
        marker_id=marker_id,
        label=marker_id,
        tag=marker_id,
        kind="uuid",
        transform=kw.pop("transform", "value"),
        confidence=kw.pop("confidence", "high"),
        part=kw.pop("part", "req.body"),
        direction=direction,
        count=1,
        offsets=(0,),
        snippet=("adid=", "3b9f00aa", "&x=1"),
        source=source,
        recipient=recipient,
        tl_seq=kw.pop("tl_seq", None),
    )


def _hits() -> list[HitRecord]:
    return [
        _hit("gaid", host="t.appsflyer.com", flow_id="f1", t=1),
        _hit(
            "gaid",
            host="graph.facebook.com",
            flow_id="f2",
            t=2,
            transform="sha256(lower(value))",
        ),
        _hit("gaid", host="api.fittrack.de", flow_id="f3", t=3),
        _hit(
            "device_name",
            "stored",
            source={
                "type": "file",
                "device_path": f"/data/data/{PKG}/shared_prefs/a.xml",
                "version": "v2_1",
                "member": "a.xml",
            },
            t=4,
        ),
        _hit("phone_number", host="t.appsflyer.com", flow_id="f4", t=5),
        _hit(
            "phone_number",
            "stored",
            source={
                "type": "file",
                "device_path": f"/data/data/{PKG}/databases/x.db",
                "version": "v1_1",
                "member": "x.db",
            },
            t=6,
        ),
        _hit(
            "gps.latitude",
            source={"type": "other"},
            recipient={"label": "?", "party": "unknown"},
            tl_seq=77,
            t=7,
        ),
    ]


class FakePrivacy:
    def __init__(self) -> None:
        self.records: list[HitRecord] = []
        self.listeners: list = []
        self.active = True
        self.found = 0
        self.total = 12
        self.rescans: list = []

    def summary(self):
        return PrivacySummary(
            active=self.active,
            fingerprint=FP if self.active else None,
            values_total=self.total,
            values_found=self.found,
            hits_total=len(self.records),
            last_hit_at=None,
        )

    def hits(self, *, marker_id=None):
        return list(self.records)

    def add_listener(self, cb):
        self.listeners.append(cb)

    def remove_listener(self, cb):
        if cb in self.listeners:
            self.listeners.remove(cb)

    def attach_identity(self):
        return True

    @property
    def is_active(self) -> bool:
        return self.active

    def rescan(self, serial=None, package=None) -> bool:
        self.rescans.append((serial, package))
        return True


class FakeSpotlight:
    def __init__(self, pid=4242) -> None:
        self.pid = pid

    def get_effective_package(self):
        return PKG

    def get_pid(self):
        return self.pid


@pytest.fixture
def fakes(monkeypatch):
    ident = FakeIdentity()
    privacy = FakePrivacy()
    spot = FakeSpotlight()
    monkeypatch.setattr(identity_mod, "get_identity_service", lambda: ident)
    monkeypatch.setattr(privacy_mod, "get_privacy_scan_service", lambda: privacy)
    monkeypatch.setattr(il, "_target_serial", lambda: SERIAL)
    monkeypatch.setattr(il, "_spotlight", lambda: spot)
    return SimpleNamespace(ident=ident, privacy=privacy, spot=spot)


def _app():
    from sandroid.tui.app import SandroidTUI

    return SandroidTUI()


def _messages(app) -> list[str]:
    return [n.message for n in app._notifications]


def _region_text(app, widget) -> str:
    strips = app.screen._compositor.render_strips()
    r = widget.region
    lines = []
    for y in range(r.y, r.y + r.height):
        line = "".join(seg.text for seg in strips[y])
        lines.append(line[r.x : r.x + r.width])
    return "\n".join(lines)


async def _open_lens(app, pilot) -> IdentityLens:
    ms = await boot(app, pilot)
    await pilot.press("6")
    await settle(pilot)
    assert ms.active_lens == "identity"
    lens = ms.lens_widget()
    assert isinstance(lens, IdentityLens)
    await until(pilot, lambda: lens.rows)
    return lens


def _cell(lens, key, col) -> str:
    index = [k for k, _ in il.COLUMNS].index(col)
    return lens.table.get_row(key)[index].plain


# --------------------------------------------------------------------------
# pure helpers
# --------------------------------------------------------------------------


def test_words_for_markers_transforms_and_parts() -> None:
    assert row_id_for_marker("android_id@com.x") == "android_id"
    assert row_id_for_marker("gps.latitude") == "gps"
    assert row_id_for_marker("contacts.0.name") == "contacts"
    assert describe_transform("value") == "as is"
    assert describe_transform("sha256(lower(value))") == (
        "sha256 of the lower-case value"
    )
    assert describe_transform("round(value, 4)") == "rounded to 4 decimals"
    assert describe_transform("base64(value)") == "base64 of the value"
    assert part_words("req.body") == "request body"
    assert part_words("resp.header:Set-Cookie") == "response header Set-Cookie"
    assert part_words("url") == "in the URL"


# --------------------------------------------------------------------------
# lens
# --------------------------------------------------------------------------


async def test_key_6_shows_the_table_with_status_words_and_no_glyphs(fakes) -> None:
    fakes.privacy.records = _hits()
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        ms = app.screen
        assert ms.query_one("#lens-tab-identity").has_class("-active")
        assert _cell(lens, "gaid", "status") == "verified"
        assert _cell(lens, "device_name", "status") == "applied"
        assert _cell(lens, "android_id", "status") == "failed"
        assert _cell(lens, "imei", "status") == "hook only"
        assert _cell(lens, "imei", "via") == "hook"
        assert _cell(lens, "locale", "restart") == "framework"
        # Sections in order, as rows.
        keys = lens._row_keys
        sections = [k for k in keys if k.startswith(il.SECTION_PREFIX)]
        assert [s[len(il.SECTION_PREFIX) :] for s in sections] == list(il.SECTIONS)
        # The badge counts failed values (plain number).
        assert ms.query_one("#lens-bar").badge("identity") == "1"
        # Caption: name, revision, mode; plain words, no separator glyphs.
        host = ms.query_one("#lens-host")
        from rich.text import Text

        from sandroid.tui.themes import lens_palette

        title = Text.from_markup(host.border_title).plain
        assert "rev 3, mode ● on" in title
        assert f"mode [{lens_palette().ok}]● on" in host.border_title
        assert host.border_title.startswith("Identity  ")
        assert "·" not in host.border_title
        assert "·" not in str(host.border_subtitle or "")
        await settle(pilot)
        text = _region_text(app, ms.query_one("#lens-host"))
        assert "verified" in text
        assert "hook only" in text
        # The status dot before "on" in the caption is allowed (● ○ ◌).
        assert not set(GLYPHS.replace("●", "")) & set(text), text


def _no_statuses_yet(fakes, monkeypatch, answers=None) -> list[str]:
    """A TUI restart: the service has no statuses; ``plan`` calls recorded.

    ``answers``: per call, False makes the device not answer (the service
    raises for ``require_answer``); missing entries answer.
    """
    planned: list[str] = []
    real_plan = fakes.ident.plan
    answers = list(answers or [])

    def plan(serial, package=None, *, require_answer=False):
        planned.append(serial)
        assert require_answer  # an offline device must not publish failures
        if answers and not answers.pop(0):
            raise identity_mod.IdentityApplyError(f"{serial} did not answer")
        return real_plan(serial, package)

    monkeypatch.setattr(fakes.ident, "statuses", list)
    monkeypatch.setattr(fakes.ident, "plan", plan)
    return planned


async def test_statuses_are_read_once_without_v_after_a_restart(
    fakes, monkeypatch
) -> None:
    planned = _no_statuses_yet(fakes, monkeypatch)
    fakes.ident.block = threading.Event()  # the device read takes a while
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await until(pilot, lambda: planned == [SERIAL])
        # The read runs off the UI thread: the lens keeps answering.
        assert _cell(lens, "gaid", "status") == "pending"
        lens.select_value("timezone")
        await settle(pilot)
        fakes.ident.block.set()
        await until(pilot, lambda: _cell(lens, "gaid", "status") == "verified")
        assert _cell(lens, "android_id", "status") == "failed"
        assert fakes.ident.verified == []  # a plan: no verify, no writes
        assert fakes.ident.applied == []
        # Once: showing the lens again reads nothing more.
        await pilot.press("1")
        await settle(pilot)
        await pilot.press("6")
        await settle(pilot)
        assert planned == [SERIAL]


async def test_no_background_read_with_identity_mode_off_or_no_device(
    fakes, monkeypatch
) -> None:
    planned = _no_statuses_yet(fakes, monkeypatch)
    fakes.ident.cfg.mode = "off"
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await settle(pilot)
        assert planned == []
        fakes.ident.cfg.mode = "profile"
        monkeypatch.setattr(il, "_target_serial", lambda: None)
        lens.reload()
        await settle(pilot)
        assert planned == []


async def test_a_device_that_does_not_answer_is_read_again_later(
    fakes, monkeypatch
) -> None:
    planned = _no_statuses_yet(fakes, monkeypatch, answers=[False])
    # The backoff runs on a clock the test moves by hand (no wall-clock race).
    now = [1000.0]
    monkeypatch.setattr(il, "_retry_clock", lambda: now[0])
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await until(pilot, lambda: planned == [SERIAL])
        await until(pilot, lambda: not lens._auto_read_busy)
        await settle(pilot)
        # Offline or booting: nothing turns failed, the values stay pending.
        assert _cell(lens, "gaid", "status") == "pending"
        assert _cell(lens, "android_id", "status") == "pending"
        # Not a tight loop: several lens ticks pass, the backoff has not.
        await pilot.pause(2.5)
        assert planned == [SERIAL]
        now[0] += il.AUTO_READ_RETRY_S + 1  # the backoff is over
        await until(pilot, lambda: _cell(lens, "gaid", "status") == "verified")
        assert planned == [SERIAL, SERIAL]
        now[0] += 10 * il.AUTO_READ_RETRY_S
        await pilot.pause(2.5)
        assert planned == [SERIAL, SERIAL]  # done after the good read


async def test_no_background_read_while_an_apply_runs(fakes, monkeypatch) -> None:
    planned = _no_statuses_yet(fakes, monkeypatch)
    running = [True]
    fakes.ident.apply_running = lambda: running[0]
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await pilot.pause(1.5)
        assert planned == []
        running[0] = False  # the apply ended (it publishes its own statuses)
        await until(pilot, lambda: planned == [SERIAL])
        await until(pilot, lambda: _cell(lens, "gaid", "status") == "verified")


async def test_found_column_reflects_hits_and_tints_rows(fakes) -> None:
    fakes.privacy.records = _hits()
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        assert _cell(lens, "gaid", "found") == "3 recipients"
        assert _cell(lens, "device_name", "found") == "stored on device"
        assert _cell(lens, "phone_number", "found") == "sent and stored"
        assert _cell(lens, "timezone", "found") == "not seen"
        assert {"gaid", "device_name", "phone_number", "gps"} <= lens.table.found_keys
        # A live hit arrives on the scan thread: the cell follows, the
        # cursor stays where it was.
        lens.select_value("timezone")
        fakes.privacy.records.append(
            _hit("timezone", host="x.example", flow_id="f9", t=9)
        )
        il.REFRESH_MIN_S = 0.0
        try:
            # Like the real service: every registered listener hears the hit
            # (the Network lens's privacy feed registers one too).
            def _notify() -> None:
                for cb in list(fakes.privacy.listeners):
                    cb(None)

            threading.Thread(target=_notify).start()
            await until(
                pilot, lambda: _cell(lens, "timezone", "found") == "1 recipient"
            )
        finally:
            il.REFRESH_MIN_S = 1.0
        assert lens.table.current_key() == "timezone"


GMS = "com.google.android.gms,com.google.android.gsf"


def test_found_words_tell_the_spotlight_app_from_other_apps() -> None:
    """The SIM operator name "2 recipients" came from Play services and
    eBay, not the spotlight app: the words say who sent it.
    """
    gms = _hit(
        "sim_operator",
        host="phonedeviceverification-pa.googleapis.com",
        recipient={"label": "Google", "party": "third"},
        app=GMS,
    )
    ebay = _hit("sim_operator", host="mobifts.ebay.com", app="com.ebay.mobile")
    own = _hit("sim_operator", host="t.appsflyer.com", app=PKG)
    unnamed = _hit("sim_operator", host="x.example", app="")  # fmt: skip
    found = il.Found([gms, ebay], app=PKG)
    assert found.words() == "other apps, 2 recipients"
    assert found.sentence() == (
        f"not sent by {PKG}, other apps sent it to 2 recipients"
    )
    found = il.Found([gms, ebay, own], app=PKG)
    assert found.words() == "1 recipient, other apps 2"
    assert found.sentence() == f"{PKG} sent it to 1 recipient, other apps to 2"
    # Only the spotlight app, no spotlight app, or no app known: as before.
    assert il.Found([own], app=PKG).words() == "1 recipient"
    assert il.Found([gms, ebay, own]).words() == "3 recipients"
    assert il.Found([unnamed], app=PKG).words() == "1 recipient"
    assert il.Found([unnamed, gms], app=PKG).sentence() == (
        f"not sent by {PKG}, other apps sent it to 1 recipient, "
        "apps Sandroid could not name to 1"
    )
    assert il.sender_words(GMS) == (
        "Google Play services (com.google.android.gms, com.google.android.gsf)"
    )
    assert il.sender_words("") == "an app Sandroid could not name"
    # The spotlight app's groups come first in the Found tab.
    keys = [k for k, _g in il.ordered_hits([gms, ebay, own], PKG)]
    assert keys[0] == ("flow", "t.appsflyer.com", PKG)
    for text in (found.words(), found.sentence()):
        assert not set(GLYPHS + "·") & set(text)


async def test_found_tab_names_the_sending_app(fakes) -> None:
    fakes.privacy.records = [
        _hit("gaid", host="phonedeviceverification-pa.googleapis.com",
             recipient={"label": "Google", "party": "third"}, app=GMS, t=1),
        _hit("gaid", host="t.appsflyer.com", flow_id="f2", app=PKG, t=2),
    ]  # fmt: skip
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        assert _cell(lens, "gaid", "found") == "1 recipient, other apps 1"
        lens.select_value("gaid")
        content = lens.content_for(lens.selected_row())
        assert f"{PKG} sent it to 1 recipient, other apps to 1" in content.subtitle
        sections = [t.plain for _h, t in content.tabs[0][1]]
        assert sections[0].startswith("t.appsflyer.com")
        assert f"sent by {PKG}, the spotlight app" in sections[0]
        assert (
            "sent by Google Play services (com.google.android.gms, "
            f"com.google.android.gsf), not {PKG}"
        ) in sections[1]
        # { } and J follow the drawn order: the spotlight app's hit first.
        assert lens.selected_hit().source["app"] == PKG


async def test_found_tab_draws_binary_snippets_readably(fakes) -> None:
    from dataclasses import replace

    hit = replace(
        _hit("gaid", host="phonedeviceverification-pa.googleapis.com", t=1),
        snippet=('6201\ufffd\ufffdTelekom"', "3b9f00aa", "( 0\ufffd\ufffd"),
    )
    fakes.privacy.records = [hit]
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        lens.select_value("gaid")
        content = lens.content_for(lens.selected_row())
        text = content.tabs[0][1][0][1]
        assert '6201..Telekom"3b9f00aa( 0..' in text.plain
        assert "\ufffd" not in text.plain
        marked = [s for s in text.spans if " on " in str(s.style)]
        assert [text.plain[s.start : s.end] for s in marked] == ["3b9f00aa"]


async def test_columns_widen_when_a_live_hit_arrives(fakes) -> None:
    # The table is first built with every Found cell "not seen": a later,
    # longer word must widen the column, not be cut to "sent and".
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        assert _cell(lens, "gaid", "found") == "not seen"
        fakes.privacy.records = _hits()
        il.REFRESH_MIN_S = 0.0
        try:
            for cb in list(fakes.privacy.listeners):
                cb(None)
            await until(
                pilot, lambda: _cell(lens, "phone_number", "found") == "sent and stored"
            )
        finally:
            il.REFRESH_MIN_S = 1.0
        found = lens.table.columns[ColumnKey("found")]
        assert found.content_width >= len("sent and stored")


async def test_inspector_found_tab_selection_and_jump(fakes, monkeypatch) -> None:
    from sandroid.tui.widgets.files_panel import FilesPanel
    from sandroid.tui.widgets.network_panel import NetworkPanel
    from sandroid.tui.widgets.timeline_lens import TimelineLens

    fakes.privacy.records = _hits()
    flows, files, seqs = [], [], []
    monkeypatch.setattr(
        NetworkPanel, "reveal_flow", lambda self, fid, record=None: flows.append(fid)
    )
    monkeypatch.setattr(
        FilesPanel,
        "reveal",
        lambda self, path, version=None: files.append((path, version)) or True,
    )
    monkeypatch.setattr(
        TimelineLens, "_select_seq", lambda self, seq, quiet=False: seqs.append(seq)
    )
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        ms = app.screen
        lens.select_value("gaid")
        await pilot.press("enter")
        await until(pilot, lambda: ms.inspector_is_open)
        content = ms.inspector_content
        assert content.key == "identity:gaid"
        assert [t[0] for t in content.tabs] == ["Found", "Value"]
        body = "\n".join(s[1].plain for s in content.tabs[0][1])
        assert "t.appsflyer.com" in body
        assert "graph.facebook.com" in body
        assert "third party" in body
        assert "sha256 of the lower-case value" in body
        assert "POST t.appsflyer.com/api/v1/track, request body" in body
        assert "·" not in body
        assert "·" not in content.subtitle
        assert lens._hit_sel.get("gaid", 0) == 0
        await pilot.press("right_curly_bracket")
        await settle(pilot)
        assert lens._hit_sel["gaid"] == 1
        second = il.flat_hits(lens.selected_row().found.hits)[1]
        # The Inspector shows the new selection (reverse/bold line).
        sel_line = f"{second.source['host']}{second.source['path']}"
        spans = [
            (t.plain, s)
            for _h, t in ms.inspector_content.tabs[0][1]
            for s in t.spans
            if "reverse" in str(s.style)
        ]
        assert any(sel_line in plain[s.start : s.end] for plain, s in spans)
        await pilot.press("J")
        await settle(pilot)
        assert flows == [second.source["flow_id"]]
        assert ms.active_lens == "network"
        # A stored hit jumps to the Files lens.
        await pilot.press("6")
        await settle(pilot)
        lens.select_value("device_name")
        await pilot.press("J")
        await settle(pilot)
        assert files == [(f"/data/data/{PKG}/shared_prefs/a.xml", "v2_1")]
        assert ms.active_lens == "files"
        # Neither a flow nor a file: the timeline line.
        await pilot.press("6")
        await settle(pilot)
        lens.select_value("gps")
        await pilot.press("J")
        await until(pilot, lambda: seqs)
        assert seqs[0] == 77
        assert ms.active_lens == "timeline"


async def test_edit_validates_inline_and_save_bumps_the_revision(fakes) -> None:
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        lens.select_value("gaid")
        await pilot.press("e")
        await until(pilot, lambda: isinstance(app.screen, ValueEditModal))
        modal = app.screen
        from textual.widgets import Input, Label

        field = modal.query_one("#input-field", Input)
        field.value = "not-a-uuid"
        await pilot.press("enter")
        await settle(pilot)
        assert app.screen is modal
        assert "UUID" in str(modal.query_one("#edit-error", Label).render())
        assert fakes.ident.saves == 0
        field.value = "3b9f00aa-1111-4222-8333-444455556666"
        await pilot.press("enter")
        await until(pilot, lambda: not isinstance(app.screen, ValueEditModal))
        assert fakes.ident.saves == 1
        assert lens.profile.revision == 4
        assert fakes.ident.profile.values["gaid"].value == (
            "3b9f00aa-1111-4222-8333-444455556666"
        )
        await until(pilot, lambda: _cell(lens, "gaid", "profile").startswith("3b9f"))
        assert "rev 4" in app.screen.query_one("#lens-host").border_title


async def test_regenerate_asks_first(fakes) -> None:
    from sandroid.tui.modals.confirm_modal import ConfirmModal

    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        await _open_lens(app, pilot)
        await pilot.press("R")
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        await pilot.press("escape")
        await until(pilot, lambda: not isinstance(app.screen, ConfirmModal))
        assert fakes.ident.regenerated == []
        await pilot.press("R")
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        app.screen.dismiss(True)
        await until(pilot, lambda: fakes.ident.regenerated == ["mara-de"])


async def test_apply_runs_in_a_worker_and_asks_before_a_restart(fakes) -> None:
    SelectionModal = il.ApplyLevelModal

    fakes.ident.disruptive = True
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        ui_thread = threading.get_ident()
        threads = []
        real_plan = fakes.ident.plan

        def plan(serial, package=None):
            threads.append(threading.get_ident())
            return real_plan(serial, package)

        fakes.ident.plan = plan
        await pilot.press("space")
        await until(pilot, lambda: isinstance(app.screen, SelectionModal))
        # The explanation wraps inside the dialog instead of being cut off.
        message = app.screen.query_one(".modal-message")
        await settle(pilot)
        assert message.region.height > 1
        assert (
            message.region.right
            <= app.screen.query_one(".modal-container").region.right
        )
        assert threads
        assert threads[0] != ui_thread
        assert fakes.ident.applied == []
        await pilot.press("enter")  # "Restart Android and apply" (the default)
        await until(pilot, lambda: fakes.ident.applied)
        assert fakes.ident.applied == [(SERIAL, PKG, True)]
        await until(pilot, lambda: _cell(lens, "android_id", "status") == "verified")
        # The app ran during the apply: the notice asks for a restart.
        notice = lens.query_one("#identity-notice")
        await until(pilot, lambda: notice.has_class("-shown"))
        assert "Shift+R" in str(notice.render())
        fakes.spot.pid = 5555  # restarted
        await until(pilot, lambda: not notice.has_class("-shown"))
        # Esc on the question cancels.
        await pilot.press("space")
        await until(pilot, lambda: isinstance(app.screen, SelectionModal))
        await pilot.press("escape")
        await until(pilot, lambda: not isinstance(app.screen, SelectionModal))
        assert len(fakes.ident.applied) == 1
        # Not disruptive: no question.
        fakes.ident.disruptive = False
        await pilot.press("space")
        await until(pilot, lambda: len(fakes.ident.applied) == 2)
        assert fakes.ident.applied[1] == (SERIAL, PKG, None)


async def test_header_privacy_indicator_states(fakes) -> None:
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        ms = await boot(app, pilot)
        header = ms.query_one("#shell-header")
        piece = header.query_one("#privacy-note")
        fakes.privacy.active = False
        header.refresh_privacy_state()
        assert header.privacy_text is None
        assert not piece.has_class("-on")
        fakes.privacy.active = True
        header.refresh_privacy_state()
        assert header.privacy_text == "PRIVACY mara-de"
        assert piece.has_class("-on")
        assert not piece.has_class("-found")
        fakes.privacy.found = 3
        header.refresh_privacy_state()
        assert header.privacy_text == "PRIVACY 3/12 found"
        assert piece.has_class("-found")
        assert not set(GLYPHS) & set(header.privacy_text)
        # While an apply runs.
        fakes.ident.block = threading.Event()
        await pilot.press("6")
        await settle(pilot)
        await pilot.press("space")
        await until(pilot, lambda: header.privacy_text == "PRIVACY applying")
        fakes.ident.block.set()
        await until(pilot, lambda: header.privacy_text == "PRIVACY 3/12 found")
        # A click opens the Identity lens.
        await pilot.press("1")
        await settle(pilot)
        await pilot.click("#privacy-note")
        await settle(pilot)
        assert ms.active_lens == "identity"


async def test_empty_state_explains_and_offers_P(fakes, monkeypatch) -> None:
    fakes.ident.cfg.profile = ""
    monkeypatch.setattr(fakes.ident, "list_profiles", list)  # an empty library
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("6")
        await settle(pilot)
        lens = ms.lens_widget()
        await until(pilot, lambda: not lens._loading)
        await settle(pilot)
        assert lens.has_class("-empty")
        text = _region_text(app, ms.query_one("#lens-host"))
        assert "No identity profile yet" in text
        assert "P to" in text


def _two_profiles(fakes, monkeypatch, active: str = "mara-copy") -> list[str]:
    """A library of mara-de and its copy; ``delete`` recorded."""
    import copy

    copy_profile = copy.deepcopy(fakes.ident.profile)
    copy_profile.id = "mara-copy"
    library = {"mara-de": fakes.ident.profile, "mara-copy": copy_profile}
    deleted: list[str] = []

    def list_profiles():
        return [
            SimpleNamespace(id=p.id, name=p.name, revision=p.revision, error="")
            for p in library.values()
        ]

    def load(profile_id):
        if profile_id not in library:
            raise identity_mod.ProfileError(f"no profile {profile_id!r}")
        return library[profile_id]

    def delete(profile_id):
        deleted.append(profile_id)
        library.pop(profile_id, None)

    monkeypatch.setattr(fakes.ident, "list_profiles", list_profiles)
    monkeypatch.setattr(fakes.ident, "load", load)
    fakes.ident.delete = delete
    fakes.ident.cfg.profile = active
    return deleted


async def test_deleting_the_active_profile_falls_back_to_another(
    fakes, monkeypatch
) -> None:
    """N5-B2: not the first-run "no profile yet" text while profiles exist."""
    from sandroid.tui.modals.confirm_modal import ConfirmModal

    deleted = _two_profiles(fakes, monkeypatch)
    app = _app()
    async with app.run_test(size=SIZE, notifications=True) as pilot:
        lens = await _open_lens(app, pilot)
        assert lens.profile.id == "mara-copy"
        lens._profile_choice("delete", "mara-copy")
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        app.screen.dismiss(True)
        await until(pilot, lambda: deleted == ["mara-copy"])
        await until(pilot, lambda: lens.profile is not None)
        await until(pilot, lambda: lens.profile.id == "mara-de")
        await settle(pilot)
        assert fakes.ident.cfg.profile == "mara-de"
        assert not lens.has_class("-empty")
        assert any("Active identity profile: mara-de" in m for m in _messages(app))


async def test_empty_state_with_profiles_in_the_library_says_none_is_active(
    fakes, monkeypatch
) -> None:
    _two_profiles(fakes, monkeypatch, active="")
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        ms = await boot(app, pilot)
        await pilot.press("6")
        await settle(pilot)
        lens = ms.lens_widget()
        await until(pilot, lambda: not lens._loading)
        await settle(pilot)
        assert lens.has_class("-empty")
        text = _region_text(app, ms.query_one("#lens-host"))
        assert "No active identity profile" in text
        assert "No identity profile yet" not in text
        assert "pick one of the 2 profiles" in text


async def test_picking_a_profile_again_reads_the_device_again(
    fakes, monkeypatch
) -> None:
    """N5-B3: the statuses do not stay "pending" until ``v``."""
    planned = _no_statuses_yet(fakes, monkeypatch)
    _two_profiles(fakes, monkeypatch, active="mara-de")
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await until(pilot, lambda: _cell(lens, "gaid", "status") == "verified")
        assert planned == [SERIAL]
        lens._profile_choice("use", "mara-copy")
        await until(pilot, lambda: lens.profile.id == "mara-copy")
        await until(pilot, lambda: len(planned) == 2)
        lens._profile_choice("use", "mara-de")  # read before: read again
        await until(pilot, lambda: lens.profile.id == "mara-de")
        await until(pilot, lambda: len(planned) == 3)
        await until(pilot, lambda: _cell(lens, "gaid", "status") == "verified")


async def test_profile_ids_in_the_profiles_list_are_not_markup(fakes) -> None:
    """N5-B6: ``[mara-de]`` was swallowed as a markup tag."""
    from sandroid.tui.modals.selection_modal import SelectionModal

    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        await _open_lens(app, pilot)
        await pilot.press("P")
        await until(pilot, lambda: isinstance(app.screen, SelectionModal))
        await settle(pilot)
        text = _region_text(app, app.screen.query_one("#option-list"))
        assert "[mara-de]" in text


async def test_help_lists_the_identity_lens_keys_first(fakes) -> None:
    from textual.widgets import OptionList

    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        await _open_lens(app, pilot)
        await pilot.press("question_mark")
        await settle(pilot)
        options = app.screen.query_one("#kb-list", OptionList)
        rows = [
            str(options.get_option_at_index(i).prompt)
            for i in range(options.option_count)
        ]
        assert "Identity lens" in rows[0]
        text = "\n".join(rows)
        for words in ("Apply", "Regenerate", "Jump to the selected hit"):
            assert words in text
        await pilot.press("escape")


async def test_reload_reads_the_library_off_the_ui_thread(fakes) -> None:
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        ui_thread = threading.get_ident()
        threads: list[int] = []
        gate = threading.Event()
        real_load = fakes.ident.load

        def load(profile_id):
            threads.append(threading.get_ident())
            gate.wait(10)
            return real_load(profile_id)

        fakes.ident.load = load
        try:
            await pilot.press("1")
            await settle(pilot)
            await pilot.press("6")
            await until(pilot, lambda: threads)
            assert threads[0] != ui_thread
            # The read blocks; the lens keeps its rows and the UI answers.
            assert lens._loading
            assert lens.rows
            lens.select_value("timezone")
            await pilot.press("down")
            await settle(pilot)
            assert lens.table.current_key() != "timezone"
        finally:
            gate.set()
        await until(pilot, lambda: not lens._loading)
        assert lens.profile is fakes.ident.profile


async def test_statuses_of_another_profile_are_ignored(fakes) -> None:
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        assert _cell(lens, "timezone", "status") == "pending"
        il.REFRESH_MIN_S = 0.0
        try:
            for owner, word in (("other-profile", "pending"), ("mara-de", "failed")):
                infos = fakes.ident._infos({"timezone": "failed"})
                for info in infos.values():
                    info.profile_id = owner
                threading.Thread(
                    target=fakes.ident.listeners[0], args=(list(infos.values()),)
                ).start()
                await until(
                    pilot, lambda o=owner: lens._statuses["timezone"].profile_id == o
                )
                await until(
                    pilot, lambda w=word: _cell(lens, "timezone", "status") == w
                )
        finally:
            il.REFRESH_MIN_S = 1.0


async def test_caption_uses_the_service_times(fakes) -> None:
    applied_at = fakes.ident.clock
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)

        def info() -> str:
            return lens.screen._lens_captions["identity"][1] or ""

        await until(pilot, lambda: "not applied yet" in info())
        # Keys as the footer writes them: "Enter", not "enter".
        assert "Enter inspects" in info()
        await pilot.press("space")
        stamp = f"{il.datetime.fromtimestamp(applied_at):%H:%M:%S}"
        await until(pilot, lambda: f"applied {stamp}" in info())
        assert f"verified {stamp}" in info()
        fakes.ident.clock += 3600
        await pilot.press("v")
        later = f"{il.datetime.fromtimestamp(applied_at + 3600):%H:%M:%S}"
        await until(pilot, lambda: f"verified {later}" in info())
        assert f"applied {stamp}" in info()
        assert not hasattr(lens, "applied_at")  # the service is the only source


async def test_caption_shows_an_apply_made_outside_the_lens(fakes) -> None:
    """An apply before an app start, or one an earlier TUI process left in
    the device record: the service's times reach the footer.
    """
    real = fakes.ident.real
    real._hydrated.add(SERIAL)  # no background device read
    fakes.ident.last_apply = real.last_apply
    fp = identity_mod.fingerprint(fakes.ident.profile)
    applied_at = 1_700_000_000.0
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)

        def info() -> str:
            return lens.screen._lens_captions["identity"][1] or ""

        await until(pilot, lambda: "not applied yet" in info())
        # Another profile's apply does not count.
        real._applied[SERIAL] = identity_mod._Applied(
            fingerprint="other", applied_at=applied_at
        )
        il.REFRESH_MIN_S = 0.0
        try:
            threading.Thread(
                target=fakes.ident.listeners[0], args=(fakes.ident.statuses(),)
            ).start()
            await settle(pilot)
            assert "not applied yet" in info()
            # The service applied this profile (the lens did nothing).
            real._applied[SERIAL] = identity_mod._Applied(
                fingerprint=fp, applied_at=applied_at, verified_at=applied_at
            )
            threading.Thread(
                target=fakes.ident.listeners[0], args=(fakes.ident.statuses(),)
            ).start()
            stamp = f"{il.datetime.fromtimestamp(applied_at):%H:%M:%S}"
            await until(pilot, lambda: f"applied {stamp}" in info())
        finally:
            il.REFRESH_MIN_S = 1.0
        assert f"verified {stamp}" in info()
        assert "not applied" not in info()


def test_the_lens_shows_the_target_devices_persona(fakes) -> None:
    fakes.privacy.active = True
    assert il._device_profile_id(fakes.ident) == "mara-de"
    assert il.privacy_indicator() == ("PRIVACY mara-de", "")
    fakes.ident.persona_of = lambda serial: "anna-persona" if serial == SERIAL else ""
    assert il._launch_persona() == "anna-persona"
    assert il._device_profile_id(fakes.ident) == "anna-persona"
    assert il.privacy_indicator() == ("PRIVACY anna-persona", "")
    assert il._is_launch_persona("anna-persona")
    assert not il._is_launch_persona("mara-de")
    # The read never fails the lens: no persona then.
    fakes.ident.persona_of = lambda serial: 1 / 0
    assert il._device_profile_id(fakes.ident) == "mara-de"


# --------------------------------------------------------------------------
# persona: W builds (no persona on the device) or refreshes
# --------------------------------------------------------------------------


def test_space_reads_as_the_footer_writes_it() -> None:
    """The Apply key shows as "Space" like in every other lens footer."""
    binding = next(b for b in il.IdentityLens.BINDINGS if b.key == "space")
    assert binding.key_display in (None, "Space")


def _caption(lens) -> str:
    return lens.screen._lens_captions["identity"][1] or ""


async def test_w_builds_the_persona_in_the_background_with_progress(
    fakes, monkeypatch
) -> None:
    from types import SimpleNamespace

    from sandroid.tui.modals.confirm_modal import ConfirmModal
    from sandroid.world import persona

    fakes.ident.profile.world = {"seed": "auto", "size": "small", "country": "de"}
    gate = threading.Event()
    calls: list = []

    def build(serial, pid, *, progress=None, rebuild=False):
        calls.append((serial, pid, rebuild, threading.get_ident()))
        progress("sms", 5, 10)
        gate.wait(10)
        return SimpleNamespace(
            snapshot="sandroid_persona_mara-de_1_2",
            save=SimpleNamespace(name="sandroid_persona_mara-de_1_2"),
        )

    monkeypatch.setattr(persona, "build_persona", build)
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await until(pilot, lambda: "Shift+W build persona" in _caption(lens))
        await pilot.press("W")
        await until(pilot, lambda: isinstance(app.screen, ConfirmModal))
        app.screen.dismiss(True)
        try:
            await until(pilot, lambda: "sms 5 of 10" in _caption(lens))
            assert "building persona mara-de: sms 5 of 10" in _caption(lens)
            # A second W while it runs only says so.
            await pilot.press("W")
            await settle(pilot)
            assert len(calls) == 1
        finally:
            gate.set()
        await until(pilot, lambda: any("built and saved" in m for m in _messages(app)))
        assert lens._persona_work == ""
    (serial, pid, rebuild, thread) = calls[0]
    assert (serial, pid, rebuild) == (SERIAL, "mara-de", True)
    assert thread != threading.get_ident()
    text = " ".join(_messages(app))
    assert "Persona mara-de built and saved as sandroid_persona_mara-de_1_2." in text
    assert not any(g in text for g in GLYPHS)


async def test_w_refreshes_the_devices_persona(fakes, monkeypatch) -> None:
    from sandroid.world import persona

    fakes.ident.persona_of = lambda serial: "mara-de"
    seen: list = []

    def refresh(serial, pid, *, progress=None):
        seen.append((serial, pid))
        return persona.PersonaRefresh(
            profile=pid,
            snapshot="sandroid_persona_mara-de_3_4",
            world_changed=True,
            prepare={"changes": {"added": {"sms": 2}, "removed": {"sms": 1}}},
            save=persona.PersonaSave(name="sandroid_persona_mara-de_3_4", saved=True),
        )

    monkeypatch.setattr(persona, "refresh_persona", refresh)
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await until(pilot, lambda: "Shift+W refresh persona" in _caption(lens))
        await pilot.press("W")
        await until(pilot, lambda: any("phone contents" in m for m in _messages(app)))
    assert seen == [(SERIAL, "mara-de")]
    text = " ".join(_messages(app))
    assert "persona mara-de: phone contents: 2 added, 1 removed" in text
    assert "saved as sandroid_persona_mara-de_3_4" in text


async def test_w_failures_are_words(fakes, monkeypatch) -> None:
    from sandroid.world import persona

    fakes.ident.persona_of = lambda serial: "mara-de"

    def refresh(serial, pid, *, progress=None):
        raise persona.PersonaError(
            "the device holds no complete world; build the persona"
        )

    monkeypatch.setattr(persona, "refresh_persona", refresh)
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        await pilot.press("W")
        await until(pilot, lambda: any("failed" in m for m in _messages(app)))
        assert lens._persona_work == ""
    text = " ".join(_messages(app))
    assert (
        "Refreshing persona mara-de failed: the device holds no complete world" in text
    )


async def test_w_needs_a_world_section_and_an_emulator(fakes, monkeypatch) -> None:
    from sandroid.world import persona

    monkeypatch.setattr(persona, "build_persona", pytest.fail)
    fakes.ident.profile.world = {}
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        await _open_lens(app, pilot)
        await pilot.press("W")
        await until(pilot, lambda: any("world section" in m for m in _messages(app)))
        fakes.ident.profile.world = {"seed": "auto", "country": "de"}
        monkeypatch.setattr(il, "_target_serial", lambda: "R58M")
        await pilot.press("W")
        await until(pilot, lambda: any("emulators only" in m for m in _messages(app)))


# --------------------------------------------------------------------------
# apply levels (space): emulator restart / Android restart / no restart
# --------------------------------------------------------------------------


def _vi(vid, label, status="pending", reason="", current="", rendered="new"):
    return identity_mod.ValueInfo(
        vid,
        vid,
        label,
        vid,
        "native",
        "none",
        "",
        "",
        status=status,
        reason=reason,
        current=current,
        rendered=rendered,
    )


def _levels_plan(*, framework=False, live=False, sim=False, verified=3, recovery=False):
    infos = {f"v{n}": _vi(f"v{n}", f"V{n}", "verified") for n in range(verified)}
    steps = []
    if framework:
        infos["locale"] = _vi("locale", "Locale", current="en-US", rendered="de-DE")
        steps.append(Step("locale", "framework", "de-DE"))
    if live:
        infos["device_name"] = _vi(
            "device_name", "Device name", current="Pixel", rendered="Maras Pixel"
        )
        steps.append(Step("device_name", "none", "Maras Pixel"))
    if sim:
        infos["phone_number"] = _vi(
            "phone_number",
            "Phone number",
            reason=identity_mod.NEEDS_EMULATOR_START,
            current="+15551234567",
            rendered="+4915206727018",
        )
    return IdentityPlan(SERIAL, (PKG,), "mara-de", FP, steps, infos, recovery=recovery)


def _keys(choice) -> list[str]:
    return [lv.key for lv in choice.levels]


def test_levels_offer_only_what_adds_something() -> None:
    def levels(restart=True, **kw):
        return il.apply_levels(_levels_plan(**kw), can_restart_emulator=restart)

    assert levels().levels == []  # nothing waits for a restart: apply directly
    assert levels(live=True).levels == []
    # Android restart only; "without restart" would change nothing.
    only = levels(framework=True)
    assert _keys(only) == ["android"]
    assert only.default == 0
    assert only.levels[0].complete
    both = levels(framework=True, live=True)
    assert _keys(both) == ["android", "live"]
    assert both.levels[1].pending == ["Locale"]
    assert both.common == ["Device name Pixel to Maras Pixel"]
    # SIM values too: three levels, the emulator restart is the default.
    full = levels(framework=True, live=True, sim=True)
    assert _keys(full) == ["emulator", "android", "live"]
    assert full.default == 0
    assert full.levels[0].complete
    assert full.levels[0].adds == [
        "Phone number +15551234567 to +4915206727018",
        "Locale en-US to de-DE",
    ]
    assert full.levels[1].pending == ["Phone number"]
    assert full.levels[2].pending == ["Locale", "Phone number"]
    # Sandroid cannot restart this emulator: no emulator level, nothing is
    # complete, the most thorough level is the default.
    no_emu = levels(restart=False, framework=True, live=True, sim=True)
    assert _keys(no_emu) == ["android", "live"]
    assert no_emu.default == 0
    assert not no_emu.levels[0].complete
    # SIM only.
    assert _keys(levels(sim=True)) == ["emulator"]
    assert levels(restart=False, sim=True, live=True).levels == []
    # The default is the cheapest complete level.
    assert levels(framework=True, sim=True, restart=True).default == 0
    # An interrupted restart window is finished by an Android restart.
    rec = levels(recovery=True)
    assert _keys(rec) == ["android"]
    assert "interrupted" in rec.levels[0].adds[0]


def test_level_texts_compare_with_the_device_in_plain_words() -> None:
    choice = il.apply_levels(
        _levels_plan(framework=True, live=True, sim=True, verified=12),
        can_restart_emulator=True,
        emulator_note=il.COLD_RESTART_NOTE,
    )
    message = il.choice_message(choice)
    assert message.startswith("12 values already set on the device.")
    assert "Every option sets: Device name Pixel to Maras Pixel." in message
    emulator = il.level_text(choice.levels[0]).plain
    assert "Restart the emulator and apply" in emulator
    assert "Phone number +15551234567 to +4915206727018" in emulator
    assert "nothing stays pending" in emulator
    assert "installed apps and their data stay" in emulator
    android = il.level_text(choice.levels[1]).plain
    assert "still pending: Phone number" in android
    for text in (message, emulator, android):
        assert not set(GLYPHS + "→·") & set(text)
    one = il.choice_message(il.ApplyChoice(already_set=1))
    assert one == "1 value already set on the device."


def test_change_words_per_kind() -> None:
    assert il.change_words(_vi("x", "Time zone", rendered="Europe/Berlin")) == (
        "Time zone to Europe/Berlin"
    )
    same = _vi("x", "Locale", current="de-DE", rendered="de-DE")
    assert il.change_words(same) == "Locale to de-DE"
    contacts = _vi("contacts", "Contacts", current="2/3 on device", rendered="3 items")
    assert il.change_words(contacts) == "Contacts 3 items, 2/3 on device now"
    aid = identity_mod.ValueInfo(
        "android_id",
        "android_id",
        "Android ID",
        "AID",
        "native",
        "framework",
        "",
        "",
        per_app={PKG: {"status": "pending"}, "other.app": {"status": "verified"}},
    )
    assert il.change_words(aid) == f"Android ID for {PKG}"
    long = _vi("x", "Device name", current="a" * 60, rendered="b" * 60)
    assert len(il.change_words(long)) < 70


def test_pending_words_say_what_waits_for_which_restart() -> None:
    emu = identity_mod.NEEDS_EMULATOR_START
    infos = [
        _vi("a", "A", reason=emu),
        _vi("b", "B", reason=emu),
        _vi("c", "C", reason=identity_mod.NEEDS_RESTART),
        _vi("d", "D", reason=f"{identity_mod.NOT_RESTARTED}: busy"),
        _vi("e", "E", reason="no target app yet"),  # not a restart
        _vi("f", "F", status="verified"),
    ]
    assert il.pending_words(infos) == (
        "2 pending until the emulator restarts, 2 pending until Android restarts"
    )
    assert il.pending_words(infos, short=True) == "4 pending until restarts"
    assert il.pending_words(infos[:2], short=True) == "2 pending until emulator restart"
    assert il.pending_words(infos[2:3], short=True) == "1 pending until Android restart"
    assert il.pending_words(infos[4:]) == ""


class FakeController:
    """The DeviceController's restart, answering at once (UI thread)."""

    def __init__(self, ok=True, message="restarted") -> None:
        self.ok = ok
        self.message = message
        self.calls: list[tuple] = []

    def restart_emulator(self, serial, options=None, *, on_done, on_ready, remember):
        self.calls.append((serial, options, remember))
        on_done(self.ok, self.message)
        on_ready(self.ok)


async def test_the_emulator_level_restarts_from_the_disk_then_applies(
    fakes, monkeypatch
) -> None:
    fakes.ident.disruptive = True
    fakes.ident.sim_waiting = True
    order: list[str] = []
    cold = object()
    monkeypatch.setattr(
        il, "_relaunch_info", lambda serial: (True, il.COLD_RESTART_NOTE, cold)
    )
    monkeypatch.setattr(il, "_flush_guest", lambda serial: order.append("sync"))
    monkeypatch.setattr(
        il, "_wait_prepared_after", lambda serial, before: order.append("prepared")
    )
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        await _open_lens(app, pilot)
        controller = FakeController()
        app._device_controller = controller
        await pilot.press("space")
        await until(pilot, lambda: isinstance(app.screen, il.ApplyLevelModal))
        modal = app.screen
        assert [lv.key for lv in modal.choice.levels] == ["emulator", "android"]
        options = modal.query_one("#apply-levels")
        assert options.highlighted == 0  # the emulator restart sets everything
        text = str(options.get_option_at_index(0).prompt)
        assert "+15551234567 to " in text
        assert "installed apps and their data stay" in text
        await pilot.press("enter")
        await until(pilot, lambda: fakes.ident.applied)
        assert order[0] == "sync"
        assert controller.calls == [(SERIAL, cold, False)]
        assert "prepared" in order
        assert fakes.ident.applied == [(SERIAL, PKG, True)]
        await until(pilot, lambda: not il.apply_in_progress())


async def test_a_failed_emulator_restart_is_reported_and_frees_the_lens(
    fakes, monkeypatch
) -> None:
    fakes.ident.sim_waiting = True
    monkeypatch.setattr(
        il, "_relaunch_info", lambda serial: (True, il.COLD_RESTART_NOTE, object())
    )
    monkeypatch.setattr(il, "_flush_guest", lambda serial: None)
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        app._device_controller = FakeController(ok=False, message="port busy")
        await pilot.press("space")
        await until(pilot, lambda: isinstance(app.screen, il.ApplyLevelModal))
        await pilot.press("enter")
        await until(pilot, lambda: any("port busy" in m for m in _messages(app)))
        assert fakes.ident.applied == []
        assert not lens._busy
        assert not il.apply_in_progress()


async def test_no_emulator_level_when_it_cannot_be_restarted(
    fakes, monkeypatch
) -> None:
    fakes.ident.sim_waiting = True
    monkeypatch.setattr(il, "_relaunch_info", lambda serial: (False, "", None))
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        await _open_lens(app, pilot)
        await pilot.press("space")
        # Nothing else waits for a restart: applied at once, no question.
        await until(pilot, lambda: fakes.ident.applied)
        assert fakes.ident.applied == [(SERIAL, PKG, None)]
        assert not isinstance(app.screen, il.ApplyLevelModal)


async def test_esc_and_cancel_close_the_level_dialog(fakes, monkeypatch) -> None:
    fakes.ident.disruptive = True
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        for keys in (["escape"], ["down", "enter"]):  # Esc; the Cancel option
            await pilot.press("space")
            await until(pilot, lambda: isinstance(app.screen, il.ApplyLevelModal))
            await pilot.press(*keys)
            await until(pilot, lambda: not isinstance(app.screen, il.ApplyLevelModal))
            assert fakes.ident.applied == []
            assert not lens._busy
        assert "Apply cancelled." in _messages(app)


async def test_apply_notice_and_header_say_what_is_pending(fakes) -> None:
    emu = identity_mod.NEEDS_EMULATOR_START
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        plan = fakes.ident._plan()
        for vid in ("phone_number", "imsi"):
            plan.infos[vid].status, plan.infos[vid].reason = "pending", emu
        plan.infos["locale"].status = "pending"
        plan.infos["locale"].reason = identity_mod.NEEDS_RESTART
        lens._applied(PKG, plan)
        await until(
            pilot,
            lambda: any(
                "2 pending until the emulator restarts, 1 pending until Android "
                "restarts." in m
                for m in _messages(app)
            ),
        )
        fakes.ident.statuses = lambda: list(plan.infos.values())
        header = app.screen.query_one("#shell-header")
        header.refresh_privacy_state()
        assert header.privacy_text == "PRIVACY mara-de, 3 pending until restarts"
        fakes.privacy.found = 2
        header.refresh_privacy_state()
        assert header.privacy_text == "PRIVACY 2/12 found, 3 pending until restarts"


# --------------------------------------------------------------------------
# the privacy scan: A auto scan on / off, N scan now, PRIVACY paused
# --------------------------------------------------------------------------


@pytest.fixture
def scan_mode(monkeypatch):
    """``privacy_scan.scan_mode`` / ``set_scan_mode`` over one variable."""
    state = SimpleNamespace(mode="auto", writes=[])

    def set_mode(mode: str) -> None:
        state.writes.append(mode)
        state.mode = mode

    monkeypatch.setattr(privacy_mod, "scan_mode", lambda: state.mode, raising=False)
    monkeypatch.setattr(privacy_mod, "set_scan_mode", set_mode, raising=False)
    return state


def test_header_says_paused_while_the_scan_is_manual(fakes, scan_mode) -> None:
    fakes.privacy.found = 3
    assert il.privacy_indicator() == ("PRIVACY 3/12 found", "found")
    scan_mode.mode = "manual"
    assert il.privacy_indicator() == ("PRIVACY paused", "")
    fakes.privacy.active = False  # no profile: no piece at all
    assert il.privacy_indicator() == (None, "")


async def test_A_toggles_the_auto_scan_and_N_scans_now(fakes, scan_mode) -> None:
    app = _app()
    async with app.run_test(size=SIZE) as pilot:
        lens = await _open_lens(app, pilot)
        header = app.screen.query_one("#shell-header")
        lens.focus()
        await pilot.press("A")
        await settle(pilot)
        assert scan_mode.writes == ["manual"]
        assert any("Auto scan off" in m for m in _messages(app))
        await until(pilot, lambda: header.privacy_text == "PRIVACY paused")
        await pilot.press("A")
        await settle(pilot)
        assert scan_mode.writes == ["manual", "auto"]
        assert any("Auto scan on" in m for m in _messages(app))
        await until(pilot, lambda: header.privacy_text != "PRIVACY paused")
        await pilot.press("N")
        await settle(pilot)
        assert fakes.privacy.rescans == [(SERIAL, PKG)]
        assert any("Scanning" in m for m in _messages(app))
        fakes.privacy.active = False
        await pilot.press("N")
        await settle(pilot)
        assert len(fakes.privacy.rescans) == 1
        assert any("No identity profile is active" in m for m in _messages(app))


def test_a_quick_look_hit_reads_quick_look_not_a_version() -> None:
    look = _hit("android_id", "stored", source={
        "type": "file", "device_path": "/data/data/x/files/a.txt",
        "member": "a.txt", "version": "quicklook:0123456789ab",
    })  # fmt: skip
    assert il.where_words(look) == "a.txt, quick look"
    kept = _hit("android_id", "stored", source={
        "type": "file", "device_path": "/data/data/x/files/a.txt",
        "member": "a.txt", "version": "v002_10-41-02",
    })  # fmt: skip
    assert il.where_words(kept) == "a.txt, version v002_10-41-02"

"""BypassService is the only source of detection bypasses.

Covers the consolidation: TrigDroid is gone entirely (bypass wrapper, trigger
runner, config service; no module, import or key left), emulator detection is
a BypassService category, and Dexray Intercept's own bypass group never runs
alongside BypassService.
"""

from __future__ import annotations

import importlib
import re
from pathlib import Path

import pytest

_SRC = Path(__file__).resolve().parents[2] / "src" / "sandroid"

# -- TrigDroid removed -----------------------------------------------------------

_REMOVED_MODULES = (
    "sandroid.analysis.trigdroid_bypass",
    "sandroid.tui.controllers.trigdroid_controller",
    "sandroid.tui.modals.trigdroid_modal",
    "sandroid.features.trigdroid",
    "sandroid.services.trigdroid_config_service",
)

_REMOVED_NAMES = re.compile(
    r"trigdroid_bypass|TrigDroidBypass|trigdroid_controller|TrigDroidController"
    r"|trigdroid_modal|TrigDroidModal|_find_bypass_script|action_trigdroid"
    r"|trigdroid_bypass_config"
    r"|features\.trigdroid|trigdroid_config_service|TriggerExecutor"
    r"|import trigdroid|from trigdroid"
)


@pytest.mark.parametrize("module", _REMOVED_MODULES)
def test_removed_bypass_modules_are_gone(module: str) -> None:
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(module)


def test_no_source_file_references_the_removed_wrapper() -> None:
    offenders = [
        f"{path.relative_to(_SRC)}:{n}"
        for path in _SRC.rglob("*.py")
        for n, line in enumerate(path.read_text("utf-8").splitlines(), 1)
        if _REMOVED_NAMES.search(line)
    ]
    assert not offenders, offenders


# -- emulator category -----------------------------------------------------------


def test_emulator_is_a_bypass_service_category() -> None:
    from sandroid.analysis.detection_bypass import (
        EMULATOR_DETECTION_HOOKS,
        BypassService,
        EmulatorDetectionBypassManager,
    )

    svc = BypassService()
    assert svc.categories()[-1] == "emulator"
    assert svc._manager_class("emulator") is EmulatorDetectionBypassManager
    assert EmulatorDetectionBypassManager.APPLY_AT_SPAWN is True
    assert "experimental" in svc.display_name("emulator").lower()
    assert svc._flag_dict({"emulator"})["emulator"] is True
    assert svc._flag_dict({"root"})["emulator"] is False
    union = svc._union_hooks(svc.categories())
    for hook in EMULATOR_DETECTION_HOOKS:
        assert hook in union
    for hook in ("android.os.Build.FINGERPRINT", "android.os.SystemProperties.get"):
        assert hook in EMULATOR_DETECTION_HOOKS


def test_emulator_hooks_are_known_to_conflict_detection() -> None:
    from sandroid.core.known_hooks import KNOWN_TOOLS

    tool = KNOWN_TOOLS["emulator_detection_bypass"]
    assert "android.os.SystemProperties.get" in tool.java_hooks
    assert "__system_property_get" in tool.native_hooks


def test_emulator_script_is_merged_into_the_one_flag_gated_script() -> None:
    import json

    from sandroid.analysis.detection_bypass import (
        _EMULATOR_DETECTION_SCRIPT,
        BypassService,
    )

    svc = BypassService()
    flags = svc._flag_dict({"emulator"})
    src = svc._assemble_source(flags)
    # Exactly one script: the emulator body sits in its own guarded IIFE...
    assert src.count(_EMULATOR_DETECTION_SCRIPT) == 1
    assert 'registerCategory("emulator", function () {' in src
    # ...with the flag baked in at load (the paused-spawn path) and a
    # set_flags listener hook for the live flip.
    assert "var FLAGS = " + json.dumps(flags) in src
    assert "var FLAG_LISTENERS = [];" in src
    assert src.index("var FLAG_LISTENERS") < src.index(_EMULATOR_DETECTION_SCRIPT)
    # Load order: anti-anti-Frida (5) < emulator (8) < root/debug (10).
    order = svc._categories_by_priority(svc.categories())
    assert order.index("frida") < order.index("emulator") < order.index("root")
    # One Java.perform-gated Build write path, gated on FLAGS.emulator.
    assert "if (FLAGS.emulator) _emuInstall();" in _EMULATOR_DETECTION_SCRIPT
    # Java methods are only replaced through _emuHook (so flip-off reverts
    # them): one assignment there, one revert to null in _emuUninstall.
    assert _EMULATOR_DETECTION_SCRIPT.count(".implementation =") == 2
    assert "FLAGS.root" not in _EMULATOR_DETECTION_SCRIPT.replace(
        "if (f === 'TAGS' && FLAGS.root) return;", ""
    )


def test_live_emulator_toggle_says_restart(monkeypatch) -> None:
    from sandroid.analysis.detection_bypass import BypassService

    svc = BypassService()
    monkeypatch.setattr(svc, "_spotlight_running", lambda: True)
    monkeypatch.setattr(
        svc, "set_active", lambda target, paused, on_message=None: (True, "ok")
    )
    now_on, msg = svc.toggle("emulator")
    assert now_on is True
    assert "restart" in msg.lower()
    _now_on, msg = svc.toggle("root")
    assert "restart" not in msg.lower()


_NODE_HARNESS = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const out = [];
// A Java method with per-signature overloads; calling the dispatcher (what
// ``this.name(...)`` does inside a replacement) reaches the original.
function method(orig) {
    const f = function (...a) { return orig.apply(this, a); };
    const sigs = {};
    f.overload = function (...sig) {
        const key = sig.join(',');
        if (!sigs[key]) {
            sigs[key] = function (...a) { return orig.apply(this, a); };
        }
        return sigs[key];
    };
    f.sig = (...sig) => f.overload(...sig);
    return f;
}
const build = {
    FINGERPRINT: {value: 'google/sdk_gphone64_x86_64/emu64xa:16/BP22/1:userdebug/dev-keys'},
    MODEL: {value: 'sdk_gphone64_x86_64'}, MANUFACTURER: {value: 'Google'},
    BRAND: {value: 'google'}, DEVICE: {value: 'emu64xa'},
    PRODUCT: {value: 'sdk_gphone64_x86_64'}, HARDWARE: {value: 'ranchu'},
    BOARD: {value: 'goldfish_x86_64'}, TAGS: {value: 'dev-keys'},
    TYPE: {value: 'userdebug'}, ID: {value: 'BP22.250325.006'},
    DISPLAY: {value: 'sdk_gphone64_x86_64-userdebug 16 BP22.250325.006 13 dev-keys'},
    IS_EMULATOR: {value: true},
    getSerial: method(() => 'EMULATOR36X'),
};
if (process.argv[4] === 'real') {  // a real (userdebug) phone
    Object.assign(build, {
        FINGERPRINT: {value: 'google/oriole/oriole:14/AP1A/1:userdebug/release-keys'},
        MODEL: {value: 'Pixel 6'}, DEVICE: {value: 'oriole'},
        PRODUCT: {value: 'oriole'}, HARDWARE: {value: 'oriole'},
        BOARD: {value: 'oriole'}, TAGS: {value: 'release-keys'},
    });
}
const props = {'ro.kernel.qemu': '1', 'ro.product.model': 'sdk_gphone64_x86_64',
               'ro.build.tags': 'dev-keys', 'ro.debuggable': '1', 'persist.x': 'y',
               'ro.build.version.sdk': process.argv[5] || '36',
               'ro.build.version.release': '16', 'ro.build.id': 'BP22.250325.006',
               'ro.build.version.incremental': '13',
               'ro.build.flavor': 'sdk_gphone64_x86_64-userdebug',
               'ro.build.type': 'userdebug'};
if (process.argv[4] === 'real') {  // the same phone, as properties
    Object.assign(props, {'ro.product.model': 'Pixel 6', 'ro.hardware': 'oriole',
                          'ro.build.flavor': 'oriole-userdebug', 'ro.kernel.qemu': ''});
}
const sysprops = {get: method((k, d) => (k in props ? props[k] : (d === undefined ? '' : d)))};
const tm = {};
['getDeviceId', 'getSubscriberId', 'getLine1Number', 'getSimSerialNumber',
 'getNetworkOperatorName', 'getNetworkOperator', 'getPhoneType', 'getSimState']
    .forEach(n => { tm[n] = method(() => 'REAL-' + n); });
// A normal app on API 29+: identifier getters throw.
tm.getSubscriberId = method(() => { throw new Error('SecurityException'); });
const classes = {
    'android.os.Build': build,
    'android.os.Build$VERSION': {RELEASE: {value: '16'}, INCREMENTAL: {value: '13'},
                                 SDK_INT: {value: 36}},
    'android.os.SystemProperties': sysprops,
    'android.telephony.TelephonyManager': tm,
};
globalThis.Java = {perform: fn => fn(), use: n => classes[n]};
globalThis.send = m => out.push(m);
globalThis.ptr = v => ({ptr: String(v)});
const listeners = {};
const replaced = {};
globalThis.Interceptor = {
    attach: (addr, cb) => {
        listeners[addr] = cb;
        return {detach() { delete listeners[addr]; }};
    },
    replace: (addr, cb) => { replaced[addr] = cb; },
};
globalThis.NativeFunction = function (addr) {
    if (addr === '__system_property_get') {
        return (key, buf) => { buf.writeUtf8String(props[key.s] || ''); return 0; };
    }
    return () => 'REAL';
};
globalThis.Memory = {alloc: () => cstr(''), allocUtf8String: v => cstr(v)};
globalThis.NativeCallback = function (fn) { return fn; };
// The real probes fail with EACCES (13); a pass-through must hand that on.
globalThis.SystemFunction = function () { return () => ({value: 'REAL', errno: 13}); };
globalThis.NULL = 'NULL';
const modules = {app: '/data/app/x/lib/arm64/libapp.so', sys: '/vendor/lib64/libEGL_emu.so',
                 jdk: '/apex/com.android.art/lib64/libopenjdk.so',
                 webview: '/data/app/~~a/com.google.android.trichromelibrary_6/base.apk',
                 gms: '/data/user_de/0/com.google.android.gms/app_chimera/m/x/libm.so',
                 agent: '/memfd:frida-agent-64.so (deleted)'};
const LIBC = fakeModule('libc.so', '/apex/com.android.runtime/lib64/bionic/libc.so');
LIBC.findExportByName = n => n;  // fully mapped, so the module parse guard lets it through
globalThis.Process = {
    findModuleByAddress: a => ({path: modules[a]}),
    findModuleByName: () => LIBC,
    enumerateRanges: fakeRanges, pointerSize: 8, pageSize: 4096,
};
globalThis.Module = {findExportByName: (l, n) => n};
globalThis.FLAGS = {emulator: process.argv[3] === 'on', root: false};
globalThis.FLAG_LISTENERS = [];
(0, eval)(src);

function cstr(s) { return {s, readUtf8String() { return this.s; },
                           writeUtf8String(v) { this.s = v; }}; }
// The path hider replaces the export: [return value, errno] when it hid the
// path, null when the real function ran.
function callNative(sym, path, caller) {
    const fn = replaced[sym];
    if (!fn) return null;  // not installed: the real function runs
    const ctx = {returnAddress: caller, errno: 0};
    const args = sym === 'faccessat' ? [-100, cstr(path), 0, 0] : [cstr(path), 0];
    const ret = fn.apply(ctx, args);
    if (ret === 'REAL') return ctx.errno === 13 ? null : 'errno lost: ' + ctx.errno;
    return [ret, ctx.errno];
}
function callProp(key, caller) {
    const cb = listeners['__system_property_get'];
    const outBuf = cstr(props[key] || '');
    if (!cb) return [outBuf.s, null];  // not installed
    const ctx = {returnAddress: caller};
    cb.onEnter.call(ctx, [cstr(key), outBuf]);
    let rv = null;
    cb.onLeave.call(ctx, {replace: v => { rv = v.ptr; }});
    return [outBuf.s, rv];
}
const get1 = sysprops.get.sig('java.lang.String');
const get2 = sysprops.get.sig('java.lang.String', 'java.lang.String');
// Installed replacement, or the original method when none is installed.
function impl(m) { return m.implementation || m; }
function snapshot() {
    return {
        model: build.MODEL.value, fp: build.FINGERPRINT.value, tags: build.TAGS.value,
        serial: impl(build.getSerial).call(build),
        qemu: impl(get1).call(sysprops, 'ro.kernel.qemu'),
        model_prop: impl(get1).call(sysprops, 'ro.product.model'),
        debuggable: impl(get1).call(sysprops, 'ro.debuggable'),
        other: impl(get2).call(sysprops, 'persist.x', 'd'),
        qemu_def: impl(get2).call(sysprops, 'ro.kernel.qemu', 'd'),
        line1: impl(tm.getLine1Number.sig()).call(tm),
        imei: impl(tm.getDeviceId.sig()).call(tm),
        imsi: (() => { try { return impl(tm.getSubscriberId.sig()).call(tm); }
                       catch (e) { return '' + e.message; } })(),
        display: build.DISPLAY.value,
        type_build: build.TYPE.value,
        type_prop: impl(get1).call(sysprops, 'ro.build.type'),
        is_emulator: build.IS_EMULATOR.value,
        flavor_prop: callProp('ro.build.flavor', 'app'),
        pipe_webview: callNative('access', '/dev/qemu_pipe', 'webview'),
        pipe_gms: callNative('access', '/dev/qemu_pipe', 'gms'),
        pipe_agent: callNative('access', '/dev/qemu_pipe', 'agent'),
        pipe_app: callNative('access', '/dev/qemu_pipe', 'app'),
        pipe_java: callNative('faccessat', '/dev/socket/qemud', 'jdk'),
        pipe_sys: callNative('access', '/dev/goldfish_pipe', 'sys'),
        rc_app: callNative('fopen', '/init.ranchu.rc', 'app'),
        plain_app: callNative('access', '/data/local/tmp/x', 'app'),
        prop_app: callProp('ro.kernel.qemu', 'app'),
        prop_sys: callProp('ro.kernel.qemu', 'sys'),
    };
}
// What the script has hooked right now (natives + replaced Java methods).
function installed() {
    const java = [build.getSerial, get1, get2, tm.getLine1Number.sig(),
                  tm.getDeviceId.sig()].filter(m => m.implementation).length;
    return {natives: Object.keys(listeners).length + Object.keys(replaced).length,
            java};
}
const result = {installedAtLoad: installed(), load: snapshot()};
globalThis.FLAGS.emulator = !globalThis.FLAGS.emulator;
FLAG_LISTENERS.forEach(l => l(globalThis.FLAGS));
result.flipped = snapshot();
result.installedAfterFlip = installed();
console.log(JSON.stringify(result));
"""


def _run_emulator_harness(
    tmp_path: Path, flag_at_load: str, device: str = "emulator", sdk: str = "36"
) -> dict:
    import json
    import shutil
    import subprocess

    from sandroid.analysis.detection_bypass import (
        _EMULATOR_DETECTION_SCRIPT,
        _PREAMBLE_HELPERS_JS,
    )

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed; JS behaviour check skipped")
    script = tmp_path / "emulator.js"
    script.write_text(_PREAMBLE_HELPERS_JS + _EMULATOR_DETECTION_SCRIPT)
    harness = tmp_path / "harness.js"
    harness.write_text(_NODE_FAKE_ELF + _NODE_HARNESS)
    proc = subprocess.run(
        [node, str(harness), str(script), flag_at_load, device, sdk],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


_SPOOFED = {
    "model": "Pixel 8 Pro",  # API 36: a Pixel that really runs Android 16
    "fp": "google/husky/husky:16/BP22.250325.006/13:user/release-keys",
    "tags": "release-keys",
    "serial": "2B111FDH2004QG",
    "qemu": "",
    "model_prop": "Pixel 8 Pro",
    "debuggable": "1",  # ro.debuggable is the root category's, not ours
    "other": "y",
    "qemu_def": "d",
    "line1": "",
    "imei": "358813084172653",
    "imsi": "SecurityException",  # what a real phone does on API 29+
    "display": "BP22.250325.006",
    "type_build": "user",
    "type_prop": "user",
    "is_emulator": False,
    "flavor_prop": ["husky-user", "10"],
    "pipe_webview": None,  # updatable system code is not the app
    "pipe_gms": None,
    "pipe_agent": None,  # nor is a memfd module (the frida agent)
    "pipe_app": [-1, 2],  # -1 with errno ENOENT, like a missing file
    "pipe_java": [-1, 2],  # File.exists() via libopenjdk counts as the app
    "pipe_sys": None,  # the emulator's own graphics stack keeps its pipe
    "rc_app": ["NULL", 2],
    "plain_app": None,
    "prop_app": ["", "0"],
    "prop_sys": ["1", None],
}
_REAL = {
    "model": "sdk_gphone64_x86_64",
    "fp": "google/sdk_gphone64_x86_64/emu64xa:16/BP22/1:userdebug/dev-keys",
    "tags": "dev-keys",
    "serial": "EMULATOR36X",
    "qemu": "1",
    "model_prop": "sdk_gphone64_x86_64",
    "debuggable": "1",
    "other": "y",
    "qemu_def": "1",
    "line1": "REAL-getLine1Number",
    "imei": "REAL-getDeviceId",
    "imsi": "SecurityException",
    "display": "sdk_gphone64_x86_64-userdebug 16 BP22.250325.006 13 dev-keys",
    "type_build": "userdebug",
    "type_prop": "userdebug",
    "is_emulator": True,
    "flavor_prop": ["sdk_gphone64_x86_64-userdebug", None],
    "pipe_webview": None,
    "pipe_gms": None,
    "pipe_agent": None,
    "pipe_app": None,
    "pipe_java": None,
    "pipe_sys": None,
    "rc_app": None,
    "plain_app": None,
    "prop_app": ["1", None],
    "prop_sys": ["1", None],
}


def test_emulator_script_applies_at_load_and_restores_on_flag_off(tmp_path) -> None:
    """Armed before Start: baked FLAGS.emulator spoofs from the first read."""
    result = _run_emulator_harness(tmp_path, "on")
    # 1 property listener + the path hider's 10 probe replacements.
    assert result["installedAtLoad"] == {"natives": 11, "java": 5}
    assert result["load"] == _SPOOFED
    assert result["flipped"] == _REAL
    # Flip-off reverts the Java replacements and detaches the property
    # listener; only the shared path-hider replacements stay (flag-gated).
    assert result["installedAfterFlip"] == {"natives": 10, "java": 0}


def test_emulator_script_is_inert_until_flag_flips_on(tmp_path) -> None:
    """Off at load: nothing changes until set_flags turns it on live."""
    result = _run_emulator_harness(tmp_path, "off")
    # Off at load: nothing is hooked (no always-on cost, no telephony clash).
    assert result["installedAtLoad"] == {"natives": 0, "java": 0}
    assert result["load"] == _REAL
    assert result["flipped"] == _SPOOFED


def test_emulator_script_never_relabels_a_real_device(tmp_path) -> None:
    """Build.* is replaced as one profile only when it shows an emulator."""
    result = _run_emulator_harness(tmp_path, "on", device="real")
    assert result["load"]["model"] == "Pixel 6"
    assert result["load"]["tags"] == "release-keys"
    # A userdebug phone: Build.TYPE and ro.build.type agree (both untouched).
    assert result["load"]["type_build"] == "userdebug"
    assert result["load"]["type_prop"] == "userdebug"
    assert result["load"]["flavor_prop"] == ["oriole-userdebug", None]


# -- Dexray bypass group <-> BypassService mutual exclusion ----------------------

#: The user-facing choice both refusals must offer (verbatim from the spec).
BYPASS_CONFLICT_CHOICE_TEXT = (
    "choose one: Dexray's bypass group or the Bypass (b) categories"
)


@pytest.fixture
def bypass_service(monkeypatch):
    """A fresh BypassService that the Dexray side also sees."""
    import sandroid.analysis.detection_bypass as db

    svc = db.BypassService()
    monkeypatch.setattr(db, "get_bypass_service", lambda: svc)
    monkeypatch.setattr(svc, "_spotlight_running", lambda: False)
    return svc


def _dexray_monitor(bypass_hooks: bool, telephony_hooks: bool = False):
    import types

    from sandroid.analysis.malwaremonitor import MalwareMonitor

    mm = MalwareMonitor.__new__(MalwareMonitor)
    mm.available = True
    mm.running = False
    mm.last_error = None
    mm._accept_messages = False
    mm._bypass_claims = []
    mm._owns_session = False
    mm._spawned_at = None
    mm.hook_config = {
        "aes_hooks": True,
        "bypass_hooks": bypass_hooks,
        "telephony_hooks": telephony_hooks,
    }
    mm.reached_setup = False
    toolbox = types.SimpleNamespace(malware_monitor_running=False)
    mm._get_toolbox = lambda: toolbox
    mm._check_and_warn_hook_conflicts = lambda: None
    mm._run_interactive_configuration = lambda: True
    mm._snapshot_manager = types.SimpleNamespace(discard_snapshot=lambda tb: None)

    def _decided() -> bool:
        mm._decision = types.SimpleNamespace(owns_spawn=False)
        return True

    def _setup_reached(toolbox, will_spawn=False):
        mm.reached_setup = True
        raise RuntimeError("stop here: no device in tests")

    mm._decide_start = _decided
    mm._create_pre_analysis_snapshot = _setup_reached
    return mm


def test_dexray_bypass_group_refused_while_a_b_category_is_armed(
    bypass_service,
) -> None:
    from sandroid.analysis.detection_bypass import BYPASS_CONFLICT_CHOICE

    now_on, _msg = bypass_service.toggle("root")  # app not running: arm only
    assert now_on is True
    mm = _dexray_monitor(bypass_hooks=True)

    assert mm.start_monitoring() is False
    assert BYPASS_CONFLICT_CHOICE in mm.last_error
    assert "Root" in mm.last_error
    assert mm.reached_setup is False  # refused before any snapshot/session
    assert bypass_service.exclusive_conflict() is None  # nothing claimed


def test_dexray_without_its_bypass_group_is_not_affected(bypass_service) -> None:
    bypass_service.toggle("root")
    mm = _dexray_monitor(bypass_hooks=False)

    assert mm.start_monitoring() is False  # our stub stops it at setup
    assert mm.reached_setup is True
    assert "choose one" not in (mm.last_error or "")
    assert bypass_service.exclusive_conflict() is None


def test_b_categories_refused_while_dexray_bypass_group_runs(
    bypass_service, monkeypatch
) -> None:
    import sandroid.analysis.detection_bypass as db

    mm = _dexray_monitor(bypass_hooks=True)
    assert mm._claim_bypass_exclusivity() is True

    # Arming (b chord), starting (Ctrl+P / AI), the live path and Start with
    # armed categories are all refused with the same choice.
    now_on, msg = bypass_service.toggle("emulator")
    assert now_on is False
    assert BYPASS_CONFLICT_CHOICE_TEXT in msg
    assert bypass_service.armed_categories() == []
    ok, msg = bypass_service.start("ssl")
    assert ok is False
    assert BYPASS_CONFLICT_CHOICE_TEXT in msg
    ok, msg = bypass_service.start_many(["root", "frida"])
    assert ok is False
    assert BYPASS_CONFLICT_CHOICE_TEXT in msg

    class _NoSpawn:
        def spawn_app_paused(self, package):
            raise AssertionError("must refuse before spawning")

    monkeypatch.setattr(db, "get_spotlight_service", _NoSpawn)
    monkeypatch.setattr("sandroid.services.get_spotlight_service", _NoSpawn)
    ok, msg = bypass_service.apply_to_fresh_spawn("org.example", ["root"])
    assert ok is False
    assert BYPASS_CONFLICT_CHOICE_TEXT in msg
    ok, msg = bypass_service.apply_to_fresh_spawn_with_retry("org.example", ["root"])
    assert ok is False
    assert BYPASS_CONFLICT_CHOICE_TEXT in msg
    # Turning everything off is never refused (checked before any Frida work).
    assert bypass_service.exclusive_conflict() is not None

    class _IdleJobManager:
        def is_paused(self) -> bool:
            return False

    monkeypatch.setattr(
        "sandroid.core.toolbox.Toolbox.get_frida_job_manager", _IdleJobManager
    )
    monkeypatch.setattr(bypass_service, "_is_job_live", lambda jm: False)
    assert bypass_service.set_active(set(), paused=False) == (True, "All bypasses off")

    # Dexray stops (or a failed start aborts): the b categories are free.
    mm._abort_start(mm._get_toolbox())
    assert bypass_service.exclusive_conflict() is None
    now_on, _msg = bypass_service.toggle("emulator")
    assert now_on is True


def test_a_dropped_dexray_monitor_releases_its_claim(bypass_service) -> None:
    import gc

    mm = _dexray_monitor(bypass_hooks=True)
    assert mm._claim_bypass_exclusivity() is True
    assert bypass_service.exclusive_conflict() is not None
    del mm
    gc.collect()
    assert bypass_service.exclusive_conflict() is None


def test_hook_editor_labels_the_dexray_bypass_group_as_conflicting() -> None:
    from sandroid.analysis.hook_config import HOOK_GROUPS

    assert "Bypass (b)" in HOOK_GROUPS["bypass"]["name"]
    assert HOOK_GROUPS["bypass"]["hooks"] == ["bypass_hooks"]


# -- Frida 17 API guard ------------------------------------------------------------

#: Static APIs Frida 17 removed: a hook using them throws inside its ``try``
#: and silently never installs (root's native su hiding did, on 17.10).
_FRIDA16_STATIC_API = re.compile(
    r"\bModule\.(?:findExportByName|getExportByName|findBaseAddress"
    r"|getBaseAddress|enumerate\w+)\(|\bMemory\.(?:read|write)\w*\("
)


def _merged_bundle(monkeypatch, on=None) -> str:
    """The merged script with ``on`` (default: every category) baked in."""
    import sandroid.analysis.detection_bypass as db

    monkeypatch.setattr(db, "_java_bridge_prelude", lambda: "")
    svc = db.BypassService()
    on = svc.categories() if on is None else on
    return svc._assemble_source(svc._flag_dict(on))


def test_merged_bundle_has_no_frida16_static_api_text(monkeypatch) -> None:
    src = _merged_bundle(monkeypatch)
    code = "\n".join(line.split("//", 1)[0] for line in src.splitlines())
    assert not _FRIDA16_STATIC_API.findall(code)


#: Fake process memory and ELF modules for node harnesses: a NativePointer
#: stand-in (P) whose reads fault like Frida's (throw on unmapped or
#: unreadable bytes), a range list, and 64-bit ELF images laid out like a
#: linker-mapped library: an R segment (header, program headers, dynsym,
#: dynstr, GNU hash) at 0, a hole at 0x1000-0x3000, an RW segment (dynamic)
#: at 0x3000. A module's parse methods record every parse; a parse of a
#: module that is not fully mapped is what SIGSEGVs the agent on a device.
_NODE_FAKE_ELF = r"""
const MEM = { ranges: [] };
const MODULES = [];
const PARSES = [];
function memSet(b, size, prot, bytes) {
    MEM.ranges = MEM.ranges.filter(r => r.e <= b || r.b >= b + size);
    if (prot !== null) MEM.ranges.push({ b, e: b + size, prot, bytes: bytes || null });
    MEM.ranges.sort((x, y) => x.b - y.b);
}
function memRead(a, n) {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
        const x = a + i;
        const r = MEM.ranges.find(q => q.b <= x && x < q.e);
        if (!r || r.prot[0] !== 'r') throw new Error('access violation accessing 0x' + x.toString(16));
        out[i] = r.bytes && x - r.b < r.bytes.length ? r.bytes[x - r.b] : 0;
    }
    for (const m of MODULES) if (m.base.a === a) { m.headerReads++; }
    return out;
}
class P {
    constructor(a) { this.a = Number(a); }
    add(n) { return new P(this.a + (n instanceof P ? n.a : Number(n))); }
    sub(n) { return new P(this.a - (n instanceof P ? n.a : Number(n))); }
    compare(o) { const b = o instanceof P ? o.a : Number(o); return this.a < b ? -1 : (this.a > b ? 1 : 0); }
    equals(o) { return this.compare(o) === 0; }
    isNull() { return this.a === 0; }
    toString() { return '0x' + this.a.toString(16); }
    toJSON() { return this.toString(); }
    toInt32() { return this.a | 0; }
    readU8() { return memRead(this.a, 1)[0]; }
    readU16() { const b = memRead(this.a, 2); return b[0] | (b[1] << 8); }
    readU32() { const b = memRead(this.a, 4); return (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0; }
    readU64() { const lo = this.readU32(), hi = this.add(4).readU32(); return { toNumber: () => hi * 4294967296 + lo }; }
    readPointer() { return new P(this.readU64().toNumber()); }
    readByteArray(n) { return memRead(this.a, n).slice().buffer; }
}
function fakeRanges(spec) {
    const want = typeof spec === 'string' ? spec : (spec && spec.protection) || '---';
    return MEM.ranges.filter(r => [...want].every(c => c === '-' || r.prot.indexOf(c) !== -1))
        .map(r => ({ base: new P(r.b), size: r.e - r.b, protection: r.prot }));
}
function elfImage(o) {
    const r = new Uint8Array(0x1000), rw = new Uint8Array(0x1000);
    const dv = new DataView(r.buffer), dw = new DataView(rw.buffer);
    const u64 = (v, off, val) => { v.setUint32(off, val % 4294967296, true); v.setUint32(off + 4, Math.floor(val / 4294967296), true); };
    r.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
    if (o.magic) r.set([...o.magic].map(c => c.charCodeAt(0)));
    dv.setUint16(16, 3, true); dv.setUint16(18, 0xb7, true); dv.setUint32(20, 1, true);
    u64(dv, 32, 0x40); dv.setUint16(52, 64, true); dv.setUint16(54, 56, true);
    dv.setUint16(56, o.xom ? 4 : 3, true);
    const ph = (i, type, flags, off, vaddr, size) => {
        const b = 0x40 + i * 56;
        dv.setUint32(b, type, true); dv.setUint32(b + 4, flags, true); u64(dv, b + 8, off);
        u64(dv, b + 16, vaddr); u64(dv, b + 24, vaddr); u64(dv, b + 32, size); u64(dv, b + 40, size);
        u64(dv, b + 48, 0x1000);
    };
    ph(0, 1, 5, 0, 0, 0x1000);              // PT_LOAD r-x
    ph(1, 1, 6, 0x1000, 0x3000, 0x1000);    // PT_LOAD rw-
    ph(2, 2, 6, 0x1000, 0x3000, 6 * 16);    // PT_DYNAMIC
    if (o.xom) ph(3, 1, 5, 0x2000, 0x1000, 0x2000);  // PT_LOAD r-x in the hole, mapped --x
    const names = (o.exports || []).concat(o.symbols || []);
    let str = 1;
    names.forEach((n, i) => {
        const e = 0x200 + (i + 1) * 24;
        dv.setUint32(e, str, true); r[e + 4] = 0x12; dv.setUint16(e + 6, 1, true); u64(dv, e + 8, 0x100 + i * 4);
        for (const ch of Buffer.from(n + '\0')) r[0x600 + str++] = ch;
    });
    const N = names.length;
    dv.setUint32(0x900, 1, true); dv.setUint32(0x904, 1, true); dv.setUint32(0x908, 1, true); dv.setUint32(0x90c, 6, true);
    dv.setUint32(0x918, N ? 1 : 0, true);
    for (let i = 0; i < N; i++) dv.setUint32(0x91c + i * 4, i === N - 1 ? 1 : 0, true);
    const dyn = [[5, o.strtab === undefined ? 0x600 : o.strtab], [6, 0x200], [10, str], [11, 24], [0x6ffffef5, 0x900], [0, 0]];
    dyn.forEach(([t, v], i) => { u64(dw, i * 16, t); u64(dw, i * 16 + 8, v); });
    return { r, rw };
}
let NEXT_BASE = 0x7000000000;
// state: 'healthy' | 'partial' (RW segment never mapped) | 'loading' (the
// linker's PROT_NONE reservation not yet overmapped) | 'headerless'.
// o.hole: '---' (PROT_NONE padding between segments, default) or 'none'.
function fakeModule(name, path, o) {
    o = o || {};
    const b = NEXT_BASE; NEXT_BASE += 0x100000;
    const img = elfImage(o);
    const names = (o.exports || []);
    const syms = names.concat(o.symbols || []);
    const m = { name, path, base: new P(b), size: 0x4000, state: null, headerReads: 0, visible: true };
    m.setState = s => {
        m.state = s;
        memSet(b, 0x4000, null);
        if (s !== 'headerless') memSet(b, 0x1000, 'r-x', img.r);
        if (s === 'loading') memSet(b + 0x1000, 0x3000, '---');
        if (s === 'healthy' || s === 'headerless') {
            if (o.xom) memSet(b + 0x1000, 0x2000, '--x');
            else if ((o.hole || '---') === '---') memSet(b + 0x1000, 0x2000, '---');
            memSet(b + 0x3000, 0x1000, 'rw-', img.rw);
        }
    };
    const parse = kind => {
        PARSES.push({ module: name, kind, state: m.state, checked: m.headerReads > 0 });
    };
    const addr = n => new P(b + 0x100 + Math.max(syms.indexOf(n), 0) * 4);
    m.findExportByName = n => {
        parse('findExportByName');
        return (o.anyExport || names.indexOf(n) !== -1) ? addr(n) : null;
    };
    m.enumerateExports = () => { parse('enumerateExports'); return names.map(n => ({ type: 'function', name: n, address: addr(n) })); };
    m.enumerateSymbols = () => { parse('enumerateSymbols'); return syms.map(n => ({ name: n, address: addr(n) })); };
    m.addr = addr;
    m.setState(o.state || 'healthy');
    MODULES.push(m);
    return m;
}
"""

_NODE_GUARD = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const banned = [];
const sent = [];
function deep(name) {
    const target = function () {};
    return new Proxy(target, {
        get(t, k) {
            if (k === Symbol.toPrimitive) return () => 0;
            if (k === 'toString' || k === 'valueOf') return () => '';
            if (k === 'then') return undefined;
            if (k === 'length') return 0;
            if (k === Symbol.iterator) return function* () {};
            return deep(name + '.' + String(k));
        },
        set() { return true; },
        apply() { return deep(name + '()'); },
        construct() { return deep('new ' + name); },
        has() { return true; },
    });
}
function banning(objName, keys) {
    const real = deep(objName);
    return new Proxy(real, {
        get(t, k) {
            if (keys.includes(String(k))) {
                return function () { banned.push(objName + '.' + String(k)); throw new Error('banned static API ' + objName + '.' + String(k)); };
            }
            return real[k];
        },
    });
}
globalThis.Module = banning('Module', ['findExportByName', 'getExportByName', 'findBaseAddress', 'getBaseAddress', 'enumerateExports', 'enumerateImports', 'enumerateSymbols', 'ensureInitialized']);
globalThis.Memory = banning('Memory', ['readUtf8String', 'writeUtf8String', 'readCString', 'readUtf16String', 'writeUtf16String', 'readAnsiString', 'writeAnsiString', 'readPointer', 'writePointer', 'readByteArray', 'writeByteArray', 'readU8', 'readS32', 'readU32', 'writeU8', 'writeS32', 'writeU32']);
for (const g of ['Java', 'Stalker', 'Thread', 'DebugSymbol', 'ObjC', 'Script', 'Socket', 'File', 'Kernel', 'ApiResolver', 'ModuleMap', 'Instruction', 'Backtracer', 'hexdump', 'recv', 'Arm64Relocator', 'X86Relocator', 'Arm64Writer', 'X86Writer']) globalThis[g] = deep(g);
globalThis.Java = new Proxy(deep('Java'), { get(t, k) { if (k === 'perform' || k === 'performNow') return fn => { try { fn(); } catch (e) { sent.push({javaError: '' + e}); } }; if (k === 'available') return true; return t[k]; } });
globalThis.ptr = () => deep('ptr');
globalThis.NULL = 'NULL';
// Exports resolve to their names (the 64 aliases to the same function, as
// on 64-bit bionic); replacements are recorded so the shared path hider can
// be driven below, and a second replace of one address throws like Frida.
const listeners = {};  // export -> attached callbacks
const ALIASES = { fopen64: 'fopen', stat64: 'stat', lstat64: 'lstat', fstatat64: 'fstatat' };
const replaced = {};
const attached = [];
// Every library is one fully mapped fake ELF, so the module parse guard lets
// _findExport through (its refusals are covered by the module-guard tests).
const LIBC = fakeModule('libc.so', '/apex/com.android.runtime/lib64/bionic/libc.so');
LIBC.findExportByName = n => ALIASES[n] || n;
globalThis.Process = new Proxy(deep('Process'), { get(t, k) {
    if (k === 'findModuleByName') return () => LIBC;
    if (k === 'findModuleByAddress') return () => ({ path: '/data/app/x/lib/arm64/libapp.so' });
    if (k === 'enumerateRanges') return fakeRanges;
    if (k === 'pointerSize') return 8;
    if (k === 'pageSize') return 4096;
    return t[k];
} });
globalThis.Interceptor = new Proxy(deep('Interceptor'), { get(t, k) {
    if (k === 'replace') return (addr, cb) => {
        if (addr in replaced) throw new Error('already replaced');
        replaced[addr] = cb;
    };
    if (k === 'attach') return (addr, cb) => {
        attached.push(String(addr));
        (listeners[addr] = listeners[addr] || []).push(cb);
        return deep('listener');
    };
    return t[k];
} });
globalThis.NativeFunction = function () { return () => 'REAL'; };
globalThis.NativeCallback = function (fn) { return fn; };
globalThis.SystemFunction = function () { return () => ({ value: 'REAL', errno: 13 }); };
// argv[3] === 'cmodule': a CModule that records its symbols and hands out
// named replacements (the C itself is validated by cc and on the device).
const cmodules = [];
if (process.argv[3] === 'cmodule') {
    globalThis.CModule = function (src, symbols) {
        cmodules.push(Object.keys(symbols));
        return new Proxy({}, { get: (t, k) => 'C:' + String(k) });
    };
}
globalThis.int64 = () => deep('int64'); globalThis.uint64 = () => deep('uint64');
globalThis.send = m => sent.push(m);
globalThis.rpc = { exports: {} };
globalThis.setTimeout = () => 0; globalThis.setInterval = () => 0; globalThis.setImmediate = () => 0;
globalThis.clearTimeout = () => {}; globalThis.clearInterval = () => {};
(0, eval)(src);
if (rpc.exports.setFlags) rpc.exports.setFlags({});
function probe(sym, path) {
    const ctx = { returnAddress: 'app', errno: 0 };
    const p = { readUtf8String: () => path };
    const args = (sym === 'faccessat' || sym === 'fstatat') ? [-100, p, 0, 0] : [p, 0];
    const ret = replaced[sym].apply(ctx, args);
    if (ret === 'REAL') return ctx.errno === 13 ? 'REAL' : 'errno lost: ' + ctx.errno;
    return [ret, ctx.errno];
}
// Native hooks the load itself installed (before any setFlags).
const atLoad = { attached: attached.slice(), replaced: Object.keys(replaced) };
const probes = {};
for (const flag of (typeof replaced.access === 'function' ? [true, false] : [])) {
    rpc.exports.setFlags({ root: flag, emulator: false });
    for (const sym of ['access', 'faccessat', 'fopen', 'stat', 'lstat', 'fstatat']) {
        probes[sym + ':' + flag] = [probe(sym, '/system/xbin/su'), probe(sym, '/data/local/tmp/x')];
    }
}
// Root's property listener: what an app reads for a key whose real value
// is `value` ('' = the device does not set it).
function prop(key, value) {
    const out = { s: value, readUtf8String() { return this.s; }, writeUtf8String(v) { this.s = v; } };
    for (const cb of listeners['__system_property_get'] || []) {
        const ctx = { returnAddress: 'app' };
        cb.onEnter.call(ctx, [{ readUtf8String: () => key }, out]);
        cb.onLeave.call(ctx, { replace() {} });
    }
    return out.s;
}
rpc.exports.setFlags({ root: true, emulator: false });
const props = {
    debuggableUnset: prop('ro.debuggable', ''), debuggableOn: prop('ro.debuggable', '1'),
    debuggableOff: prop('ro.debuggable', '0'), secureUnset: prop('ro.secure', ''),
    secureOff: prop('ro.secure', '0'), secureOn: prop('ro.secure', '1'),
};
const hiderErrors = sent.filter(m => m && m.type === 'debug' && ('' + m.hook).indexOf('path-hider') === 0);
console.log(JSON.stringify({banned, mergeErrors: sent.filter(m => m && m.merge_error), probes, atLoad, attachedAll: attached, hiderErrors, props, cmodules,
    modes: sent.filter(m => m && m.type === 'info' && /^(path-hider|proc-filter):(cmodule|js)$/.test(m.hook)).map(m => m.hook),
    replacedBy: Object.fromEntries(Object.entries(replaced).map(([k, v]) => [k, typeof v === 'function' ? 'js' : v]))}));
"""


def _run_guard(tmp_path: Path, monkeypatch, on=None, mode: str = "") -> dict:
    """Run the merged bundle in node (Frida/Java mocked) and report."""
    import json
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed; JS behaviour check skipped")
    bundle = tmp_path / "merged.js"
    bundle.write_text(_merged_bundle(monkeypatch, on))
    guard = tmp_path / "guard.js"
    guard.write_text(_NODE_FAKE_ELF + _NODE_GUARD)
    proc = subprocess.run(
        [node, str(guard), str(bundle), mode],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_merged_bundle_calls_no_frida16_static_api(tmp_path, monkeypatch) -> None:
    """Run every category in node with the removed statics throwing."""
    result = _run_guard(tmp_path, monkeypatch)
    assert result["banned"] == []
    assert result["mergeErrors"] == []
    # Root's native su hiding is installed (one replacement per probe):
    # a su path fails like a missing file, everything else runs for real.
    for sym, fail in (
        ("access", -1),
        ("faccessat", -1),
        ("fopen", "NULL"),
        ("stat", -1),  # stat("/system/bin/su") was still 0 on the device
        ("lstat", -1),
        ("fstatat", -1),
    ):
        assert result["probes"][f"{sym}:true"] == [[fail, 2], "REAL"], sym
        assert result["probes"][f"{sym}:false"] == ["REAL", "REAL"], sym
    # fopen64/stat64/... alias fopen/stat: replaced once, no "already replaced".
    assert result["hiderErrors"] == []


#: The telephony refusal (Dexray's telephony_hooks vs the emulator category).
TELEPHONY_CHOICE_TEXT = (
    "choose one: Dexray's telephony hooks or the Emulator bypass (b 6)"
)


def test_dexray_telephony_hooks_refused_while_emulator_is_armed(
    bypass_service,
) -> None:
    bypass_service.toggle("emulator")
    mm = _dexray_monitor(bypass_hooks=False, telephony_hooks=True)

    assert mm.start_monitoring() is False
    assert TELEPHONY_CHOICE_TEXT in mm.last_error
    assert mm.reached_setup is False
    assert mm._bypass_claims == []


def test_dexray_telephony_hooks_only_block_the_emulator_category(
    bypass_service,
) -> None:
    bypass_service.toggle("root")  # root does not touch TelephonyManager
    mm = _dexray_monitor(bypass_hooks=False, telephony_hooks=True)
    assert mm._claim_bypass_exclusivity() is True

    now_on, msg = bypass_service.toggle("emulator")
    assert now_on is False
    assert TELEPHONY_CHOICE_TEXT in msg
    assert bypass_service.toggle("ssl")[0] is True  # other categories are fine
    ok, msg = bypass_service.start("emulator")
    assert ok is False
    assert TELEPHONY_CHOICE_TEXT in msg

    mm._release_bypass_exclusivity()
    assert bypass_service.toggle("emulator")[0] is True


def test_claims_are_per_token_not_per_owner(bypass_service) -> None:
    """A headless and a TUI MalwareMonitor never release each other's claim."""
    headless = _dexray_monitor(bypass_hooks=True)
    tui = _dexray_monitor(bypass_hooks=True)
    assert headless._claim_bypass_exclusivity() is True
    assert tui._claim_bypass_exclusivity() is True
    assert headless._bypass_claims != tui._bypass_claims

    headless._release_bypass_exclusivity()
    assert bypass_service.exclusive_conflict(["root"]) is not None  # tui's
    tui._release_bypass_exclusivity()
    assert bypass_service.exclusive_conflict(["root"]) is None


@pytest.mark.parametrize(
    ("sdk", "model", "device"),
    [
        ("25", "Pixel", "sailfish"),
        ("28", "Pixel 3", "blueline"),
        ("33", "Pixel 4 XL", "coral"),
        ("34", "Pixel 8 Pro", "husky"),
    ],
)
def test_emulator_profile_matches_the_real_api_level(
    tmp_path, sdk, model, device
) -> None:
    """No coral on Android 14+: the Pixel really ran that Android version."""
    result = _run_emulator_harness(tmp_path, "on", sdk=sdk)
    assert result["load"]["model"] == model
    assert result["load"]["fp"].startswith(f"google/{device}/{device}:16/")
    assert result["load"]["flavor_prop"][0] == f"{device}-user"


def test_refusals_say_how_to_resolve(bypass_service) -> None:
    mm = _dexray_monitor(bypass_hooks=True)
    assert mm._claim_bypass_exclusivity() is True
    _now_on, msg = bypass_service.toggle("root")
    assert "stop Dexray Intercept (m)" in msg
    mm._release_bypass_exclusivity()

    bypass_service.toggle("root")
    other = _dexray_monitor(bypass_hooks=True)
    assert other._claim_bypass_exclusivity() is False
    assert "turn them off with b" in other.last_error


def test_claim_of_a_dead_dexray_job_is_dropped(bypass_service) -> None:
    """The app died without m: its job/session is gone, so is the claim."""
    import types

    mm = _dexray_monitor(bypass_hooks=True)
    assert mm._claim_bypass_exclusivity() is True
    job = types.SimpleNamespace(state="running")
    session = {"up": True}
    mm._job_id = "job-1"
    mm.job_manager = types.SimpleNamespace(
        jobs={"job-1": job}, has_active_session=lambda: session["up"]
    )
    assert bypass_service.exclusive_conflict(["root"]) is not None
    job.state = "initialized"  # still loading: alive
    assert bypass_service.exclusive_conflict(["root"]) is not None
    session["up"] = False  # the app died
    assert bypass_service.exclusive_conflict(["root"]) is None
    assert bypass_service.toggle("root")[0] is True


def test_status_bar_shows_every_category_including_emulator(
    bypass_service, monkeypatch
) -> None:
    """The glance listed only the first five: emulator-only showed nothing."""
    from sandroid.tui.widgets.status_bar import StatusBar

    bypass_service.toggle("emulator")
    bypass_service.toggle("root")
    import types

    from sandroid.core.toolbox import Toolbox

    # No device layer: no device manager (adb devices / getprop) or APK list.
    no_devices = types.SimpleNamespace(active_device=None, device_count=0)
    monkeypatch.setattr(Toolbox, "get_device_manager", lambda: no_devices)
    monkeypatch.setattr(Toolbox, "get_forensic_apks", list)
    # No spotlight app (its PID/paused reads would ask for a JobManager).
    nothing = lambda *a: None  # noqa: E731
    no_app = types.SimpleNamespace(
        get_app_tuple=nothing,
        get_pid=nothing,
        is_app_paused=lambda: False,
        get_effective_package=nothing,
    )
    monkeypatch.setattr(
        "sandroid.tui.widgets.status_bar.get_spotlight_service", lambda: no_app
    )
    bar = StatusBar()
    monkeypatch.setattr(bar, "_schedule_frida_check", lambda: None)
    # Mitmproxy host-IP lookup asks the device whether it is an emulator.
    monkeypatch.setattr(bar, "_read_capture_state", lambda: None)
    monkeypatch.setattr(bar, "_schedule_frida_version_check", lambda: None)
    bar.update_from_toolbox()
    assert bar.bypass_categories == ["root", "emulator"]  # display order
    assert any("bypass root, emulator" in str(t) for t in bar._segments())


def test_unrelated_bypass_load_does_not_block_a_dexray_claim(bypass_service) -> None:
    """Only an in-flight load of a claimed category refuses the claim."""
    assert bypass_service._mutate_lock.acquire(blocking=False)
    try:
        bypass_service._mutating = frozenset({"ssl"})
        telephony = _dexray_monitor(bypass_hooks=False, telephony_hooks=True)
        assert telephony._claim_bypass_exclusivity() is True  # emulator only
        group = _dexray_monitor(bypass_hooks=True)
        assert group._claim_bypass_exclusivity() is False  # ssl is in flight
        assert "in progress" in group.last_error
    finally:
        bypass_service._mutating = frozenset()
        bypass_service._mutate_lock.release()


def test_stopping_dexray_frees_b_before_the_result_export(bypass_service) -> None:
    """Bypass (b) works during the export / revert prompt after m stops."""
    import types

    mm = _dexray_monitor(bypass_hooks=True)
    assert mm._claim_bypass_exclusivity() is True
    seen = []
    mm.running = True
    mm._unregister_hooks_from_toolbox = lambda: None
    mm._cleanup_frida_job = lambda: None
    mm.profiler = object()
    mm._collect_and_export_results = lambda tb: seen.append(
        bypass_service.exclusive_conflict(["root"])
    )
    mm._prompt_snapshot_revert = lambda tb: None
    mm._snapshot_manager = types.SimpleNamespace(discard_snapshot=lambda tb: None)

    mm.stop_monitoring()
    assert seen == [None]


#: libc exports only non-SSL categories hook.
_NON_SSL_NATIVE = {
    "read",
    "open",
    "openat",
    "close",
    "strstr",
    "exit",
    "_exit",
    "abort",
    "access",
    "faccessat",
    "fopen",
    "fopen64",
    "stat",
    "lstat",
    "fstatat",
    "__system_property_get",
}


def test_ssl_only_session_installs_only_ssl_hooks(tmp_path, monkeypatch) -> None:
    """A paused SSL-only spawn crashed in perfetto_hprof: the merged script
    installed every category's native hooks (frida/debug ``read``) although
    only SSL was on. Categories install only when their flag is on.
    """
    result = _run_guard(tmp_path, monkeypatch, on=["ssl"])
    hooked = set(result["atLoad"]["attached"]) | set(result["atLoad"]["replaced"])
    assert not hooked & _NON_SSL_NATIVE, hooked & _NON_SSL_NATIVE
    assert result["mergeErrors"] == []


def test_nothing_on_installs_nothing(tmp_path, monkeypatch) -> None:
    result = _run_guard(tmp_path, monkeypatch, on=[])
    assert result["atLoad"] == {"attached": [], "replaced": []}


def test_no_category_ever_hooks_libc_read(tmp_path, monkeypatch) -> None:
    """A libc read hook before resume crashed paused spawns (perfetto_hprof_):
    frida/debug filter /proc via open/openat instead, at load and later.
    """
    result = _run_guard(tmp_path, monkeypatch)  # every category on at load
    assert "read" not in result["attachedAll"]
    assert "read" not in result["atLoad"]["replaced"]
    assert {"open", "openat"} <= set(result["atLoad"]["attached"])


_NODE_PROC = r"""
const fs = require('fs');
const helpers = fs.readFileSync(process.argv[2], 'utf8');
const mode = process.argv[3] || '';
const sent = [];
globalThis.send = m => sent.push(m);
globalThis.FLAGS = {frida: true, debug: true};
globalThis.FLAG_LISTENERS = [];
globalThis.NULL = 'NULL';
globalThis.ptr = v => ({ptr: Number(v)});
// A fake process: files (byte strings), fds with offsets, byte buffers.
const OWN = 4242;
const CUT_UTF8 = 'Name:\tna\xc3\nTracerPid:\t7\n';  // a name cut mid-UTF-8
const files = {
    '/proc/self/maps': '7f00-7f10 r-xp 0 00:00 0 /system/lib64/libc.so\n' +
        '7f20-7f30 r-xp 0 00:00 0 /data/local/tmp/re.frida.server/frida-agent-64.so\n',
    '/proc/self/smaps': '7f00-7f10 r-xp 0 00:00 0 /system/lib64/libc.so\nSize: 4 kB\n' +
        '7f20-7f30 r-xp 0 00:00 0 /memfd:frida-agent-64.so (deleted)\nSize: 8 kB\n',
    '/proc/self/status': 'Name:\tapp\nTracerPid:\t1234\n',
    '/proc/self/task/77/status': 'Name:\tgum-js-loop\nTracerPid:\t0\n',
    '/proc/self/task/78/status': 'Name:\tapp\nTracerPid:\t0\n',
    '/proc/self/task/79/status': CUT_UTF8,
    '/proc/999/maps': 'frida everywhere\n',
    '/proc/self/cmdline': 'app',
    '/proc/thread-self/maps': 'x frida-agent\nno newline at the end',
};
const fds = {};
let nextFd = 10;
function mem(bytes) {
    const store = {bytes};
    const at = off => ({store, off, add: n => at(off + n),
        readByteArray: n => Uint8Array.from(store.bytes.slice(off, off + n)).buffer,
        writeByteArray: ab => { const u = new Uint8Array(ab); for (let i = 0; i < u.length; i++) store.bytes[off + i] = u[i]; },
        writeS32: v => { store.s32 = v; }});
    return at(0);
}
const bytesOf = str => Array.from(str, c => c.charCodeAt(0) & 0xff);
globalThis.Memory = {alloc: () => mem([]), allocUtf8String: t => mem(bytesOf(t))};
let writes = 0;
const natives = {
    read: (fd, p, n) => { const f = fds[fd]; const chunk = f.data.slice(f.pos, f.pos + Math.min(Number(n), 5));
                          f.pos += chunk.length; bytesOf(chunk).forEach((b, i) => { p.store.bytes[p.off + i] = b; });
                          return chunk.length; },
    // Short writes (3 bytes at most) and an EINTR now and then.
    write: (fd, p, n) => { writes++;
                           if (writes % 4 === 0) return {value: -1, errno: 4};
                           const k = Math.min(Number(n), 3);
                           fds[fd].data += String.fromCharCode(...p.store.bytes.slice(p.off, p.off + k));
                           return {value: k, errno: 0}; },
    lseek: (fd, off) => { fds[fd].pos = Number(off); return 0; },
    close: fd => { fds[fd].closed = true; return 0; },
    memfd_create: (name, flags) => { const fd = nextFd++; fds[fd] = {data: '', pos: 0, memfd: true, flags}; return fd; },
};
globalThis.NativeFunction = function (addr) { return natives[addr]; };
globalThis.SystemFunction = function (addr) { return natives[addr]; };
const LIBC = fakeModule('libc.so', '/apex/com.android.runtime/lib64/bionic/libc.so');
LIBC.findExportByName = n => n;  // fully mapped, so the module parse guard lets it through
globalThis.Process = {id: OWN, arch: 'arm64', pointerSize: 8, pageSize: 4096,
                      enumerateRanges: fakeRanges, findModuleByName: () => LIBC};
const listeners = {};
const attached = [];
const cmodules = [];
globalThis.Interceptor = {attach: (addr, cb, data) => { attached.push(addr); listeners[addr] = cb; }};
if (mode === 'cmodule') {
    // Record the wiring; the C listener itself is validated on the device.
    globalThis.CModule = function (src, symbols) { cmodules.push({src, symbols: Object.keys(symbols)}); };
    globalThis.NativeCallback = function (fn) { return fn; };
}
(0, eval)(helpers);
filterProcFiles('frida', ['maps', 'smaps', 'status'], hideFridaLine);
filterProcFiles('debug', ['status'], zeroTracerPidLine);

function open(path, sym, oflags) {
    sym = sym || 'openat';
    const cb = listeners[sym];
    const ctx = {};
    const arg = {readUtf8String: () => path};
    const flags = {toInt32: () => oflags || 0};
    cb.onEnter.call(ctx, sym === 'openat' ? [-100, arg, flags] : [arg, flags]);
    const fd = nextFd++;
    fds[fd] = {data: files[path], pos: 0, path};
    let out = fd;
    cb.onLeave.call(ctx, {toInt32: () => fd, replace: v => { out = v.ptr; }});
    const f = fds[out];
    return {swapped: out !== fd, closedReal: !!fds[fd].closed, memfdFlags: f.flags,
            text: f.data.slice(f.pos)};
}
const r = {attached, mode: PROC_FILTER_MODE, cmodules};
if (mode !== 'cmodule') {
    for (const path of Object.keys(files)) r[path] = open(path);
    r.viaOpen = open('/proc/self/maps', 'open');
    r.cloexec = open('/proc/self/status', 'openat', 0x80000);
    // A filter that throws: the real fd, rewound, never an empty read.
    PROC_FILTERS.push({cat: 'frida', kinds: ['maps'], line: () => { throw new Error('boom'); }});
    r.throwing = open('/proc/self/maps');
    PROC_FILTERS.pop();
    // Over the cap: passes through unfiltered (a missed hide, not a crash).
    PROC_FILTER_MAX_BYTES = 10;
    r.overCap = open('/proc/self/maps');
    PROC_FILTER_MAX_BYTES = 8 * 1024 * 1024;
    FLAGS.frida = false; FLAGS.debug = false;
    r.off = open('/proc/self/status');
}
console.log(JSON.stringify(r));
"""


def _run_proc(tmp_path: Path, mode: str = "") -> dict:
    import json
    import shutil
    import subprocess

    from sandroid.analysis.detection_bypass import _PREAMBLE_HELPERS_JS

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed; JS behaviour check skipped")
    (tmp_path / "helpers.js").write_text(_PREAMBLE_HELPERS_JS)
    (tmp_path / "proc.js").write_text(_NODE_FAKE_ELF + _NODE_PROC)
    proc = subprocess.run(
        [node, str(tmp_path / "proc.js"), str(tmp_path / "helpers.js"), mode],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_proc_filter_answers_with_a_filtered_memfd(tmp_path) -> None:
    r = _run_proc(tmp_path)
    assert r["mode"] == "js"  # no CModule in node: the JS fallback
    assert "read" not in r["attached"]
    maps = r["/proc/self/maps"]
    assert maps["swapped"]
    assert maps["closedReal"]
    assert "frida" not in maps["text"]
    assert "libc.so" in maps["text"]
    smaps = r["/proc/self/smaps"]["text"]
    assert "frida" not in smaps
    assert "Size: 8 kB" not in smaps  # the whole frida entry is gone
    assert "Size: 4 kB" in smaps
    assert r["/proc/self/status"]["text"] == "Name:\tapp\nTracerPid:\t0\n"
    task = r["/proc/self/task/77/status"]
    assert task["text"] == "Name:\tThread-2\nTracerPid:\t0\n"
    # A name cut mid-UTF-8 neither throws nor loses bytes (latin1 decoding).
    assert r["/proc/self/task/79/status"]["text"] == "Name:\tna\xc3\nTracerPid:\t0\n"
    # A last line without a newline stays without one.
    assert r["/proc/thread-self/maps"]["text"] == "no newline at the end"
    # Not ours / not a filtered file / nothing to hide: the real fd, rewound.
    unchanged = "/proc/self/task/78/status"
    for path in ("/proc/999/maps", "/proc/self/cmdline", unchanged):
        assert r[path]["swapped"] is False
    assert r[unchanged]["text"] == "Name:\tapp\nTracerPid:\t0\n"
    assert r["viaOpen"]["swapped"] is True
    off = r["off"]
    assert off["swapped"] is False
    assert off["text"] == "Name:\tapp\nTracerPid:\t1234\n"


def test_proc_filter_failures_fall_back_to_the_real_file(tmp_path) -> None:
    r = _run_proc(tmp_path)
    real_maps = (
        "7f00-7f10 r-xp 0 00:00 0 /system/lib64/libc.so\n"
        "7f20-7f30 r-xp 0 00:00 0 /data/local/tmp/re.frida.server/frida-agent-64.so\n"
    )
    for case in ("throwing", "overCap"):
        assert r[case]["swapped"] is False, case
        assert r[case]["closedReal"] is False, case
        assert r[case]["text"] == real_maps, case  # rewound, not empty


def test_proc_filter_memfd_keeps_the_apps_cloexec_choice(tmp_path) -> None:
    r = _run_proc(tmp_path)
    assert r["/proc/self/status"]["memfdFlags"] == 0  # opened without O_CLOEXEC
    assert r["cloexec"]["memfdFlags"] == 1  # O_CLOEXEC -> MFD_CLOEXEC


def test_proc_filter_uses_the_cmodule_fast_path_when_available(tmp_path) -> None:
    r = _run_proc(tmp_path, "cmodule")
    assert r["mode"] == "cmodule"
    assert r["cmodules"][0]["symbols"] == [
        "sandroid_proc_flags",
        "sandroid_own_pid",
        "sandroid_proc_swap",
    ]
    assert r["attached"] == ["open", "openat", "__open_2", "__openat_2"]


def test_root_spoofs_debuggable_and_secure_only_when_revealing(
    tmp_path, monkeypatch
) -> None:
    """The AVD leaves both unset (""): a spoofed "0"/"1" was itself a tell."""
    props = _run_guard(tmp_path, monkeypatch)["props"]
    assert props == {
        "debuggableUnset": "",
        "debuggableOn": "0",
        "debuggableOff": "0",
        "secureUnset": "",
        "secureOff": "1",
        "secureOn": "1",
    }


def test_path_hider_uses_the_cmodule_fast_path_when_available(
    tmp_path, monkeypatch
) -> None:
    """The stat family is replaced in C; JS only for candidates."""
    result = _run_guard(tmp_path, monkeypatch, mode="cmodule")
    assert "path-hider:cmodule" in result["modes"]
    assert "proc-filter:cmodule" in result["modes"]
    path_symbols = next(s for s in result["cmodules"] if "sandroid_path_flags" in s)
    assert set(path_symbols) == {
        "sandroid_path_flags",
        "sandroid_path_decide",
        "sandroid_errno",
        "real_access",
        "real_faccessat",
        "real_fopen",
        "real_stat",
        "real_lstat",
        "real_fstatat",
    }
    for sym in ("access", "faccessat", "fopen", "stat", "lstat", "fstatat"):
        assert result["replacedBy"][sym] == f"C:replace_{sym}", sym
    assert result["hiderErrors"] == []  # 64 aliases: same address, skipped


def test_path_hider_falls_back_to_js_without_cmodule(tmp_path, monkeypatch) -> None:
    result = _run_guard(tmp_path, monkeypatch)
    assert "path-hider:js" in result["modes"]
    assert set(result["replacedBy"].values()) == {"js"}


def _cc():
    import shutil

    return shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")


_GUM_STUB = """
#ifndef GUM_STUB_H
#define GUM_STUB_H
#include <stddef.h>
typedef void * gpointer;
typedef unsigned long gsize;
typedef int gint;
typedef struct { void * function; void * cpu_context; gint system_error;
                 void * backend; } GumInvocationContext;
GumInvocationContext * gum_interceptor_get_current_invocation (void);
gpointer gum_invocation_context_get_return_address (GumInvocationContext * c);
gpointer gum_invocation_context_get_nth_argument (GumInvocationContext * c,
                                                  unsigned n);
gpointer gum_invocation_context_get_return_value (GumInvocationContext * c);
void gum_invocation_context_replace_return_value (GumInvocationContext * c,
                                                  gpointer v);
gpointer gum_invocation_context_get_listener_function_data (
    GumInvocationContext * c);
gpointer gum_invocation_context_get_listener_invocation_data (
    GumInvocationContext * c, gsize size);
#define GUM_IC_GET_INVOCATION_DATA(context, data_type) \\
    ((data_type *) gum_invocation_context_get_listener_invocation_data ( \\
        context, sizeof (data_type)))
#endif
"""


@pytest.mark.parametrize("source", ["_PATH_HIDER_C", "_PROC_FILTER_C"])
def test_cmodule_sources_are_plain_c89(tmp_path, source) -> None:
    """TinyCC compiles them in the target; check they are plain C here."""
    import subprocess

    import sandroid.analysis.detection_bypass as db

    cc = _cc()
    if cc is None:
        pytest.skip("no C compiler")
    (tmp_path / "gum").mkdir()
    (tmp_path / "gum" / "guminterceptor.h").write_text(_GUM_STUB)
    (tmp_path / "m.c").write_text(getattr(db, source))
    proc = subprocess.run(
        [
            cc,
            "-std=c89",
            "-pedantic",
            "-Wall",
            "-Werror",
            "-fsyntax-only",
            f"-I{tmp_path}",
            str(tmp_path / "m.c"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_cmodule_candidates_cover_every_hidden_path(tmp_path) -> None:
    """The C pre-check must never skip a path JS would hide."""
    import subprocess

    import sandroid.analysis.detection_bypass as db

    cc = _cc()
    if cc is None:
        pytest.skip("no C compiler")
    hidden = [
        # root (SU_PATHS + the basename / magisk rules)
        "/system/xbin/su",
        "/system/bin/su",
        "/sbin/su",
        "/su/bin/su",
        "/system/app/Superuser.apk",
        "/system/xbin/busybox",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
        "/data/adb/magisk",
        "/data/adb/modules",
        "/data/adb/su",
        "/debug_ramdisk/su",
        "/x/MagiskHide",
        "/x/daemonsu",
        "/x/supersu",
        # emulator (EMU_PATHS + the basename tokens)
        "/dev/qemu_pipe",
        "/dev/goldfish_pipe",
        "/dev/socket/qemud",
        "/dev/socket/genyd",
        "/dev/socket/baseband_genyd",
        "/sys/qemu_trace",
        "/system/bin/qemu-props",
        "/system/bin/qemud",
        "/system/lib/libc_malloc_debug_qemu.so",
        "/dev/vboxguest",
        "/dev/vboxuser",
        "/system/bin/nox-prop",
        "/system/bin/ttVM-prop",
        "/system/bin/microvirt-prop",
        "/system/bin/windroyed",
        "/system/lib/libdroid4x.so",
        "/fstab.ranchu",
        "/init.goldfish.rc",
        "/ueventd.vbox86.rc",
        "/fstab.nox",
        "/ueventd.andy.rc",
        "/x86.prop",
        "/ueventd.android_x86.rc",
        "/init.ttVM_x86.rc",
    ]
    (tmp_path / "gum").mkdir()
    (tmp_path / "gum" / "guminterceptor.h").write_text(_GUM_STUB)
    (tmp_path / "m.c").write_text(db._PATH_HIDER_C)
    paths = ",\n".join('"' + p + '"' for p in hidden)
    harness_c = """
#include <stdio.h>
#include <gum/guminterceptor.h>
volatile int sandroid_path_flags = 3;
int sandroid_path_decide (const char * p, void * r) { (void) p; (void) r; return 0; }
int * sandroid_errno (void) { static int e; return &e; }
GumInvocationContext * gum_interceptor_get_current_invocation (void) { return 0; }
gpointer gum_invocation_context_get_return_address (GumInvocationContext * c)
{ (void) c; return 0; }
int real_access (const char * p, int m) { (void) p; (void) m; return 0; }
int real_faccessat (int d, const char * p, int m, int f)
{ (void) d; (void) p; (void) m; (void) f; return 0; }
void * real_fopen (const char * p, const char * m) { (void) p; (void) m; return 0; }
int real_stat (const char * p, void * s) { (void) p; (void) s; return 0; }
int real_lstat (const char * p, void * s) { (void) p; (void) s; return 0; }
int real_fstatat (int d, const char * p, void * s, int f)
{ (void) d; (void) p; (void) s; (void) f; return 0; }
#include "m.c"
static const char * paths[] = { PATHS, NULL };
int main (void)
{
  int i, missed = 0;
  for (i = 0; paths[i] != NULL; i++)
    if (!candidate (paths[i])) { printf ("missed %s\\n", paths[i]); missed++; }
  sandroid_path_flags = 0;
  if (candidate ("/system/bin/su")) { printf ("flags off\\n"); missed++; }
  if (candidate ("/data/app/x/base.apk") || candidate ("/system/lib64/libc.so"))
  { printf ("false positive\\n"); missed++; }
  return missed;
}
"""
    (tmp_path / "t.c").write_text(harness_c.replace("PATHS", paths))
    exe = tmp_path / "t"
    build = subprocess.run(
        [cc, f"-I{tmp_path}", "-o", str(exe), str(tmp_path / "t.c")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert build.returncode == 0, build.stderr
    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stdout


_NODE_LATE_JAVA = r"""
const fs = require('fs');
const helpers = fs.readFileSync(process.argv[2], 'utf8');
const sent = [];
const deferred = [];
globalThis.send = m => sent.push(m);
globalThis.FLAGS = {x: true, y: true};
globalThis.FLAG_LISTENERS = [];
globalThis.NULL = 'NULL';
const realPerform = fn => { deferred.push(fn); };  // runs later, like a spawn
globalThis.Java = {perform: realPerform};
(0, eval)(helpers);
registerCategory('x', function () {
    Java.perform(function () { throw new Error('late Java failure'); });
});
registerCategory('y', function () { Java.perform(function () {}); });
const restored = Java.perform === realPerform;
deferred.forEach(fn => fn());  // the VM is ready: bodies run now
console.log(JSON.stringify({failed: INSTALL_FAILED, restored,
                            errors: sent.filter(m => m.merge_error)}));
"""


def test_install_failures_include_late_java_perform_bodies(tmp_path) -> None:
    import json
    import shutil
    import subprocess

    from sandroid.analysis.detection_bypass import _PREAMBLE_HELPERS_JS

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed; JS behaviour check skipped")
    (tmp_path / "helpers.js").write_text(_PREAMBLE_HELPERS_JS)
    (tmp_path / "late.js").write_text(_NODE_LATE_JAVA)
    proc = subprocess.run(
        [node, str(tmp_path / "late.js"), str(tmp_path / "helpers.js")],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    assert result["failed"] == ["x"]  # recorded although it threw later
    assert result["restored"] is True  # Java.perform is the real one again
    assert result["errors"][0]["merge_error"] == "x"


# -- state listeners (the Network method control repaints on them) --------------


def test_state_listeners_hear_armed_and_active_changes(bypass_service):
    calls: list = []
    bypass_service.add_state_listener(lambda: calls.append(1))
    bypass_service.add_state_listener(lambda: 1 / 0)  # a broken listener

    bypass_service.toggle("ssl")  # not running: arms only
    assert bypass_service.armed_categories() == ["ssl"]
    assert len(calls) == 1

    bypass_service.toggle("ssl")  # disarm
    assert len(calls) == 2

    bypass_service.disarm_all()  # nothing armed: no change, no call
    assert len(calls) == 2

    bypass_service._active = {"root"}
    bypass_service._app_package = "com.example.app"
    bypass_service.arm_active("com.example.app")
    assert len(calls) == 3

    cb = calls.append
    bypass_service.add_state_listener(cb)
    bypass_service.remove_state_listener(cb)
    bypass_service.disarm_all()
    assert calls == [1, 1, 1, 1]


# -- SSL mbedTLS tier: the all-module export walk -------------------------------


def _ssl_source() -> str:
    from sandroid.analysis.ssl_unpin import SSLUnpinManager

    return SSLUnpinManager.FRIDA_SCRIPT


def test_mbedtls_export_walk_only_parses_app_shared_libraries(tmp_path) -> None:
    """com.weather.Weather (Flutter + GMS) died ~1 s after every spawn with
    the SSL bypass: the mbedTLS tier ran ``findExportByName`` on every module,
    and parsing GmsCore's partly mapped ``split_DynamiteLoader_installtime.odex``
    SIGSEGVed the agent thread. The walk must skip platform libraries and every
    non-``.so`` mapping.
    """
    import json
    import shutil
    import subprocess

    src = _ssl_source()
    walk = src[src.index("function resolveAnyExport(") :]
    walk = walk[: walk.index("\n    }\n") + 6]
    assert "if (!_mbedCandidate(m)) return false;" in walk

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed; JS behaviour check skipped")
    start = src.index("var _MBED_SKIP_DIRS")
    end = src.index("function resolveAnyExport(")
    modules = {
        "libstartup.so": "/data/app/~~x/com.facebook.stella-y/lib/arm64/libstartup.so",
        "libapp.so": "/data/data/com.example/lib-main/libapp.so",
        "split_DynamiteLoader_installtime.odex": (
            "/data/app/~~y/com.google.android.gms-z/oat/arm64/"
            "split_DynamiteLoader_installtime.odex"
        ),
        "base.odex": "/data/app/~~x/com.weather.Weather-y/oat/arm64/base.odex",
        "libssl.so": "/system/lib64/libssl.so",
        "libart.so": "/apex/com.android.art/lib64/libart.so",
        "frida-agent-64.so": "/memfd:frida-agent-64.so (deleted)",
    }
    harness = tmp_path / "walk.js"
    harness.write_text(
        src[start:end]
        + "var mods = "
        + json.dumps(modules)
        + ";\nvar out = {};\n"
        + "for (var n in mods) out[n] = _mbedCandidate({name: n, path: mods[n]});\n"
        + "console.log(JSON.stringify(out));\n"
    )
    out = subprocess.run(
        [node, str(harness)], capture_output=True, text=True, timeout=30, check=True
    )
    picked = {name for name, ok in json.loads(out.stdout).items() if ok}
    assert picked == {"libstartup.so", "libapp.so"}


# -- module parse guard: no ELF parse of a partly mapped / loading module --------

#: Frida's Module methods that parse the module's ELF in memory (no fault guard).
_ELF_PARSE_METHODS = (
    "findExportByName|getExportByName|enumerateExports|enumerateImports"
    "|enumerateSymbols|findSymbolByName|getSymbolByName|enumerateSections"
    "|enumerateDependencies"
)
#: APIs that parse modules behind the script's back: never used at all.
_HIDDEN_PARSERS = re.compile(
    r"\bApiResolver\b|\bModuleMap\b|\bModule\s*\.\s*load\s*\(|\bDebugSymbol\b"
)
_REGEX_KEYWORDS = ("return", "typeof", "case", "in", "of", "void", "throw", "new")


def _strip_js(src: str) -> str:
    """``src`` with comments, strings and regex literals blanked (same length)."""
    out: list[str] = []
    i, n, prev, word = 0, len(src), "", ""
    while i < n:
        c = src[i]
        if src.startswith("//", i) or src.startswith("/*", i):
            end = src.find("\n" if c + src[i + 1] == "//" else "*/", i + 2)
            end = n if end == -1 else end + (0 if src[i + 1] == "/" else 2)
            out.append(re.sub(r"[^\n]", " ", src[i:end]))
            i = end
            continue
        regex = c == "/" and (
            prev == "" or prev in "(,=:[!&|?{};+-*%<>~^" or word in _REGEX_KEYWORDS
        )
        if c in "'\"`" or regex:
            j, in_class = i + 1, False
            while j < n and (src[j] != c or in_class):
                if src[j] == "\\":
                    j += 2
                    continue
                if regex and src[j] in "[]":
                    in_class = src[j] == "["
                j += 1
            out.append(c + re.sub(r"[^\n]", " ", src[i + 1 : j]) + c)
            i, prev, word = j + 1, c, ""
            continue
        out.append(c)
        if not c.isspace():
            word = word + c if (c.isalnum() or c in "_$") else ""
            prev = c
        elif word:
            prev = word[-1]
        i += 1
    return "".join(out)


def _function_bodies(code: str) -> list[tuple[int, int]]:
    """(open, close) brace offsets of every ``function`` body in ``code``."""
    match: dict[int, int] = {}
    stack: list[int] = []
    for k, ch in enumerate(code):
        if ch == "{":
            stack.append(k)
        elif ch == "}":
            match[stack.pop()] = k
    assert not stack, "unbalanced braces after stripping"
    bodies = []
    for fn in re.finditer(r"\bfunction\b[^{]*\{", code):
        bodies.append((fn.end() - 1, match[fn.end() - 1]))
    return bodies


def test_every_elf_parse_in_the_merged_bundle_is_guarded(monkeypatch) -> None:
    """Each Module parse call names its module, and the innermost function
    around it asks ``_moduleParseSafe(<that module>`` before the call; nothing
    parses modules through ApiResolver/ModuleMap/Module.load/DebugSymbol.
    """
    code = _strip_js(_merged_bundle(monkeypatch))
    assert not _HIDDEN_PARSERS.findall(code)
    bodies = _function_bodies(code)
    sites = []
    for call in re.finditer(
        r"([\w$)\]]+)\s*\.\s*(" + _ELF_PARSE_METHODS + r")\s*\(", code
    ):
        receiver, method = call.group(1), call.group(2)
        line = code.count("\n", 0, call.start()) + 1
        assert re.fullmatch(r"[A-Za-z_$][\w$]*", receiver), (
            f"line {line}: {method} on an unnamed module ({receiver!r})"
        )
        inner = [b for b in bodies if b[0] < call.start() < b[1]]
        assert inner, f"line {line}: {receiver}.{method} outside any function"
        start = max(inner)[0]
        guard = re.compile(r"_moduleParseSafe\(\s*" + re.escape(receiver) + r"\b")
        assert guard.search(code, start, call.start()), (
            f"line {line}: {receiver}.{method} without _moduleParseSafe({receiver})"
        )
        sites.append(f"{receiver}.{method}")
    # The known sites: _findExport, _linkerExports, the cronet export/symbol
    # helpers, the mbedTLS walk + ctor target, the linker symbol lookup.
    assert sorted(set(sites)) == [
        "_mbedTargetModule.findExportByName",
        "linker.enumerateSymbols",
        "m.enumerateExports",
        "m.findExportByName",
        "mod.enumerateExports",
        "mod.enumerateSymbols",
    ]
    assert len(sites) == 7


_NODE_MODULE_GUARD = r"""
const fs = require('fs');
const sent = [];
globalThis.send = m => sent.push(m);
globalThis.FLAGS = {};
globalThis.FLAG_LISTENERS = [];
globalThis.NULL = 'NULL';
globalThis.Process = {
    pointerSize: 8, pageSize: 4096, enumerateRanges: fakeRanges,
    enumerateModules: () => MODULES.filter(m => m.visible),
    findModuleByName: n => MODULES.find(m => m.visible && m.name === n) || null,
};
let NOW = 1e6;
Date.now = () => NOW;
(0, eval)(fs.readFileSync(process.argv[2], 'utf8'));
const app = '/data/app/~~a/com.example-1/lib/arm64/';
function check(m, later) {
    NOW += later === undefined ? 1000 : later;
    const before = m.headerReads;
    return { ok: _moduleParseSafe(m), read: m.headerReads > before };
}
function settled(m) { return Object.keys(_modSafeCache).some(k => k.indexOf(m.path + '@') === 0); }
const R = {};
const good = fakeModule('libgood.so', app + 'libgood.so', { exports: ['f'] });
const noHole = fakeModule('libnohole.so', app + 'libnohole.so', { exports: ['f'], hole: 'none' });
// System libcrypto.so: execute-only pages inside its r-x segment (seen on API 35).
const xom = fakeModule('libxom.so', app + 'libxom.so', { exports: ['f'], xom: true });
const partial = fakeModule('libpartial.so', app + 'libpartial.so', { state: 'partial', exports: ['f'] });
const loading = fakeModule('libloading.so', app + 'libloading.so', { state: 'loading' });
const dex = fakeModule('libpacked.so', app + 'libpacked.so', { magic: 'dex\n' });
const odex = fakeModule('split_DynamiteLoader_installtime.odex',
    '/data/app/~~y/com.google.android.gms-z/oat/arm64/split_DynamiteLoader_installtime.odex',
    { state: 'partial' });
const headerless = fakeModule('libheaderless.so', app + 'libheaderless.so', { state: 'headerless' });
const strHole = fakeModule('libstrhole.so', app + 'libstrhole.so', { strtab: 0x1800 });
const strOut = fakeModule('libstrout.so', app + 'libstrout.so', { strtab: 0x100000 });
R.good = [check(good), check(good)];
R.noHole = check(noHole).ok;
R.xom = check(xom).ok;
R.partial = [];
for (let i = 0; i < 35; i++) R.partial.push(check(partial));
const late = fakeModule('liblate.so', app + 'liblate.so', { state: 'loading' });
R.retrySpacing = [check(late), check(late, 10), check(late, 10), check(late, 200)].map(c => c.read);
check(late);
late.setState('healthy');
NOW += 10;  // within the spacing: only a fresh check sees it is mapped now
R.fresh = [_moduleParseSafe(late), _moduleParseSafe(late, { fresh: true })];
R.loading = [check(loading).ok, settled(loading)];
loading.setState('healthy');
R.loading.push(check(loading).ok);
R.dex = [check(dex), check(dex)];
R.odex = check(odex);
R.headerless = [check(headerless).ok, check(headerless).ok, settled(headerless)];
R.strHole = [check(strHole).ok, settled(strHole)];
R.strOut = [check(strOut), check(strOut)];
R.findGood = String(_findExport('libgood.so', 'f'));
R.findPartial = _findExport('libpartial.so', 'f');
fakeModule('linker64', '/apex/com.android.runtime/bin/linker64',
    { exports: ['__loader_dlopen', '__loader_android_dlopen_ext', '__loader_dlsym'] });
fakeModule('linker_stub', app + 'linker_stub', { state: 'partial', exports: ['dlopen_x'] });
fakeModule('libdl.so', '/apex/com.android.runtime/lib64/bionic/libdl.so', { exports: ['dlopen'] });
R.linker = _linkerExports('dlopen').map(e => e.name);
R.reports = sent.filter(m => m.hook === 'module-guard')
    .map(m => [m.module.split('/').pop(), m.reason, m.retry]);
R.unsafeParses = PARSES.filter(p => p.state !== 'healthy');
R.uncheckedParses = PARSES.filter(p => !p.checked);
console.log(JSON.stringify(R));
"""


def _run_node(tmp_path: Path, harness: str, payload: str, *args: str) -> dict:
    import json
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        pytest.skip("node not installed; JS behaviour check skipped")
    (tmp_path / "payload.js").write_text(payload)
    (tmp_path / "harness.js").write_text(_NODE_FAKE_ELF + harness)
    proc = subprocess.run(
        [node, str(tmp_path / "harness.js"), str(tmp_path / "payload.js"), *args],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_module_guard_refuses_partly_mapped_loading_and_non_elf_modules(
    tmp_path,
) -> None:
    from sandroid.analysis.detection_bypass import _PREAMBLE_HELPERS_JS

    r = _run_node(tmp_path, _NODE_MODULE_GUARD, _PREAMBLE_HELPERS_JS)
    # Healthy: allowed, with PROT_NONE padding or nothing between segments;
    # the verdict is cached (the second call reads no memory).
    assert r["good"] == [{"ok": True, "read": True}, {"ok": True, "read": False}]
    assert r["noHole"] is True
    # Execute-only pages in a segment are mapped: allowed (Frida reads no code).
    assert r["xom"] is True
    # Partly mapped (a segment missing): refused, re-checked on later calls,
    # settled after _MODSAFE_MAX_TRIES (30) re-checks.
    assert [c["ok"] for c in r["partial"]] == [False] * 35
    assert [c["read"] for c in r["partial"]] == [True] * 30 + [False] * 5
    # Re-checked at most every _MODSAFE_RETRY_MS (100 ms): a scan burst
    # (one lookup per symbol) costs one check.
    assert r["retrySpacing"] == [True, False, False, True]
    # ... except a fresh check (the linker's one-shot constructor call).
    assert r["fresh"] == [False, True]
    # Still loading (the PROT_NONE reservation): refused but not settled, and
    # allowed once the linker has mapped it.
    assert r["loading"] == [False, False, True]
    # Not ELF: refused once and for all; .odex refused by name, no read at all.
    assert r["dex"] == [{"ok": False, "read": True}, {"ok": False, "read": False}]
    assert r["odex"] == {"ok": False, "read": False}
    # Header page not mapped: refused, retried.
    assert r["headerless"] == [False, False, False]
    # A dynamic table in the hole between segments / outside the module.
    assert r["strHole"] == [False, False]
    assert r["strOut"] == [{"ok": False, "read": True}, {"ok": False, "read": False}]
    # _findExport parses only the safe module.
    assert r["findGood"] != "null"
    assert r["findPartial"] is None
    # _linkerExports = ApiResolver 'exports:linker*!*dlopen*', guarded.
    assert r["linker"] == [
        "/apex/com.android.runtime/bin/linker64!__loader_dlopen",
        "/apex/com.android.runtime/bin/linker64!__loader_android_dlopen_ext",
    ]
    # One debug report per refused module; none for name-only skips.
    reported = {name: (reason, retry) for name, reason, retry in r["reports"]}
    assert len(r["reports"]) == len(reported)
    assert reported["libpartial.so"] == ("segment not (yet) mapped", True)
    assert reported["libloading.so"] == ("segment not (yet) mapped", True)
    assert reported["libpacked.so"] == ("not ELF", False)
    assert "split_DynamiteLoader_installtime.odex" not in reported
    assert r["unsafeParses"] == []
    assert r["uncheckedParses"] == []


_NODE_MODULE_WALK = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const sent = [];
function deep(name) {
    const target = function () {};
    return new Proxy(target, {
        get(t, k) {
            if (k === Symbol.toPrimitive) return () => 0;
            if (k === 'toString' || k === 'valueOf') return () => '';
            if (k === 'then') return undefined;
            if (k === 'length') return 0;
            if (k === Symbol.iterator) return function* () {};
            return deep(name + '.' + String(k));
        },
        set() { return true; },
        apply() { return deep(name + '()'); },
        construct() { return deep('new ' + name); },
        has() { return true; },
    });
}
for (const g of ['Stalker', 'Thread', 'ObjC', 'Script', 'Socket', 'File', 'Kernel', 'Memory', 'Module',
                 'Instruction', 'Backtracer', 'hexdump', 'recv', 'CModule', 'Arm64Writer', 'X86Writer']) {
    globalThis[g] = deep(g);
}
globalThis.Java = new Proxy(deep('Java'), { get(t, k) {
    if (k === 'perform' || k === 'performNow') return fn => { try { fn(); } catch (e) { sent.push({ javaError: '' + e }); } };
    if (k === 'available') return true;
    return t[k];
} });
globalThis.ptr = () => deep('ptr');
globalThis.NULL = 'NULL';
globalThis.int64 = () => deep('int64'); globalThis.uint64 = () => deep('uint64');
globalThis.NativeFunction = function () { return () => 0; };
globalThis.NativeCallback = function (fn) { return fn; };
globalThis.SystemFunction = function () { return () => ({ value: 0, errno: 0 }); };
globalThis.send = m => sent.push(m);
globalThis.rpc = { exports: {} };
let now = 0, seq = 0;
const timers = [];
globalThis.setTimeout = (fn, d) => { const id = ++seq; timers.push({ id, t: now + (d || 0), fn }); return id; };
globalThis.clearTimeout = id => { const i = timers.findIndex(x => x.id === id); if (i !== -1) timers.splice(i, 1); };
globalThis.setImmediate = fn => setTimeout(fn, 0);
globalThis.setInterval = () => 0; globalThis.clearInterval = () => {};
Date.now = () => now;
const listeners = [];
globalThis.Interceptor = new Proxy(deep('Interceptor'), { get(t, k) {
    if (k === 'attach') return (addr, cb) => {
        const l = { addr: String(addr), cb, on: true };
        listeners.push(l);
        return { detach() { l.on = false; } };
    };
    if (k === 'replace' || k === 'revert' || k === 'flush') return () => {};
    return t[k];
} });
const gms = '/data/app/~~g/com.google.android.gms-1/';
const linker = fakeModule('linker64', '/apex/com.android.runtime/bin/linker64', {
    exports: ['__loader_dlopen', '__loader_android_dlopen_ext', '__loader_dlsym'],
    symbols: ['__dl__ZN6soinfo17call_constructorsEv'] });
fakeModule('libc.so', '/apex/com.android.runtime/lib64/bionic/libc.so', { anyExport: true });
fakeModule('libssl.so', '/apex/com.android.conscrypt/lib64/libssl.so', { exports: ['SSL_CTX_set_verify'] });
fakeModule('stable_cronet_libssl.so', gms + 'lib/arm64/stable_cronet_libssl.so',
    { exports: ['SSL_set_custom_verify', 'SSL_get_verify_result'], hole: 'none' });
fakeModule('split_DynamiteLoader_installtime.odex', gms + 'oat/arm64/split_DynamiteLoader_installtime.odex',
    { state: 'partial', exports: ['oatdata'] });
fakeModule('libbrokenssl.so', '/data/app/~~w/com.weather.Weather-1/lib/arm64/libbrokenssl.so',
    { state: 'partial', exports: ['mbedtls_x509_crt_verify', 'SSL_set_custom_verify'] });
const startup = fakeModule('libstartup.so', '/data/app/~~s/com.facebook.stella-1/lib/arm64/libstartup.so',
    { state: 'loading', exports: ['mbedtls_x509_crt_verify', 'mbedtls_ssl_conf_authmode'] });
globalThis.Process = new Proxy(deep('Process'), { get(t, k) {
    if (k === 'pointerSize') return 8;
    if (k === 'pageSize') return 4096;
    if (k === 'arch') return 'arm64';
    if (k === 'enumerateRanges') return fakeRanges;
    if (k === 'enumerateModules') return () => MODULES.filter(m => m.visible);
    if (k === 'findModuleByName') return n => MODULES.find(m => m.visible && m.name === n) || null;
    if (k === 'findModuleByAddress') return () => ({ path: '/data/app/x/lib/arm64/libapp.so' });
    return t[k];
} });
function call(names, hook) {
    const addrs = names.map(n => String(linker.addr(n)));
    listeners.filter(l => l.on && addrs.includes(l.addr) && l.cb[hook])
        .forEach(l => l.cb[hook].call({}, hook === 'onEnter' ? [] : { replace() {} }));
}
function linkerEvent() {  // a library's constructors run, then dlopen returns
    call(['__dl__ZN6soinfo17call_constructorsEv'], 'onEnter');
    call(['__loader_dlopen', '__loader_android_dlopen_ext'], 'onLeave');
}
(0, eval)(src);
if (rpc.exports.setFlags) rpc.exports.setFlags({});
timers.push({ id: ++seq, t: 100, fn: linkerEvent });          // libstartup still loading
// A dlopen return just before libstartup's constructors: its debounced walk
// refuses libstartup (still loading) 20 ms before the one-shot ctor call.
timers.push({ id: ++seq, t: 1470, fn: () => call(['__loader_dlopen'], 'onLeave') });
timers.push({ id: ++seq, t: 1500, fn: () => { startup.setState('healthy'); linkerEvent(); } });
for (let steps = 0; timers.length && steps < 5000; steps++) {
    timers.sort((a, b) => a.t - b.t || a.id - b.id);
    const x = timers.shift();
    if (x.t > 15000) break;
    now = x.t;
    try { x.fn(); } catch (e) { sent.push({ harnessError: '' + e.stack }); }
}
console.log(JSON.stringify({
    unsafeParses: PARSES.filter(p => p.state !== 'healthy'),
    uncheckedParses: PARSES.filter(p => !p.checked),
    parsed: [...new Set(PARSES.map(p => p.module))].sort(),
    info: sent.filter(m => m && m.type === 'info').map(m => m.hook),
    errors: sent.filter(m => m && (m.merge_error || m.harnessError)),
    guard: sent.filter(m => m && m.hook === 'module-guard').map(m => m.module.split('/').pop()).sort(),
}));
"""


@pytest.mark.parametrize("on", [["ssl"], None], ids=["ssl-only", "all-categories"])
def test_bypass_bundle_never_parses_a_partly_mapped_or_loading_module(
    tmp_path, monkeypatch, on
) -> None:
    """The merged script on a process with a partly mapped GMS .odex, a partly
    mapped app library that matches both native SSL tiers, and libstartup.so
    still being mapped at the first scans: none of those is parsed while
    unsafe, and the healthy libraries get the same hooks as before.
    """
    r = _run_node(tmp_path, _NODE_MODULE_WALK, _merged_bundle(monkeypatch, on))
    assert r["errors"] == []
    assert r["unsafeParses"] == []
    assert r["uncheckedParses"] == []
    assert "split_DynamiteLoader_installtime.odex" not in r["parsed"]
    assert "libbrokenssl.so" not in r["parsed"]
    assert {"libstartup.so", "stable_cronet_libssl.so", "linker64"} <= set(r["parsed"])
    info = r["info"]
    # libstartup.so: hooked once fully mapped, by the pre-init ctor path ...
    assert "mbedtls:early-ctor-install@libstartup.so" in info
    mbed = [h for h in info if h.startswith("mbedtls:MNS:")]
    assert mbed
    assert "mbedtls_x509_crt_verify" in mbed[0]
    assert "mbedtls_ssl_conf_authmode" in mbed[0]
    # ... the cronet BoringSSL module and the system libssl as before.
    assert (
        "cronet:stable_cronet_libssl.so:SSL_set_custom_verify+SSL_get_verify_result"
        in info
    )
    assert "libssl.so:SSL_CTX_set_verify" in info
    assert "cronet:early-ctor-install@libssl.so" in info
    assert r["guard"] == ["libbrokenssl.so", "libstartup.so"]

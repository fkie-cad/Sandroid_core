"""MitmproxyService: configured ports, listen address, reachability probe and
device-proxy ownership (phase-2 live-test findings).
"""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from sandroid.config.schema import MitmproxyConfig
from sandroid.core import proxy_manager
from sandroid.services import mitmproxy_service as ms


def _cfg(**overrides):
    mitm = MitmproxyConfig(**overrides)
    return SimpleNamespace(mitmproxy=mitm)


@pytest.fixture
def make_service(monkeypatch):
    """Build services against an in-memory config; never leak device state."""
    created = []

    def _make(**overrides):
        cfg = _cfg(**overrides)
        monkeypatch.setattr(ms, "get_config", lambda: cfg)
        svc = ms.MitmproxyService()
        created.append(svc)
        return svc, cfg

    yield _make
    for svc in created:
        # Keep the atexit hook from touching adb after the test.
        svc._owned_device_proxy = None
        svc._proc = None


class _FakeProc:
    def __init__(self, pid=4242):
        self.pid = pid
        self.stdout = iter(())
        self.terminated = False

    def poll(self):
        return 0 if self.terminated else None

    def terminate(self):
        self.terminated = True

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.terminated = True


# ── configured port while stopped ───────────────────────────────────────


def test_state_shows_configured_port_while_stopped(make_service):
    svc, _ = make_service(proxy_port=8090, web_port=8091)
    assert svc.state.proxy_port == 8090
    assert svc.state.web_port == 8091
    assert svc.state.listen_host == "127.0.0.1"


def test_state_follows_config_edits_while_stopped(make_service):
    svc, cfg = make_service(proxy_port=8090)
    cfg.mitmproxy.proxy_port = 8095
    assert svc.state.proxy_port == 8095


def test_state_keeps_live_port_while_running(make_service):
    svc, cfg = make_service(proxy_port=8090)
    svc._proc = _FakeProc()
    svc._state.proxy_port = 9000  # what the live process was started with
    cfg.mitmproxy.proxy_port = 8095
    assert svc.state.proxy_port == 9000


# ── listen address ──────────────────────────────────────────────────────


@pytest.fixture
def popen_spy(monkeypatch):
    calls = []

    def _popen(cmd, **kwargs):
        calls.append(cmd)
        return _FakeProc()

    monkeypatch.setattr(ms, "_find_mitmweb", lambda: "/x/mitmweb")
    monkeypatch.setattr(ms.subprocess, "Popen", _popen)
    monkeypatch.setattr(ms.threading.Thread, "start", lambda self: None)
    monkeypatch.setattr(ms, "_port_busy", lambda host, port: False)
    return calls


def _arg(cmd, flag):
    return cmd[cmd.index(flag) + 1]


def test_start_binds_loopback_by_default(make_service, popen_spy):
    svc, _ = make_service(proxy_port=8090)
    assert svc.start()
    cmd = popen_spy[0]
    assert _arg(cmd, "--listen-host") == "127.0.0.1"
    assert _arg(cmd, "--listen-port") == "8090"
    assert svc.state.listen_host == "127.0.0.1"
    svc._cleanup_addon()


def test_start_honours_configured_all_interfaces(make_service, popen_spy):
    svc, _ = make_service(listen_host="0.0.0.0")
    assert svc.start()
    assert _arg(popen_spy[0], "--listen-host") == "0.0.0.0"
    svc._cleanup_addon()


def test_restart_keeps_listen_host(make_service, popen_spy, monkeypatch):
    svc, _ = make_service(listen_host="0.0.0.0")
    released = []
    monkeypatch.setattr(svc, "release_device_proxy", lambda: released.append(1))
    svc.start()
    svc.restart(
        proxy_port=svc.state.proxy_port,
        web_port=svc.state.web_port,
        web_host=svc.state.web_host,
    )
    assert _arg(popen_spy[-1], "--listen-host") == "0.0.0.0"
    assert released == []  # restart must not drop the device proxy
    svc._cleanup_addon()


# ── N3-B1 / V10: busy ports, a confirmed start, the exit reason ─────────


def test_start_refuses_a_busy_port(make_service, popen_spy, monkeypatch):
    svc, _ = make_service(proxy_port=8390, web_port=8391)
    monkeypatch.setattr(ms, "_port_busy", lambda host, port: port == 8390)
    lines = []
    svc.add_listener(lines.append)
    assert svc.start() is False
    assert popen_spy == []  # nothing spawned
    assert svc.state.last_error == "port 8390 is in use (proxy port)"
    assert lines == [
        "[ERROR] Mitmproxy did not start: port 8390 is in use (proxy port)"
    ]
    assert not svc.is_running()


def test_start_refuses_a_busy_lane_port(make_service, popen_spy, monkeypatch):
    svc, _ = make_service(proxy_port=8390, web_port=8391)
    monkeypatch.setattr(ms, "_port_busy", lambda host, port: port == 8393)
    assert svc.start() is False
    assert svc.state.last_error == "port 8393 is in use (App Proxy port)"


def test_port_busy_sees_a_listener():
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port = sock.getsockname()[1]
        assert ms._port_busy("127.0.0.1", port)


def test_socks_lanes_follow_the_proxy_port(make_service, popen_spy):
    """V10: the default lanes sit right after our ports, so two instances
    on different proxy ports never share 8082-8086.
    """
    assert ms.effective_socks_base(MitmproxyConfig()) == 8082
    assert ms.effective_socks_base(MitmproxyConfig(proxy_port=8390, web_port=8391)) == (
        8392
    )
    assert ms.effective_socks_base(MitmproxyConfig(socks_base=9100)) == 9100
    svc, _ = make_service(proxy_port=8390, web_port=8391)
    assert svc.start()
    modes = [a for a in popen_spy[0] if a.startswith("socks5@")]
    assert modes[0] == "socks5@8392"
    svc._cleanup_addon()


def test_lane_port_clash_with_web_port_is_reported(make_service, popen_spy):
    svc, _ = make_service(proxy_port=8390, web_port=8392, socks_base=8392)
    assert svc.start() is False
    assert "8392" in svc.state.last_error
    assert popen_spy == []


def test_start_says_started_only_once_listening(make_service, popen_spy, monkeypatch):
    svc, _ = make_service(proxy_port=8390)
    lines = []
    svc.add_listener(lines.append)
    assert svc.start()
    assert not any(line.startswith("[INFO] started") for line in lines)
    assert svc.state.listening is False
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: True)
    svc._confirm_listening(svc._proc)
    assert svc.state.listening is True
    assert any(line.startswith("[INFO] started (proxy ") for line in lines)
    assert not any("mitmweb" in line for line in lines)
    svc._cleanup_addon()


def test_start_not_listening_is_an_error(make_service, popen_spy, monkeypatch):
    svc, _ = make_service(proxy_port=8390)
    lines = []
    svc.add_listener(lines.append)
    svc.start()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: False)
    svc._confirm_listening(svc._proc, timeout=15)
    assert lines[-1] == "[ERROR] Mitmproxy is not listening on port 8390 after 15 s"
    svc._cleanup_addon()


class _ExitedProc(_FakeProc):
    def __init__(self, output, code=1):
        super().__init__()
        self.stdout = iter(output)
        self.code = code

    def poll(self):
        return self.code


def test_unexpected_exit_is_red_with_the_reason(make_service):
    svc, _ = make_service()
    svc._proc = _ExitedProc(
        [
            '[04:12:38.501] Error starting proxy server: OSError(48, "error while '
            "attempting to bind on address ('127.0.0.1', 8390): address already "
            'in use")\n',
        ]
    )
    lines = []
    svc.add_listener(lines.append)
    svc._read_loop()
    assert lines[-1] == "[ERROR] Mitmproxy exited unexpectedly: port 8390 is in use"
    assert svc.state.last_error == "port 8390 is in use"


def test_unexpected_exit_without_output_names_the_exit_code(make_service):
    svc, _ = make_service()
    svc._proc = _ExitedProc([], code=3)
    lines = []
    svc.add_listener(lines.append)
    svc._read_loop()
    assert lines == ["[ERROR] Mitmproxy exited unexpectedly: exit code 3"]


@pytest.mark.parametrize(
    ("code", "reason"),
    [
        (0, "terminated from outside"),
        (-9, "killed (SIGKILL)"),
        (-15, "killed (SIGTERM)"),
    ],
)
def test_a_kill_from_outside_is_not_called_exit_code_0(make_service, code, reason):
    """R3: SIGTERM ends mitmweb with code 0; the title read "exit code 0"."""
    svc, _ = make_service()
    svc._proc = _ExitedProc([], code=code)
    svc._read_loop()
    assert svc.state.last_error == reason


def test_panel_toasts_engine_errors(panel, monkeypatch):
    p, _, _, _ = panel
    posted = []
    monkeypatch.setattr(p._ui, "post", lambda fn, *args: posted.append((fn, args)))
    p._on_service_line("[ERROR] Mitmproxy did not start: port 8390 is in use")
    assert (p._notify, ("Mitmproxy did not start: port 8390 is in use", "error")) in (
        posted
    )


def test_panel_start_failure_claims_nothing(panel, monkeypatch):
    p, svc, _, lines = panel
    monkeypatch.setattr(svc, "start", lambda: False)
    p.action_toggle_running()
    assert lines == []  # no "running": the service's red line says it


def test_schema_defaults_are_safe():
    cfg = MitmproxyConfig()
    assert cfg.listen_host == "127.0.0.1"
    assert cfg.auto_device_proxy is False


# ── flow classification ─────────────────────────────────────────────────


def test_direct_flow_line():
    assert ms._is_direct_flow_line("[FLOW]|t|HTTPS|200|GET|a/b|1KB|")
    assert ms._is_direct_flow_line("[FLOW]|t|200|GET|a/b|1KB")
    assert not ms._is_direct_flow_line("[FLOW]|t|HTTPS|200|GET|a/b|1KB|org.x")


# ── reachability probe ──────────────────────────────────────────────────


@pytest.fixture
def adb_out(monkeypatch):
    replies = []
    sent = []

    def _send(cmd, serial=None):
        sent.append(cmd)
        return replies.pop(0) if replies else ("", "")

    from sandroid.core import adb

    monkeypatch.setattr(adb.Adb, "send_adb_command", staticmethod(_send))
    monkeypatch.setattr(ms.time, "sleep", lambda s: None)
    return replies, sent


def test_probe_waits_for_listener_instead_of_blaming_device(
    make_service, adb_out, monkeypatch
):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: False)
    monkeypatch.setattr(svc, "is_running", lambda: True)
    res = svc.probe_device_reachability("10.0.2.2", 8090)
    assert res.inconclusive
    assert not res.reachable
    assert "CANNOT" not in res.detail
    assert adb_out[1] == []  # no device round-trip before mitmweb listens


def test_probe_reachable_on_http_reply(make_service, adb_out, monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: True)
    adb_out[0].append(("HTTP/1.1 200 OK\r\n", ""))
    res = svc.probe_device_reachability("10.0.2.2", 8090)
    assert res.reachable
    assert not res.inconclusive
    assert "10.0.2.2 8090" in adb_out[1][0]


def test_probe_retries_once(make_service, adb_out, monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: True)
    adb_out[0].extend([("", ""), ("HTTP/1.1 200 OK", "")])
    assert svc.probe_device_reachability("10.0.2.2", 8090).reachable
    assert len(adb_out[1]) == 2


def test_probe_unreachable_without_any_signal(make_service, adb_out, monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: True)
    res = svc.probe_device_reachability("10.0.2.2", 8090)
    assert not res.reachable
    assert not res.inconclusive
    assert "CANNOT" in res.detail


def test_probe_recent_device_flows_count_as_reachable(
    make_service, adb_out, monkeypatch
):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: True)
    svc._state.last_direct_flow_at = time.monotonic()
    res = svc.probe_device_reachability("10.0.2.2", 8090)
    assert res.reachable


def test_probe_missing_nc_is_inconclusive(make_service, adb_out, monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: True)
    adb_out[0].append(("", "Unknown command nc"))
    res = svc.probe_device_reachability("10.0.2.2", 8090)
    assert res.inconclusive
    assert not res.reachable


def test_probe_hints_listen_host_for_lan_ip(make_service, adb_out, monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_listening", lambda timeout=0: True)
    res = svc.probe_device_reachability("192.168.1.20", 8090)
    assert "listen_host" in res.hint
    assert "adb reverse" in res.hint


def test_wait_listening_false_when_process_gone(make_service):
    svc, _ = make_service()
    proc = _FakeProc()
    proc.terminated = True
    svc._proc = proc
    assert svc.wait_listening(timeout=0.1) is False


def test_wait_listening_checks_our_pid(make_service, monkeypatch):
    svc, _ = make_service(proxy_port=8090)
    svc._proc = _FakeProc(pid=77)
    seen = []
    monkeypatch.setattr(
        ms, "_pid_listening", lambda pid, port, host: seen.append((pid, port)) or True
    )
    assert svc.wait_listening(timeout=1)
    assert seen == [(77, 8090)]


# ── device proxy ownership ──────────────────────────────────────────────


class _FakePM:
    def __init__(self, current):
        self.current = current
        self.unset_calls = 0

    def get_proxy_settings(self):
        if not self.current:
            return proxy_manager.ProxyStatus.NOT_SET, None
        return (
            proxy_manager.ProxyStatus.SET,
            proxy_manager.ProxyConfig.from_string(self.current),
        )

    def unset_proxy(self):
        self.unset_calls += 1
        self.current = ""
        return True, "Proxy cleared"


@pytest.fixture
def fake_pm(monkeypatch):
    pm = _FakePM("")
    monkeypatch.setattr(proxy_manager, "ProxyManager", lambda: pm)
    monkeypatch.setattr(proxy_manager, "_reverse_registered", lambda port: False)
    return pm


def test_release_clears_our_proxy(make_service, fake_pm):
    svc, _ = make_service()
    fake_pm.current = "10.0.2.2:8090"
    svc.note_device_proxy("10.0.2.2:8090")
    assert svc.release_device_proxy() is True
    assert fake_pm.current == ""
    assert svc.owned_device_proxy is None


def test_release_leaves_foreign_proxy(make_service, fake_pm):
    svc, _ = make_service()
    fake_pm.current = "192.168.1.5:8888"  # changed by someone else since
    svc.note_device_proxy("10.0.2.2:8090")
    assert svc.release_device_proxy() is False
    assert fake_pm.unset_calls == 0


def test_release_noop_when_nothing_owned(make_service, fake_pm):
    svc, _ = make_service()
    fake_pm.current = "10.0.2.2:8090"
    assert svc.release_device_proxy() is False
    assert fake_pm.unset_calls == 0


def test_stop_and_exit_release_device_proxy(make_service, fake_pm):
    svc, _ = make_service()
    svc._proc = _FakeProc()
    fake_pm.current = "10.0.2.2:8090"
    svc.note_device_proxy("10.0.2.2:8090")
    svc.stop()
    assert fake_pm.current == ""

    fake_pm.current = "10.0.2.2:8090"
    svc.note_device_proxy("10.0.2.2:8090")
    svc._atexit_cleanup()
    assert fake_pm.current == ""


# ── Mitmproxy panel (no app mounted: log/header writes are best-effort) ──


@pytest.fixture
def panel(make_service, monkeypatch):
    from sandroid.tui.widgets import mitmproxy_panel as mp

    svc, cfg = make_service()
    monkeypatch.setattr(mp, "get_mitmproxy_service", lambda: svc)
    p = mp.MitmproxyPanel()
    lines = []
    monkeypatch.setattr(p, "_append_line", lines.append)
    monkeypatch.setattr(p, "_refresh_header", lambda: None)
    monkeypatch.setattr(p, "_kick_state_refresh", lambda: None)
    return p, svc, cfg, lines


def test_panel_inconclusive_probe_is_not_an_error(panel):
    p, _, _, lines = panel
    res = ms.ReachabilityResult(
        reachable=False,
        flows_incremented=False,
        detail="mitmproxy is not listening on :8090 yet",
        inconclusive=True,
    )
    p._apply_reachability_result(res, "10.0.2.2:8090")
    assert p._reach_state == "unknown"
    assert not any(line.startswith("[ERROR]") for line in lines)


def test_panel_device_flows_retract_unreachable(panel):
    p, _, _, _ = panel
    p._reach_state = "unreachable"
    p._note_direct_flow("[FLOW]|t|HTTPS|200|GET|x/y|1KB|org.app")  # app lane
    assert p._reach_state == "unreachable"
    p._note_direct_flow("[FLOW]|t|HTTPS|200|GET|x/y|1KB|")
    assert p._reach_state == "ok"


@pytest.mark.parametrize("auto", [False, True])
def test_panel_start_sets_device_proxy_only_when_configured(panel, monkeypatch, auto):
    p, svc, cfg, _ = panel
    cfg.mitmproxy.auto_device_proxy = auto
    import sandroid.config as config_pkg

    monkeypatch.setattr(config_pkg, "get_config", lambda: cfg)
    running = {"v": False}
    monkeypatch.setattr(svc, "is_running", lambda: running["v"])
    monkeypatch.setattr(svc, "start", lambda: running.update(v=True) or True)
    armed = []
    monkeypatch.setattr(p, "_arm_device", lambda: armed.append(1))
    p.action_toggle_running()
    assert armed == ([1] if auto else [])


# ── phase 3: settle after Zygote restart / reconnect, never a stale verdict ──


def _settle_device(adb_out, *answers):
    """Queue (boot_completed, pm ok) answers for wait_device_settled."""
    for boot, pm_ok in answers:
        adb_out[0].append((boot, ""))
        if boot == "1":
            adb_out[0].append(
                ("package:/system/framework-res.apk" if pm_ok else "", "")
            )


def test_wait_device_settled_needs_stable_package_manager(make_service, adb_out):
    svc, _ = make_service()
    # restarting: no boot, then pm down, then two good polls in a row.
    _settle_device(adb_out, ("", False), ("1", False), ("1", True), ("1", True))
    assert svc.wait_device_settled(timeout=30, poll=0)
    assert adb_out[0] == []


def test_wait_device_settled_times_out(make_service, adb_out, monkeypatch):
    svc, _ = make_service()
    clock = iter(range(0, 1000, 10))
    monkeypatch.setattr(ms.time, "monotonic", lambda: next(clock))
    assert not svc.wait_device_settled(timeout=25, poll=0)


def test_probe_after_restart_unsettled_is_inconclusive(make_service, monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(svc, "wait_device_settled", lambda timeout=0: False)
    probes = []
    monkeypatch.setattr(svc, "probe_device_reachability", lambda h, p: probes.append(1))
    res = svc.probe_after_device_restart("10.0.2.2", 8090)
    assert res.inconclusive
    assert not res.reachable
    assert "CANNOT" not in res.detail
    assert probes == []


def test_probe_after_restart_retries_until_network_is_back(make_service, monkeypatch):
    svc, _ = make_service()
    monkeypatch.setattr(ms.time, "sleep", lambda s: None)
    monkeypatch.setattr(svc, "wait_device_settled", lambda timeout=0: True)
    seq = [_unreachable(), ms.ReachabilityResult(True, True, "reachable")]
    monkeypatch.setattr(svc, "probe_device_reachability", lambda h, p: seq.pop(0))
    assert svc.probe_after_device_restart("10.0.2.2", 8090).reachable
    assert seq == []


def _unreachable():
    return ms.ReachabilityResult(False, False, "device CANNOT reach mitmproxy")


def test_panel_unreachable_schedules_reprobe(panel, monkeypatch):
    p, _, _, lines = panel
    scheduled = []
    monkeypatch.setattr(p, "_schedule_reprobe", lambda: scheduled.append(1))
    p._apply_reachability_result(_unreachable(), "10.0.2.2:8090")
    assert p._reach_state == "unreachable"
    assert scheduled == [1]
    assert sum(line.startswith("[ERROR]") for line in lines) == 1
    # A quiet periodic re-probe that still fails neither re-logs nor stops.
    p._apply_reachability_result(_unreachable(), "10.0.2.2:8090", None, True)
    assert sum(line.startswith("[ERROR]") for line in lines) == 1
    assert scheduled == [1, 1]
    # ...and one that succeeds retracts the verdict explicitly.
    ok = ms.ReachabilityResult(True, True, "device→mitmproxy reachable")
    p._apply_reachability_result(ok, "10.0.2.2:8090", None, True)
    assert p._reach_state == "ok"
    assert "no longer applies" in lines[-1]


def test_panel_drops_stale_probe_result(panel, monkeypatch):
    p, _, _, lines = panel
    monkeypatch.setattr(p, "_schedule_reprobe", lambda: None)
    p._probe_gen = 5
    p._apply_reachability_result(_unreachable(), "10.0.2.2:8090", 4)
    assert p._reach_state == "unknown"
    assert lines == []


def test_panel_no_settle_probe_after_a_no_restart_install(panel, monkeypatch):
    """The normal Ctrl+N install restarts nothing: no settle wait or probe."""
    p, _, _, _ = panel
    kicks = []
    monkeypatch.setattr(p, "_kick_reachability_probe", lambda **kw: kicks.append(kw))
    monkeypatch.setattr(p, "_kick_settle_watch", lambda reason: kicks.append(reason))
    monkeypatch.setattr(p, "_nudge_unpin", lambda: None)
    p._proxy_state = "ours"
    result = proxy_manager.InjectionResult(success=True, message="ok", api_level=35)
    p._apply_inject_result(result, None, (True, "Chrome CT bypass installed"))
    assert kicks == []
    assert p._ca_ok
    assert p._ct_ok


def test_panel_settle_probe_after_zygote_restart(panel, monkeypatch):
    """Fallback (Zygote restarted) → wait for the device to settle, then
    probe (no immediate probe against a device without network).
    """
    p, _, _, _ = panel
    kicks = []
    monkeypatch.setattr(p, "_kick_reachability_probe", lambda **kw: kicks.append(kw))
    monkeypatch.setattr(p, "_nudge_unpin", lambda: None)
    monkeypatch.setattr(
        proxy_manager.CAManager,
        "bypass_chrome_ct",
        lambda self, path: (False, "skipped"),
    )
    p._proxy_state = "ours"
    result = proxy_manager.InjectionResult(
        success=True,
        message="ok",
        strategy=proxy_manager.InjectionStrategy.BIND_MOUNT,
        api_level=35,
        restarted=True,
    )
    p._apply_inject_result(result, None)
    assert kicks == [{"settle": True, "reason": "the Zygote restart"}]


def test_panel_settle_kick_shows_checking_not_stale(panel, monkeypatch):
    p, _, _, lines = panel
    import threading

    monkeypatch.setattr(threading.Thread, "start", lambda self: None)
    p._reach_state = "unreachable"
    p._kick_reachability_probe(settle=True, reason="the Zygote restart")
    assert p._reach_state == "checking"
    assert "settle" in lines[-1]
    # Device-Proxy flows arriving meanwhile prove it reachable.
    p._note_direct_flow("[FLOW]|t|HTTPS|200|GET|x/y|1KB|")
    assert p._reach_state == "ok"


def test_panel_device_reconnect_reprobes(panel, monkeypatch):
    p, svc, _, _ = panel
    kicks = []
    monkeypatch.setattr(p, "_kick_reachability_probe", lambda **kw: kicks.append(kw))
    monkeypatch.setattr(svc, "is_running", lambda: True)
    p._proxy_state = "ours"
    p._reach_state = "unreachable"
    gen = p._probe_gen
    p._handle_device_change(None)  # disconnect: the verdict no longer applies
    assert p._reach_state == "unknown"
    assert p._probe_gen > gen
    assert kicks == []
    p._handle_device_change(SimpleNamespace(serial="emulator-5556"))
    assert kicks == [{"settle": True, "reason": "device reconnected"}]


def test_panel_reprobe_due_only_while_unreachable(panel, monkeypatch):
    p, svc, _, _ = panel
    kicks = []
    monkeypatch.setattr(p, "_kick_reachability_probe", lambda **kw: kicks.append(kw))
    monkeypatch.setattr(svc, "is_running", lambda: True)
    p._proxy_state = "ours"
    p._reach_state = "ok"
    p._reprobe_due()
    assert kicks == []
    p._reach_state = "unreachable"
    p._reprobe_due()
    assert kicks == [{"quiet": True}]


# ── fix round 3: own process group, UI token, quit-time shutdown ────────


@pytest.fixture
def popen_kwargs(monkeypatch):
    calls = []

    def _popen(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return _FakeProc()

    monkeypatch.setattr(ms, "_find_mitmweb", lambda: "/x/mitmweb")
    monkeypatch.setattr(ms.subprocess, "Popen", _popen)
    monkeypatch.setattr(ms.threading.Thread, "start", lambda self: None)
    monkeypatch.setattr(ms, "_port_busy", lambda host, port: False)
    return calls


def test_mitmweb_runs_in_its_own_group_and_knows_its_parent(make_service, popen_kwargs):
    """H1: SIGTERM restored the proxy but orphaned the mitmweb child."""
    import os

    svc, _ = make_service()
    assert svc.start()
    _cmd, kwargs = popen_kwargs[0]
    assert kwargs["env"]["SANDROID_PARENT_PID"] == str(os.getpid())
    if os.name == "posix":
        assert kwargs["start_new_session"] is True
    svc._cleanup_addon()


def test_stop_of_a_foreign_proc_never_signals_a_process_group(
    make_service, monkeypatch
):
    """Only a real Popen child that leads its own group is killpg'd."""
    import os

    svc, _ = make_service()
    proc = _FakeProc(pid=os.getpid())
    svc._proc = proc
    svc._own_group = True
    groups = []
    monkeypatch.setattr(ms.os, "killpg", lambda *a: groups.append(a))
    svc.stop(release_device_proxy=False)
    assert proc.terminated
    assert groups == []
    assert svc._proc is None


def test_web_ui_token_is_passed_and_used_for_ctrl_o(
    make_service, popen_kwargs, monkeypatch
):
    """M6: Ctrl+O opened mitmweb without its token (403)."""
    monkeypatch.setattr(ms, "_web_password_supported", lambda binary: True)
    svc, _ = make_service(web_port=8091)
    assert svc.start()
    cmd, _kwargs = popen_kwargs[0]
    sets = [cmd[i + 1] for i, a in enumerate(cmd) if a == "--set"]
    password = [s for s in sets if s.startswith("web_password=")]
    assert password
    token = svc._web_token
    assert token
    assert token not in password[0]  # only the argon2 hash is on the command line
    assert svc.web_url() == f"http://127.0.0.1:8091/?token={token}"
    assert svc.web_url(with_token=False) == "http://127.0.0.1:8091/"
    svc._proc.terminated = True
    svc.stop(release_device_proxy=False)
    assert svc._web_token is None
    assert svc.web_url() == "http://127.0.0.1:8091/"


def test_web_password_only_for_a_mitmweb_of_this_environment(monkeypatch):
    import sys

    monkeypatch.setattr(
        "importlib.metadata.version", lambda name: "12.3.1", raising=True
    )
    assert ms._web_password_supported(f"{sys.prefix}/bin/mitmweb")
    assert not ms._web_password_supported("/opt/homebrew/bin/mitmweb")
    monkeypatch.setattr("importlib.metadata.version", lambda name: "10.4.2")
    assert not ms._web_password_supported(f"{sys.prefix}/bin/mitmweb")


def test_token_printed_by_a_foreign_mitmweb_is_remembered(make_service):
    svc, _ = make_service()
    proc = _FakeProc()
    proc.stdout = iter(
        ["Web server listening at http://127.0.0.1:8081/?token=abc123def\n"]
    )
    svc._proc = proc
    svc._read_loop()
    assert svc._web_token == "abc123def"  # noqa: S105
    svc._proc = None


def test_shutdown_releases_the_proxy_and_stops_mitmweb(make_service, monkeypatch):
    svc, _ = make_service()
    calls = []
    monkeypatch.setattr(svc, "release_device_proxy", lambda: calls.append("proxy"))
    svc._proc = _FakeProc()
    monkeypatch.setattr(
        svc, "stop", lambda **kw: calls.append(("stop", kw["release_device_proxy"]))
    )
    svc.shutdown()
    assert calls == ["proxy", ("stop", False)]


def test_probe_adb_failures_stay_out_of_the_ticker(caplog):
    """M7: raw ``ADB command warning (<command line>)`` lines in the ticker."""
    import logging

    from sandroid.core.adb_utils import log_adb_result, quiet_adb_warnings

    with caplog.at_level(logging.DEBUG, logger="sandroid.core.adb_utils"):
        with quiet_adb_warnings():
            log_adb_result("shell toybox nc ...", "", "error: closed")
        log_adb_result("shell ls", "", "error: closed")
    levels = [r.levelno for r in caplog.records if "ADB command" in r.getMessage()]
    assert levels == [logging.DEBUG, logging.WARNING]


# ── snapshot loads reset the device proxy (M-29) ─────────────────────────


class _SettablePM(_FakePM):
    def __init__(self, current, accept=True):
        super().__init__(current)
        self.accept = accept
        self.set_calls: list[str] = []

    def set_proxy(self, config):
        self.set_calls.append(config.address)
        if self.accept:
            self.current = config.address
            return True, "ok"
        return False, "Proxy was not set correctly"


@pytest.fixture
def settable_pm(monkeypatch):
    pm = _SettablePM("")
    monkeypatch.setattr(proxy_manager, "ProxyManager", lambda: pm)
    monkeypatch.setattr(proxy_manager, "_reverse_registered", lambda port: False)
    return pm


def test_snapshot_load_reapplies_our_device_proxy_while_mitm_runs(
    make_service, settable_pm, caplog
):
    svc, _ = make_service()
    svc._proc = _FakeProc()  # mitmweb running
    svc.note_device_proxy("10.0.2.2:8090")
    settable_pm.current = ""  # the snapshot came back with http_proxy :0
    with caplog.at_level("INFO"):
        assert svc.reapply_device_proxy() == "restored"
    assert settable_pm.current == "10.0.2.2:8090"
    assert svc.owned_device_proxy == "10.0.2.2:8090"
    # A restore that worked is routine: INFO, not WARNING.
    (record,) = [r for r in caplog.records if "re-applied 10.0.2.2:8090" in r.message]
    assert record.levelname == "INFO"


def test_snapshot_load_keeps_a_proxy_that_survived(make_service, settable_pm):
    svc, _ = make_service()
    svc._proc = _FakeProc()
    svc.note_device_proxy("10.0.2.2:8090")
    settable_pm.current = "10.0.2.2:8090"
    assert svc.reapply_device_proxy() == "kept"
    assert settable_pm.set_calls == []


def test_snapshot_load_without_our_proxy_costs_no_adb(make_service, monkeypatch):
    svc, _ = make_service()

    def boom():
        raise AssertionError("no adb/ProxyManager without an owned proxy")

    monkeypatch.setattr(proxy_manager, "ProxyManager", boom)
    assert svc.reapply_device_proxy() == "none"


def test_snapshot_load_proxy_lost_after_mitm_stopped_is_forgotten(
    make_service, settable_pm
):
    svc, _ = make_service()
    svc.note_device_proxy("10.0.2.2:8090")  # mitmweb no longer runs
    assert svc.reapply_device_proxy() == "stopped"
    assert settable_pm.set_calls == []
    assert svc.owned_device_proxy is None


def test_snapshot_load_proxy_reapply_failure_is_loud(make_service, settable_pm, caplog):
    svc, _ = make_service()
    svc._proc = _FakeProc()
    svc.note_device_proxy("10.0.2.2:8090")
    settable_pm.accept = False
    with caplog.at_level("ERROR"):
        assert svc.reapply_device_proxy() == "failed"
    assert "will NOT see" in caplog.text


def test_emulator_load_snapshot_restores_the_device_proxy(monkeypatch):
    """Every snapshot load (Play's replays, picker, slots) re-checks it."""
    import time as _time

    from sandroid.services.emulator_service import EmulatorService

    class FakeAdb:
        def send_telnet_command(self, command, serial=None):
            return "OK", ""

        def send_adb_command(self, command, serial=None):
            if command == "get-state":
                return "device", ""
            if command == "shell getenforce":
                return "Permissive\n", ""
            if command == "shell date +%s":
                return str(int(_time.time())), ""
            return "", ""

    calls = []

    class _Svc:
        def reapply_device_proxy(self, serial=None):
            calls.append(serial)
            return "restored"

    svc = EmulatorService()
    svc._get_adb = lambda: FakeAdb()
    monkeypatch.setattr(ms, "_INSTANCE", _Svc())
    assert svc.load_snapshot("tmp", serial="emulator-5554") is True
    assert calls == ["emulator-5554"]
    # mitmproxy never started this session: nothing to check, no service made
    monkeypatch.setattr(ms, "_INSTANCE", None)
    assert svc.load_snapshot("tmp") is True
    assert ms._INSTANCE is None


def test_pid_listening_reads_the_children_from_one_ps_call(monkeypatch):
    """R3-B2: ``Process.children`` scans every host process (tens of seconds
    on a busy host) on each poll of the start wait; one ``ps`` call instead.
    """
    import psutil

    from sandroid.core import background_tracker

    listen = SimpleNamespace(
        status=psutil.CONN_LISTEN, laddr=SimpleNamespace(port=8390)
    )

    class _Proc:
        def __init__(self, pid):
            self.pid = pid

        def children(self, recursive=False):
            raise AssertionError("psutil's full scan must not run")

        def net_connections(self, kind="tcp"):
            return [listen] if self.pid == 43 else []

    monkeypatch.setattr(psutil, "Process", _Proc)
    monkeypatch.setattr(background_tracker, "descendant_pids", lambda root: [43])
    assert ms._pid_listening(42, 8390) is True
    assert ms._pid_listening(42, 8391) is False

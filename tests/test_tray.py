from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from gemini_local_mcp import tray

TEST_SECRET_ID = "client-secret-id-do-not-leak"
TEST_SECRET_KEY = "super-secret-oauth-key-do-not-leak"
TEST_PASSPHRASE = "owner-secret-passphrase-do-not-leak"


def _make_fake_workspace(tmp_path: Path) -> tuple[Path, Path]:
    server_root = tmp_path / "gemini-local-mcp"
    server_root.mkdir()
    (server_root / "permissions.json").write_text(
        json.dumps({"permissions": {"deny": ["secrets/**"]}}),
        encoding="utf-8",
    )

    target_repo = tmp_path / "my-target-repo"
    target_repo.mkdir()
    (target_repo / ".git").mkdir()

    env_path = server_root / ".env"
    env_path.write_text(
        "\n".join(
            [
                "# Comment line",
                "",
                "PUBLIC_BASE_URL='https://devbox.tail1234.ts.net'",
                'MCP_PORT="8765"',
                "FUNNEL_PORT=8443",
                f"ALLOWED_PROJECT_ROOT={target_repo}",
                f"OAUTH_CLIENT_ID={TEST_SECRET_ID}",
                f"OAUTH_CLIENT_SECRET={TEST_SECRET_KEY}",
                f"OWNER_APPROVAL_PASSPHRASE={TEST_PASSPHRASE}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return server_root, target_repo


class _FakePopen:
    def __init__(
        self,
        cmd: list[str],
        *,
        hang_on_wait: bool = False,
        initial_rc: int | None = None,
    ) -> None:
        self.cmd = list(cmd)
        self.hang_on_wait = hang_on_wait
        self.returncode: int | None = initial_rc
        self.terminated = False
        self.killed = False
        self._handle = 12345

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        if not self.hang_on_wait and self.returncode is None:
            self.returncode = 0

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        if self.hang_on_wait and not self.killed:
            raise subprocess.TimeoutExpired(self.cmd, timeout or 1.0)
        if self.returncode is None:
            self.returncode = 0
        return self.returncode


class _DummyJobObject:
    def __init__(self) -> None:
        self.assigned: list[Any] = []
        self.closed = False

    def assign_process(self, proc: Any) -> None:
        self.assigned.append(proc)

    def close(self) -> None:
        self.closed = True


def test_parse_env_file_and_preflight_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, target_repo = _make_fake_workspace(tmp_path)
    parsed = tray.parse_env_file(server_root / ".env")
    assert parsed["PUBLIC_BASE_URL"] == "https://devbox.tail1234.ts.net"
    assert parsed["MCP_PORT"] == "8765"
    assert parsed["FUNNEL_PORT"] == "8443"

    cfg = tray.validate_preflight_env(parsed, server_root)
    assert cfg.mcp_port == 8765
    assert cfg.funnel_port == 8443
    assert cfg.repo_name == target_repo.name
    assert TEST_SECRET_ID not in repr(cfg)
    assert TEST_SECRET_KEY not in repr(cfg)
    assert TEST_PASSPHRASE not in repr(cfg)

    # Default FUNNEL_PORT -> 443; invalid FUNNEL_PORT rejected
    without_funnel = {k: v for k, v in parsed.items() if k != "FUNNEL_PORT"}
    assert tray.validate_preflight_env(without_funnel, server_root).funnel_port == 443
    for valid_port in ("443", "8443", "10000"):
        assert tray.validate_preflight_env({**parsed, "FUNNEL_PORT": valid_port}, server_root).funnel_port == int(valid_port)
    with pytest.raises(tray.PreflightError, match="FUNNEL_PORT"):
        tray.validate_preflight_env({**parsed, "FUNNEL_PORT": "8080"}, server_root)

    # Unsafe PUBLIC_BASE_URL cases
    for bad_url in (
        "",
        "https://your-machine.your-tailnet.ts.net",
        "http://devbox.tail1234.ts.net",
        "https://devbox.tail1234.ts.net/",
    ):
        with pytest.raises(tray.PreflightError):
            tray.validate_preflight_env({**parsed, "PUBLIC_BASE_URL": bad_url}, server_root)

    # Unsafe ALLOWED_PROJECT_ROOT cases
    no_git_dir = tmp_path / "no-git-repo"
    no_git_dir.mkdir()
    nested_inside = server_root / "nested"
    nested_inside.mkdir()
    drive_root = Path(server_root.resolve().anchor)
    for bad_root in (
        tray.PLACEHOLDER_PROJECT_ROOT,
        str(Path.home()),
        str(drive_root),
        str(server_root),
        str(nested_inside),
        str(no_git_dir),
        str(tmp_path / "does-not-exist"),
    ):
        with pytest.raises(tray.PreflightError):
            tray.validate_preflight_env({**parsed, "ALLOWED_PROJECT_ROOT": bad_root}, server_root)

    # Short / missing OAuth secrets rejected without leaking values
    short_secret = "too_short"
    for secret_key in ("OAUTH_CLIENT_ID", "OAUTH_CLIENT_SECRET", "OWNER_APPROVAL_PASSPHRASE"):
        with pytest.raises(tray.PreflightError, match=secret_key) as exc_info:
            tray.validate_preflight_env({**parsed, secret_key: short_secret}, server_root)
        assert short_secret not in str(exc_info.value)

    # get_mcp_endpoint_url + update_env_project_root preserve comments/secrets
    assert tray.get_mcp_endpoint_url(server_root) == "https://devbox.tail1234.ts.net/mcp"
    second_repo = tmp_path / "second-repo"
    second_repo.mkdir()
    (second_repo / ".git").mkdir()
    monkeypatch.setattr(tray, "_restrict_file_permissions", lambda *_: None)
    resolved_second = tray.update_env_project_root(server_root / ".env", second_repo, server_root)
    assert resolved_second == second_repo.resolve()
    env_text = (server_root / ".env").read_text(encoding="utf-8")
    assert "# Comment line" in env_text
    assert TEST_SECRET_ID in env_text
    assert TEST_PASSPHRASE in env_text
    assert tray.parse_env_file(server_root / ".env")["ALLOWED_PROJECT_ROOT"] == second_repo.resolve().as_posix()

    # rotate_stderr_log_if_needed rotates >= max_bytes and locks ACLs
    stderr_log = server_root / "mcp-stderr.log"
    stderr_log.write_bytes(b"x" * 256)
    tray.rotate_stderr_log_if_needed(stderr_log, max_bytes=100)
    assert not stderr_log.exists()
    assert Path(f"{stderr_log}.1").read_bytes() == b"x" * 256


def test_bridge_start_polls_health_before_funnel_and_uses_no_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, _ = _make_fake_workspace(tmp_path)
    monkeypatch.setattr(tray, "lock_sensitive_files", lambda *_: None)
    monkeypatch.setattr(tray.shutil, "which", lambda name: r"C:\Program Files\Tailscale\tailscale.exe" if name == "tailscale" else None)

    events: list[str] = []
    popen_calls: list[tuple[list[str], dict[str, Any]]] = []
    run_calls: list[tuple[list[str], dict[str, Any]]] = []
    procs: list[_FakePopen] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        run_calls.append((list(cmd), kwargs))
        if cmd[1:3] == ["status", "--json"]:
            events.append("tailscale_status")
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"BackendState": "Running"}), stderr="")
        if cmd[1] == "funnel" and "off" in cmd:
            events.append("funnel_off")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        popen_calls.append((list(cmd), kwargs))
        if "-m" in cmd:
            events.append("spawn_server")
        elif len(cmd) >= 2 and cmd[1] == "funnel":
            events.append("spawn_funnel")
        p = _FakePopen(cmd)
        procs.append(p)
        return p

    # First call (pre-start port-in-use check) -> False;
    # Next 2 calls (startup poll) -> False, True.
    health_results = iter([False, False, True])

    def fake_health(port: int, timeout: float) -> bool:
        val = next(health_results, True)
        events.append(f"health:{val}")
        return val

    monkeypatch.setattr(tray.subprocess, "run", fake_run)
    monkeypatch.setattr(tray.subprocess, "Popen", fake_popen)

    job = _DummyJobObject()
    controller = tray.BridgeController(
        repo_root=server_root,
        probe_health_fn=fake_health,
        startup_health_interval=0.01,
        watcher_process_interval=0.05,
        funnel_settle_seconds=0.01,
        job_object=job,  # type: ignore[arg-type]
    )

    try:
        assert controller.start(wait_for_tailscale=False) is True
        assert controller.snapshot.state == tray.BridgeState.RUNNING
        assert controller.snapshot.repo_name == "my-target-repo"
        assert events == [
            "tailscale_status",
            "health:False",
            "spawn_server",
            "health:False",
            "health:True",
            "spawn_funnel",
        ]
        # Funnel was launched in foreground mode (no --bg)
        funnel_cmd = popen_calls[1][0]
        assert funnel_cmd == [
            r"C:\Program Files\Tailscale\tailscale.exe",
            "funnel",
            "--https=8443",
            "http://127.0.0.1:8765",
        ]
        assert "--bg" not in funnel_cmd
        assert len(job.assigned) == 2
        if sys.platform == "win32":
            for _, kw in popen_calls:
                assert kw.get("creationflags") == subprocess.CREATE_NO_WINDOW
            for _, kw in run_calls:
                assert kw.get("creationflags") == subprocess.CREATE_NO_WINDOW
    finally:
        controller.shutdown()


def test_bridge_start_rejects_already_responding_port_and_retries_autostart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, _ = _make_fake_workspace(tmp_path)
    monkeypatch.setattr(tray, "lock_sensitive_files", lambda *_: None)
    monkeypatch.setattr(tray.shutil, "which", lambda name: "tailscale")

    # 1. Fail fast when wait_for_tailscale=False and BackendState is Stopped
    monkeypatch.setattr(
        tray.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"BackendState": "Stopped"}), stderr=""),
    )
    ctrl_fast = tray.BridgeController(repo_root=server_root, probe_health_fn=lambda *_: False, job_object=_DummyJobObject())  # type: ignore[arg-type]
    assert ctrl_fast.start(wait_for_tailscale=False) is False
    assert ctrl_fast.snapshot.state == tray.BridgeState.ERROR

    # 2. Succeed on wait_for_tailscale=True when Tailscale transitions Stopped -> Running,
    #    then reject if /health is already responding before spawning.
    ts_states = iter(["Stopped", "Running"])
    monkeypatch.setattr(
        tray.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"BackendState": next(ts_states, "Running")}),
            stderr="",
        ),
    )
    ctrl_port_busy = tray.BridgeController(
        repo_root=server_root,
        probe_health_fn=lambda *_: True,
        autostart_tailscale_timeout=2.0,
        autostart_tailscale_interval=0.01,
        job_object=_DummyJobObject(),  # type: ignore[arg-type]
    )
    assert ctrl_port_busy.start(wait_for_tailscale=True) is False
    assert ctrl_port_busy.snapshot.state == tray.BridgeState.ERROR
    assert "already responding" in (ctrl_port_busy.snapshot.error_message or "")


def test_bridge_stop_turns_funnel_off_and_kills_hanging_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, _ = _make_fake_workspace(tmp_path)
    monkeypatch.setattr(tray, "lock_sensitive_files", lambda *_: None)
    monkeypatch.setattr(tray.shutil, "which", lambda name: "tailscale")

    funnel_off_cmds: list[list[str]] = []
    spawned: list[_FakePopen] = []

    def fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["status", "--json"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"BackendState": "Running"}), stderr="")
        if cmd[1] == "funnel" and "off" in cmd:
            funnel_off_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def fake_popen(cmd: list[str], **kw: Any) -> _FakePopen:
        proc = _FakePopen(cmd, hang_on_wait=True)
        spawned.append(proc)
        return proc

    health_calls = iter([False, True])
    monkeypatch.setattr(tray.subprocess, "run", fake_run)
    monkeypatch.setattr(tray.subprocess, "Popen", fake_popen)

    notifications: list[tuple[str, str]] = []
    controller = tray.BridgeController(
        repo_root=server_root,
        on_notify=lambda t, m: notifications.append((t, m)),
        probe_health_fn=lambda *_: next(health_calls, True),
        startup_health_interval=0.01,
        watcher_process_interval=0.02,
        funnel_settle_seconds=0.01,
        job_object=_DummyJobObject(),  # type: ignore[arg-type]
    )

    assert controller.start(wait_for_tailscale=False) is True
    controller.stop()

    assert controller.snapshot.state == tray.BridgeState.STOPPED
    assert funnel_off_cmds == [["tailscale", "funnel", "--https=8443", "off"]]
    assert all(p.terminated and p.killed for p in spawned)
    assert notifications == []


def test_crash_recovery_on_server_exit_funnel_exit_and_health_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, _ = _make_fake_workspace(tmp_path)
    monkeypatch.setattr(tray, "lock_sensitive_files", lambda *_: None)
    monkeypatch.setattr(tray.shutil, "which", lambda name: "tailscale")

    def run_crash_scenario(mode: str) -> None:
        funnel_off_cmds: list[list[str]] = []
        spawned: list[_FakePopen] = []
        notifications: list[tuple[str, str]] = []
        error_event = threading.Event()
        health_probe_count = 0

        def fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            if cmd[1:3] == ["status", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"BackendState": "Running"}), stderr="")
            if cmd[1] == "funnel" and "off" in cmd:
                funnel_off_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        def fake_popen(cmd: list[str], **kw: Any) -> _FakePopen:
            proc = _FakePopen(cmd)
            spawned.append(proc)
            return proc

        def fake_health(port: int, timeout: float) -> bool:
            nonlocal health_probe_count
            health_probe_count += 1
            if health_probe_count == 1:
                return False  # pre-start port check
            if health_probe_count == 2:
                return True   # startup poll
            return mode != "health_fail"

        def on_state(snap: tray.BridgeSnapshot) -> None:
            if snap.state == tray.BridgeState.ERROR:
                error_event.set()

        monkeypatch.setattr(tray.subprocess, "run", fake_run)
        monkeypatch.setattr(tray.subprocess, "Popen", fake_popen)

        controller = tray.BridgeController(
            repo_root=server_root,
            on_state_change=on_state,
            on_notify=lambda t, m: notifications.append((t, m)),
            probe_health_fn=fake_health,
            startup_health_interval=0.01,
            watcher_process_interval=0.01,
            watcher_health_interval=0.01 if mode == "health_fail" else 60.0,
            funnel_settle_seconds=0.01,
            job_object=_DummyJobObject(),  # type: ignore[arg-type]
        )
        try:
            assert controller.start(wait_for_tailscale=False) is True
            server_proc, funnel_proc = spawned[0], spawned[1]
            if mode == "server_exit":
                server_proc.returncode = 1
            elif mode == "funnel_exit":
                funnel_proc.returncode = 2

            assert error_event.wait(timeout=2.0), f"Timed out waiting for ERROR in mode={mode}"
            assert controller.snapshot.state == tray.BridgeState.ERROR
            assert ["tailscale", "funnel", "--https=8443", "off"] in funnel_off_cmds
            assert len(notifications) == 1
            title, msg = notifications[0]
            if mode == "funnel_exit":
                assert "mcp-stderr.log" in msg
            else:
                assert "mcp-stderr.log" in msg and "mcp-audit.log" in msg
            for secret in (TEST_SECRET_ID, TEST_SECRET_KEY, TEST_PASSPHRASE):
                assert secret not in title
                assert secret not in msg
            if mode == "server_exit":
                assert funnel_proc.terminated
            else:
                assert server_proc.terminated
        finally:
            controller.shutdown()

    for scenario in ("server_exit", "funnel_exit", "health_fail"):
        run_crash_scenario(scenario)


def test_controller_logs_dns_warning_and_file_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, _ = _make_fake_workspace(tmp_path)
    assert hasattr(tray, "BridgeController")

    # Ensure stderr redirection uses mcp-stderr.log rather than mcp-audit.log
    popen_stderr_paths: list[str] = []
    monkeypatch.setattr(tray, "lock_sensitive_files", lambda *_: None)
    monkeypatch.setattr(tray.shutil, "which", lambda name: "tailscale" if name == "tailscale" else None)
    monkeypatch.setattr(
        tray.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"BackendState": "Running"}), stderr=""),
    )

    def _capture_popen(cmd: list[str], **kw: Any) -> _FakePopen:
        stderr_obj = kw.get("stderr")
        if stderr_obj is not None and hasattr(stderr_obj, "name"):
            popen_stderr_paths.append(str(stderr_obj.name))
        return _FakePopen(cmd)

    health_seq = iter([False, True])
    monkeypatch.setattr(tray.subprocess, "Popen", _capture_popen)
    ctrl_logs = tray.BridgeController(
        repo_root=server_root,
        probe_health_fn=lambda *_: next(health_seq, True),
        startup_health_interval=0.01,
        watcher_process_interval=0.05,
        funnel_settle_seconds=0.01,
        job_object=_DummyJobObject(),  # type: ignore[arg-type]
    )
    try:
        assert ctrl_logs.start(wait_for_tailscale=False) is True
        assert popen_stderr_paths
        assert all(Path(p).name == "mcp-stderr.log" for p in popen_stderr_paths)
    finally:
        ctrl_logs.shutdown()

    # Tailscale DNS mismatch triggers warning notification on start
    notifications: list[tuple[str, str]] = []
    monkeypatch.setattr(
        tray.subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"BackendState": "Running", "Self": {"DNSName": "wrongbox.tail9999.ts.net."}}),
            stderr="",
        ),
    )
    mismatch_seq = iter([False, True])
    ctrl_warn = tray.BridgeController(
        repo_root=server_root,
        on_notify=lambda t, m: notifications.append((t, m)),
        probe_health_fn=lambda *_: next(mismatch_seq, True),
        startup_health_interval=0.01,
        watcher_process_interval=0.05,
        funnel_settle_seconds=0.01,
        job_object=_DummyJobObject(),  # type: ignore[arg-type]
    )
    try:
        assert ctrl_warn.start(wait_for_tailscale=False) is True
        assert any("wrongbox.tail9999.ts.net" in msg for _, msg in notifications)
    finally:
        ctrl_warn.shutdown()

    # File open creates missing audit log and falls back to notepad.exe on WinError
    audit_path = server_root / "mcp-audit.log"
    assert not audit_path.exists()
    popen_cmds: list[list[str]] = []
    monkeypatch.setattr(tray.subprocess, "Popen", lambda cmd, **kw: popen_cmds.append(list(cmd)) or _FakePopen(cmd))
    if sys.platform == "win32":
        monkeypatch.setattr(os, "startfile", MagicMock(side_effect=OSError("No association")))
        tray.open_file_safely(audit_path, ensure_exists=True)
        assert audit_path.exists()
        assert popen_cmds == [["notepad.exe", str(audit_path)]]
    else:
        tray.open_file_safely(audit_path, ensure_exists=True)
        assert audit_path.exists()
        assert len(popen_cmds) == 1


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray menu requires pystray and pillow")
def test_build_tray_menu_windows(tmp_path: Path) -> None:
    if sys.platform != "win32":
        return

    import pystray

    server_root, _ = _make_fake_workspace(tmp_path)

    # Distinct 64x64 RGBA icons per state
    colors = set()
    for state in tray.BridgeState:
        img = tray.render_badge_icon(state)
        assert img.size == (64, 64)
        assert img.mode == "RGBA"
        colors.add(img.getpixel((10, 10)))
    assert len(colors) >= 4

    controller = tray.BridgeController(repo_root=server_root, job_object=_DummyJobObject())  # type: ignore[arg-type]

    def noop(*_args: Any) -> None:
        return None

    menu = tray.build_tray_menu(
        controller,
        on_start=noop,
        on_stop=noop,
        on_restart=noop,
        on_open_audit=noop,
        on_open_env=noop,
        on_open_permissions=noop,
        on_quit=noop,
    )
    items = list(menu.items)
    assert len(items) == 14
    assert items[4] is pystray.Menu.SEPARATOR
    assert items[5].text == "Switch Target Repo..."
    assert items[6].text == "Copy MCP Endpoint URL"
    assert items[7] is pystray.Menu.SEPARATOR
    assert items[8].text == "Open Audit Log"
    assert items[9].text == "Open Stderr Log"
    assert items[12] is pystray.Menu.SEPARATOR

    # Header disabled; Start enabled in STOPPED; Stop disabled in STOPPED
    assert items[0].enabled is False
    assert items[1].text == "Start Bridge"
    assert items[1].enabled is True
    assert items[2].text == "Stop Bridge"
    assert items[2].enabled is False

    # Stop Bridge enabled during STARTING; Switch Target Repo disabled during STARTING
    controller._set_state(tray.BridgeState.STARTING)
    assert items[2].enabled is True
    assert items[1].enabled is False
    assert items[3].enabled is False
    assert items[5].enabled is False


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray/Win32 test")
def test_export_tray_icon_and_cli_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if sys.platform != "win32":
        return

    from PIL import Image

    large = tray.render_badge_icon(tray.BridgeState.RUNNING, size=256)
    assert large.size == (256, 256)
    assert large.mode == "RGBA"

    ico_path = tmp_path / "nested" / "tray.ico"
    returned = tray.export_tray_icon(ico_path)
    assert returned == ico_path
    assert ico_path.is_file()
    with Image.open(ico_path) as opened:
        assert opened.format == "ICO"
        assert opened.size[0] >= 16

    cli_ico = tmp_path / "cli.ico"
    mutex_called = False

    def fail_if_mutex_acquired(self: tray.SingleInstanceMutex) -> bool:
        nonlocal mutex_called
        mutex_called = True
        return False

    monkeypatch.setattr(tray.SingleInstanceMutex, "acquire", fail_if_mutex_acquired)
    monkeypatch.setattr(
        tray.pystray,
        "Icon",
        MagicMock(side_effect=AssertionError("pystray.Icon should not run in --export-icon mode")),
    )

    assert tray.main(["--export-icon", str(cli_ico)]) == 0
    assert not mutex_called
    assert cli_ico.is_file()
    with Image.open(cli_ico) as opened_cli:
        assert opened_cli.format == "ICO"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows tray/Win32 test")
def test_copy_text_to_clipboard_frees_hmem_only_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform != "win32":
        return

    import ctypes

    monkeypatch.setattr(tray.sys, "platform", "win32")

    def _run_case(*, open_ok: int, set_data_ok: int) -> tuple[list[int], int]:
        freed: list[int] = []
        closed = 0

        class _FakeFn:
            def __init__(self, impl: Any) -> None:
                self._impl = impl
                self.argtypes: Any = None
                self.restype: Any = None

            def __call__(self, *args: Any) -> Any:
                return self._impl(*args)

        class _FakeKernel32:
            def __init__(self) -> None:
                self.GlobalAlloc = _FakeFn(lambda _flags, _size: 0xABCD)
                self.GlobalFree = _FakeFn(lambda h: freed.append(h) or 0)
                self.GlobalLock = _FakeFn(lambda _h: 0x1000)
                self.GlobalUnlock = _FakeFn(lambda _h: 1)

        class _FakeUser32:
            def __init__(self) -> None:
                self.OpenClipboard = _FakeFn(lambda _hwnd: open_ok)
                self.EmptyClipboard = _FakeFn(lambda: 1)
                self.SetClipboardData = _FakeFn(lambda _fmt, _h: 0xABCD if set_data_ok else 0)

                def _close() -> int:
                    nonlocal closed
                    closed += 1
                    return 1

                self.CloseClipboard = _FakeFn(_close)

        k32 = _FakeKernel32()
        u32 = _FakeUser32()
        monkeypatch.setattr(ctypes, "WinDLL", lambda name, **_kw: k32 if name == "kernel32" else u32)
        monkeypatch.setattr(ctypes, "memmove", lambda *_args: None)

        if open_ok and set_data_ok:
            tray.copy_text_to_clipboard("https://example.ts.net/mcp")
        else:
            with pytest.raises(OSError):
                tray.copy_text_to_clipboard("https://example.ts.net/mcp")
        return freed, closed

    freed_ok, closed_ok = _run_case(open_ok=1, set_data_ok=1)
    assert freed_ok == []
    assert closed_ok == 1

    freed_open_fail, closed_open_fail = _run_case(open_ok=0, set_data_ok=1)
    assert freed_open_fail == [0xABCD]
    assert closed_open_fail == 0

    freed_set_fail, closed_set_fail = _run_case(open_ok=1, set_data_ok=0)
    assert freed_set_fail == [0xABCD]
    assert closed_set_fail == 1


def test_tray_main_exits_cleanly_on_non_windows(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(tray.sys, "platform", "linux")
    with pytest.raises(SystemExit) as exc_info:
        tray.main(["--version"])
    assert exc_info.value.code == 0
    assert tray.PACKAGE_VERSION in capsys.readouterr().out

    assert tray.main([]) == 1
    assert "./start.sh" in capsys.readouterr().err


def test_native_windows_job_object_suspend_assign_resume_and_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[str] = []

    class _FakeWin32Error(Exception):
        def __init__(self, winerror: int = 5) -> None:
            super().__init__(f"winerror={winerror}")
            self.winerror = winerror

    class _FakePyWinTypes:
        error = _FakeWin32Error

    class _FakeWin32Con:
        CREATE_NO_WINDOW = 0x08000000
        CREATE_SUSPENDED = 0x00000004
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001

    class _FakeWin32Job:
        JobObjectExtendedLimitInformation = 9
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

        def CreateJobObject(self, _sa: Any, _name: str) -> int:
            events.append("create_job")
            return 777

        def QueryInformationJobObject(self, _job: int, _cls: int) -> dict[str, Any]:
            return {"BasicLimitInformation": {"LimitFlags": 0}}

        def SetInformationJobObject(self, _job: int, _cls: int, info: dict[str, Any]) -> None:
            assert info["BasicLimitInformation"]["LimitFlags"] & self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            events.append("configure_job")

        def AssignProcessToJobObject(self, job: int, proc_handle: int) -> None:
            events.append(f"assign:{job}:{proc_handle}")

        def TerminateJobObject(self, job: int, code: int) -> None:
            events.append(f"terminate:{job}:{code}")

    class _FakeWin32Api:
        def OpenProcess(self, _access: int, _inherit: bool, pid: int) -> int:
            events.append(f"open:{pid}")
            return 900 + pid

        def CloseHandle(self, handle: int) -> None:
            events.append(f"close:{handle}")

    class _FakeProc:
        def __init__(self, pid: int, flags: int) -> None:
            self.pid = pid
            self.flags = flags
            self._handle = 500 + pid
            self.terminated = False

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float | None = None) -> int:
            return 0

    spawned: list[_FakeProc] = []

    def _fake_popen(cmd: list[str], **kw: Any) -> _FakeProc:
        flags = int(kw.get("creationflags", 0))
        events.append(f"popen:suspended={bool(flags & _FakeWin32Con.CREATE_SUSPENDED)}")
        proc = _FakeProc(pid=10 + len(spawned), flags=flags)
        spawned.append(proc)
        return proc

    monkeypatch.setattr(tray.sys, "platform", "win32")
    monkeypatch.setattr(tray, "pywintypes", _FakePyWinTypes())
    monkeypatch.setattr(tray, "win32con", _FakeWin32Con())
    monkeypatch.setattr(tray, "win32job", _FakeWin32Job())
    monkeypatch.setattr(tray, "win32api", _FakeWin32Api())
    monkeypatch.setattr(tray, "_STDLIB_POPEN", _fake_popen)
    monkeypatch.setattr(tray.subprocess, "Popen", _fake_popen)

    resume_calls: list[int] = []
    monkeypatch.setattr(tray, "_resume_windows_pid", lambda pid: resume_calls.append(pid) or events.append(f"resume:{pid}"))

    job = tray.ProcessJobObject()
    proc = job.spawn_process(["python.exe", "-c", "pass"])
    assert proc.pid == 10
    assert resume_calls == [10]
    assert events.index("popen:suspended=True") < events.index("assign:777:910") < events.index("resume:10")

    job.close()
    assert "terminate:777:1" in events
    assert "close:777" in events

    # Fallback: if resume raises OSError, terminate suspended process and respawn unsuspended
    def _fail_resume(_pid: int) -> None:
        raise OSError("resume blocked")

    monkeypatch.setattr(tray, "_resume_windows_pid", _fail_resume)
    fallback_proc = job.spawn_process(["python.exe", "-c", "pass"])
    assert spawned[1].terminated is True
    assert fallback_proc is spawned[2]
    assert not (spawned[2].flags & _FakeWin32Con.CREATE_SUSPENDED)
    job.close()


def test_real_windows_job_object_terminates_child_on_close() -> None:
    if sys.platform != "win32":
        pytest.skip("Real Win32 Job Object smoke test runs on Windows")

    job = tray.ProcessJobObject()
    proc = job.spawn_process([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert proc.poll() is None
        job.close()
        rc = proc.wait(timeout=3.0)
        assert rc is not None
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2.0)
        job.close()


def test_watch_loop_stop_race_does_not_overwrite_stopped_or_notify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, _ = _make_fake_workspace(tmp_path)
    monkeypatch.setattr(tray, "lock_sensitive_files", lambda *_: None)
    monkeypatch.setattr(tray.shutil, "which", lambda name: "tailscale")

    spawned: list[_FakePopen] = []
    notifications: list[tuple[str, str]] = []
    teardown_entered = threading.Event()
    release_teardown = threading.Event()

    def fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["status", "--json"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"BackendState": "Running"}), stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def fake_popen(cmd: list[str], **kw: Any) -> _FakePopen:
        proc = _FakePopen(cmd)
        spawned.append(proc)
        return proc

    health_calls = iter([False, True])
    monkeypatch.setattr(tray.subprocess, "run", fake_run)
    monkeypatch.setattr(tray.subprocess, "Popen", fake_popen)

    controller = tray.BridgeController(
        repo_root=server_root,
        on_notify=lambda t, m: notifications.append((t, m)),
        probe_health_fn=lambda *_: next(health_calls, True),
        startup_health_interval=0.01,
        watcher_process_interval=0.01,
        funnel_settle_seconds=0.01,
        job_object=_DummyJobObject(),  # type: ignore[arg-type]
    )
    orig_teardown = controller._teardown_resources

    def blocking_teardown(**kwargs: Any) -> None:
        if threading.current_thread().name == "gemini-local-mcp-watcher":
            teardown_entered.set()
            release_teardown.wait(timeout=3.0)
        orig_teardown(**kwargs)

    controller._teardown_resources = blocking_teardown  # type: ignore[method-assign]

    assert controller.start(wait_for_tailscale=False) is True
    watcher = controller._watcher_thread
    assert watcher is not None
    # Trigger watcher crash handling while holding teardown open.
    spawned[0].returncode = 1
    assert teardown_entered.wait(timeout=2.0)

    stop_thread = threading.Thread(target=controller.stop, daemon=True)
    stop_thread.start()
    stop_thread.join(timeout=2.5)
    # Release watcher teardown after stop() invalidated the session.
    release_teardown.set()
    watcher.join(timeout=2.0)
    stop_thread.join(timeout=2.0)

    assert controller.snapshot.state == tray.BridgeState.STOPPED
    assert notifications == []


def test_process_job_object_unassigned_tracking_and_kill_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _FakeWin32Error(Exception):
        def __init__(self, winerror: int = 5) -> None:
            super().__init__(f"winerror={winerror}")
            self.winerror = winerror

    class _FakePyWinTypes:
        error = _FakeWin32Error

    class _FakeWin32Con:
        CREATE_NO_WINDOW = 0x08000000
        CREATE_SUSPENDED = 0x00000004
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001

    class _FakeWin32Job:
        JobObjectExtendedLimitInformation = 9
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

        def CreateJobObject(self, _sa: Any, _name: str) -> int:
            return 888

        def QueryInformationJobObject(self, _job: int, _cls: int) -> dict[str, Any]:
            return {"BasicLimitInformation": {"LimitFlags": 0}}

        def SetInformationJobObject(self, _job: int, _cls: int, _info: dict[str, Any]) -> None:
            return None

        def AssignProcessToJobObject(self, _job: int, _proc_handle: int) -> None:
            raise _FakeWin32Error(5)

        def TerminateJobObject(self, _job: int, _code: int) -> None:
            return None

    class _FakeWin32Api:
        def OpenProcess(self, _access: int, _inherit: bool, pid: int) -> int:
            return 1000 + pid

        def CloseHandle(self, _handle: int) -> None:
            return None

    spawned: list[_FakePopen] = []

    def _fake_popen(cmd: list[str], **kw: Any) -> _FakePopen:
        proc = _FakePopen(cmd, hang_on_wait=True)
        proc.pid = 20 + len(spawned)  # type: ignore[attr-defined]
        spawned.append(proc)
        return proc

    monkeypatch.setattr(tray.sys, "platform", "win32")
    monkeypatch.setattr(tray, "pywintypes", _FakePyWinTypes())
    monkeypatch.setattr(tray, "win32con", _FakeWin32Con())
    monkeypatch.setattr(tray, "win32job", _FakeWin32Job())
    monkeypatch.setattr(tray, "win32api", _FakeWin32Api())
    monkeypatch.setattr(tray, "_STDLIB_POPEN", _fake_popen)
    monkeypatch.setattr(tray.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(tray, "_resume_windows_pid", lambda _pid: None)

    job = tray.ProcessJobObject()
    assert isinstance(job._lock, type(threading.RLock()))
    proc = job.spawn_process(["python.exe", "-c", "pass"])
    assert proc is spawned[0]
    assert len(job._unassigned_procs) == 1
    job.close()
    assert spawned[0].terminated is True
    assert spawned[0].killed is True
    assert job._unassigned_procs == []

    # When resume fails on a hung suspended process, kill() fallback must fire.
    monkeypatch.setattr(tray, "_resume_windows_pid", lambda _pid: (_ for _ in ()).throw(OSError("resume fail")))
    fallback_proc = job.spawn_process(["python.exe", "-c", "pass"])
    assert spawned[1].terminated is True
    assert spawned[1].killed is True
    assert fallback_proc is spawned[2]
    job.close()
    assert spawned[2].killed is True


def test_single_instance_mutex_null_handle_fails_closed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if sys.platform != "win32":
        pytest.skip("Win32 mutex test runs on Windows")

    import ctypes

    class _FakeFn:
        def __init__(self, impl: Any) -> None:
            self._impl = impl
            self.argtypes: Any = None
            self.restype: Any = None

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    class _FakeKernel32:
        def __init__(self, handle: int) -> None:
            self.CreateMutexW = _FakeFn(lambda _sa, _own, _name: handle)
            self.CloseHandle = _FakeFn(lambda _h: 1)

    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeKernel32(0))
    monkeypatch.setattr(ctypes, "set_last_error", lambda _err: None)
    monkeypatch.setattr(ctypes, "get_last_error", lambda: 5)

    mutex = tray.SingleInstanceMutex()
    assert mutex.acquire() is False
    assert mutex.last_error == 5
    assert "error 5" in capsys.readouterr().err

    # main() returns 1 on CreateMutexW failure and 0 on ERROR_ALREADY_EXISTS.
    assert tray.main([]) == 1

    monkeypatch.setattr(ctypes, "WinDLL", lambda *_a, **_kw: _FakeKernel32(42))
    monkeypatch.setattr(ctypes, "get_last_error", lambda: tray.ERROR_ALREADY_EXISTS)
    assert tray.main([]) == 0


def test_update_repo_name_if_idle_and_switch_repo_state_safety(tmp_path: Path) -> None:
    server_root, _ = _make_fake_workspace(tmp_path)
    controller = tray.BridgeController(repo_root=server_root, job_object=_DummyJobObject())  # type: ignore[arg-type]

    assert controller.update_repo_name_if_idle("repo-a") is True
    assert controller.snapshot.repo_name == "repo-a"

    controller._set_state(tray.BridgeState.ERROR, error_message="boom")
    assert controller.update_repo_name_if_idle("repo-b") is True
    assert controller.snapshot.repo_name == "repo-b"
    assert controller.snapshot.error_message is None

    for busy_state in (tray.BridgeState.STARTING, tray.BridgeState.RUNNING, tray.BridgeState.STOPPING):
        controller._set_state(busy_state)
        assert controller.update_repo_name_if_idle("should-not-apply") is False
        assert controller.snapshot.repo_name == "repo-b"


def test_strict_get_mcp_endpoint_url_and_port_normalization(tmp_path: Path) -> None:
    env_path = tmp_path / ".env"

    env_path.write_text("PUBLIC_BASE_URL=https://devbox.tail1234.ts.net:443\n", encoding="utf-8")
    assert tray.get_mcp_endpoint_url(tmp_path) == "https://devbox.tail1234.ts.net/mcp"

    env_path.write_text("PUBLIC_BASE_URL=https://devbox.tail1234.ts.net:8443\n", encoding="utf-8")
    assert tray.get_mcp_endpoint_url(tmp_path) == "https://devbox.tail1234.ts.net:8443/mcp"

    for bad_url in (
        "HTTPS://YOUR-MACHINE.YOUR-TAILNET.TS.NET",
        "https://a.ts.net?foo=bar",
        "https://user:pass@a.ts.net",
        "https://a.ts.net#frag",
        "https://a.ts.net extra",
        "https://a.ts.net:99999",
        "https://a.ts.net:abc",
        "https://a.ts.net/path",
        "https://a.ts.net/",
    ):
        env_path.write_text(f"PUBLIC_BASE_URL={bad_url}\n", encoding="utf-8")
        with pytest.raises(tray.PreflightError):
            tray.get_mcp_endpoint_url(tmp_path)


def test_copy_text_to_clipboard_retries_open_clipboard(monkeypatch: pytest.MonkeyPatch) -> None:
    if sys.platform != "win32":
        pytest.skip("Win32 clipboard retry test runs on Windows")

    import ctypes

    attempts = 0
    freed: list[int] = []
    closed = 0

    class _FakeFn:
        def __init__(self, impl: Any) -> None:
            self._impl = impl
            self.argtypes: Any = None
            self.restype: Any = None

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    class _FakeKernel32:
        def __init__(self) -> None:
            self.GlobalAlloc = _FakeFn(lambda _flags, _size: 0xBEEF)
            self.GlobalFree = _FakeFn(lambda h: freed.append(h) or 0)
            self.GlobalLock = _FakeFn(lambda _h: 0x1000)
            self.GlobalUnlock = _FakeFn(lambda _h: 1)

    class _FakeUser32:
        def __init__(self) -> None:
            def _open(_hwnd: Any) -> int:
                nonlocal attempts
                attempts += 1
                return 1 if attempts >= 3 else 0

            def _close() -> int:
                nonlocal closed
                closed += 1
                return 1

            self.OpenClipboard = _FakeFn(_open)
            self.EmptyClipboard = _FakeFn(lambda: 1)
            self.SetClipboardData = _FakeFn(lambda _fmt, _h: 0xBEEF)
            self.CloseClipboard = _FakeFn(_close)

    k32 = _FakeKernel32()
    u32 = _FakeUser32()
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **_kw: k32 if name == "kernel32" else u32)
    monkeypatch.setattr(ctypes, "memmove", lambda *_args: None)
    monkeypatch.setattr(tray.time, "sleep", lambda _s: None)

    tray.copy_text_to_clipboard("https://example.ts.net/mcp")
    assert attempts == 3
    assert freed == []
    assert closed == 1


def test_format_status_header_includes_sanitized_truncated_error() -> None:
    short = tray.BridgeSnapshot(state=tray.BridgeState.ERROR, error_message="Port 8765 busy")
    assert tray.format_status_header(short) == "Status: Error — Port 8765 busy"

    long_msg = "Failure " + ("x" * 120)
    rendered = tray.format_status_header(tray.BridgeSnapshot(state=tray.BridgeState.ERROR, error_message=long_msg))
    assert rendered.startswith("Status: Error — ")
    assert rendered.endswith("...")
    assert len(rendered) <= len("Status: Error — ") + 72

    empty = tray.BridgeSnapshot(state=tray.BridgeState.ERROR, error_message=None)
    assert "mcp-stderr.log" in tray.format_status_header(empty)


def test_parse_env_file_missing_utf8_bom_and_lock_delegation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    server_root, target_repo = _make_fake_workspace(tmp_path)
    missing_env = tmp_path / "missing" / ".env"
    with pytest.raises(tray.PreflightError, match="Missing .env"):
        tray.parse_env_file(missing_env)

    # UTF-8 BOM in .env must be stripped cleanly during update_env_project_root
    env_path = server_root / ".env"
    env_path.write_bytes(b"\xef\xbb\xbf" + env_path.read_bytes())
    locked_paths: list[Path] = []
    monkeypatch.setattr(tray, "_restrict_file_permissions", lambda p: locked_paths.append(Path(p)))

    second_repo = tmp_path / "bom-target"
    second_repo.mkdir()
    (second_repo / ".git").mkdir()
    tray.update_env_project_root(env_path, second_repo, server_root)
    raw_after = env_path.read_bytes()
    assert not raw_after.startswith(b"\xef\xbb\xbf")
    assert tray.parse_env_file(env_path)["ALLOWED_PROJECT_ROOT"] == second_repo.resolve().as_posix()

    audit_log = server_root / "mcp-audit.log"
    stderr_log = server_root / "mcp-stderr.log"
    locked_paths.clear()
    tray.lock_sensitive_files(env_path, audit_log, stderr_log)
    assert audit_log.exists()
    assert stderr_log.exists()
    assert locked_paths == [env_path, audit_log, stderr_log]
    assert target_repo.exists()

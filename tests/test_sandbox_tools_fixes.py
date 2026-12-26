from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from mcp.server.lowlevel.helper_types import ReadResourceContents
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, TextContent

from gemini_local_mcp import git_ops as git_ops_mod
from gemini_local_mcp import sandbox as sandbox_mod
from gemini_local_mcp import tools as tools_mod
from gemini_local_mcp.audit import AuditLogger
from gemini_local_mcp.config import MAX_READ_BYTES, FileLockRegistry, ServerConfig
from gemini_local_mcp.server import create_server

TEST_PUBLIC_URL = "https://mcp-local.example.com"
TEST_CLIENT_ID = "gemini-0123456789abcdef"
TEST_CLIENT_SECRET = "super-secret-client-credential-value"
TEST_PASSPHRASE = "owner-approval-passphrase-123"


@contextmanager
def _auth_ctx(scopes: list[str] | None = None):
    token = auth_context_var.set(
        AuthenticatedUser(
            AccessToken(
                token="fix-test-token",
                client_id=TEST_CLIENT_ID,
                scopes=["mcp:local"] if scopes is None else scopes,
            )
        )
    )
    try:
        yield
    finally:
        auth_context_var.reset(token)


def _make_config(tmp_path: Path, repo: Path, deny: list[str] | None = None) -> ServerConfig:
    perm_path = tmp_path / "permissions.json"
    perm_path.write_text(
        json.dumps({"permissions": {"deny": [".env*", "secrets/", "*.pem"] if deny is None else deny}}),
        encoding="utf-8",
    )
    return ServerConfig(
        public_base_url=TEST_PUBLIC_URL,
        public_host="mcp-local.example.com",
        resource_url=f"{TEST_PUBLIC_URL}/mcp",
        mcp_port=8765,
        allowed_project_root=repo.resolve(),
        oauth_client_id=TEST_CLIENT_ID,
        oauth_client_secret=TEST_CLIENT_SECRET,
        owner_approval_passphrase=TEST_PASSPHRASE,
        token_store_path=tmp_path / ".tokens.json",
        permissions_path=perm_path,
        audit_log_path=tmp_path / "mcp-audit.log",
    )


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    git_exe = shutil.which("git")
    assert git_exe is not None
    for args in (
        ("init", "-b", "main"),
        ("config", "user.email", "test@example.com"),
        ("config", "user.name", "Test User"),
    ):
        res = subprocess.run([git_exe, *args], cwd=repo, capture_output=True, text=True, check=False)
        assert res.returncode == 0, res.stderr


@contextmanager
def _managed_server(cfg: ServerConfig):
    audit = AuditLogger(cfg.audit_log_path, transport_mode=cfg.transport_mode)
    try:
        mcp, _, _ = create_server(cfg, audit_logger=audit)
        yield mcp
    finally:
        audit.close()


async def _call_text(mcp: Any, name: str, args: dict[str, Any]) -> str:
    res = await mcp.call_tool(name, args)
    assert isinstance(res, CallToolResult)
    block = res.content[0]
    assert isinstance(block, TextContent)
    return block.text


@pytest.mark.anyio
async def test_http_missing_token_fails_closed_for_writes_and_deletes(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "a.txt").write_text("hello\n", encoding="utf-8")
    cfg = _make_config(tmp_path, repo)
    with _managed_server(cfg) as mcp:
        for tool_name, args in (
            ("propose_or_edit_file", {"path": "a.txt", "old_text": "hello", "new_text": "bye", "dry_run": True}),
            ("propose_or_edit_file", {"path": "b.txt", "old_text": "", "new_text": "new", "dry_run": False}),
            ("delete_project_file", {"path": "a.txt", "dry_run": True}),
            ("delete_project_file", {"path": "a.txt", "dry_run": False}),
        ):
            with pytest.raises(ToolError, match="requires 'mcp:local' scope"):
                await mcp.call_tool(tool_name, args)

    assert (repo / "a.txt").read_text(encoding="utf-8") == "hello\n"
    assert not (repo / "b.txt").exists()


@pytest.mark.anyio
async def test_inside_lock_symlink_swap_rejected_for_edit_and_delete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    sub = repo / "sub"
    sub.mkdir()
    target_file = sub / "note.txt"
    target_file.write_text("original\n", encoding="utf-8")

    cfg = _make_config(tmp_path, repo)
    orig_acquire = FileLockRegistry.acquire
    orig_is_symlink = Path.is_symlink
    swap_state = {"active": False}

    @contextmanager
    def _swapping_acquire(self: FileLockRegistry, path: Path):
        with orig_acquire(self, path):
            swap_state["active"] = True
            try:
                yield
            finally:
                swap_state["active"] = False

    monkeypatch.setattr(FileLockRegistry, "acquire", _swapping_acquire)
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if (swap_state["active"] and self.name == "note.txt") else orig_is_symlink(self),
    )

    with _managed_server(cfg) as mcp:
        with _auth_ctx():
            with pytest.raises(ToolError, match="Symlink or junction"):
                await mcp.call_tool(
                    "delete_project_file",
                    {"path": "sub/note.txt", "dry_run": False},
                )
            assert target_file.exists()

            with pytest.raises(ToolError, match="Symlink or junction"):
                await mcp.call_tool(
                    "propose_or_edit_file",
                    {"path": "sub/note.txt", "old_text": "original", "new_text": "edited", "dry_run": False},
                )
            assert target_file.read_text(encoding="utf-8") == "original\n"

        # Also verify parent directory swap inside lock is rejected
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda self: True if (swap_state["active"] and self.name == "sub") else orig_is_symlink(self),
        )
        with _auth_ctx():
            with pytest.raises(ToolError, match="Symlink or junction"):
                await mcp.call_tool("delete_project_file", {"path": "sub/note.txt", "dry_run": False})
            assert target_file.exists()


def test_validate_safe_regex_blocks_polynomial_redos_and_preserves_safe_patterns() -> None:
    started = time.monotonic()
    for evil in (
        r".*a.*a.*a.*a.*a.*b",
        r".*a.*b",
        r"[a-z]+a[a-z]+b",
        r"\w+_\w+b",
        r"\w+\s*\w+b",
        r"a+a+a+a+a+b",
    ):
        with pytest.raises(sandbox_mod.SandboxError, match="catastrophic"):
            tools_mod._validate_safe_regex(evil, case_sensitive=False)
    elapsed_ms = (time.monotonic() - started) * 1000
    assert elapsed_ms < 50

    for safe in (
        r"def foo|def bar",
        r"(GET|POST)\s+/oauth",
        r"def\s+\w+\(.*\)",
        r"\w+\s+\w+",
    ):
        tools_mod._validate_safe_regex(safe, case_sensitive=False)


@pytest.mark.anyio
async def test_git_diff_redacts_diff_cc_after_diff_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "a_ok.txt").write_text("ok\n", encoding="utf-8")
    cfg = _make_config(tmp_path, repo, deny=["z_secrets/"])
    synthetic_diff = (
        "diff --git a/a_ok.txt b/a_ok.txt\n"
        "index 1111111..2222222 100644\n"
        "--- a/a_ok.txt\n"
        "+++ b/a_ok.txt\n"
        "@@ -1 +1 @@\n"
        "-old_ok\n"
        "+new_ok\n"
        "diff --cc z_secrets/api.json\n"
        "index 3333333,4444444..0000000\n"
        "--- a/z_secrets/api.json\n"
        "+++ b/z_secrets/api.json\n"
        "@@@ -1,1 -1,1 +1,5 @@@\n"
        "++<<<<<<< HEAD\n"
        " +SUPER_SECRET_MAIN\n"
        "++=======\n"
        "+ SUPER_SECRET_BRANCH\n"
        "++>>>>>>> branch\n"
    )
    monkeypatch.setattr(
        tools_mod,
        "_run_git",
        lambda *_a, **_kw: subprocess.CompletedProcess(["git", "diff"], 0, stdout=synthetic_diff, stderr=""),
    )

    with _managed_server(cfg) as mcp:
        out = await _call_text(mcp, "git_diff", {"include_untracked": False})
    assert "new_ok" in out
    assert "SUPER_SECRET_MAIN" not in out
    assert "SUPER_SECRET_BRANCH" not in out
    assert "protected file diff section(s) omitted" in out

    # Ensure diff --combined headers are also extracted directly
    assert git_ops_mod._extract_diff_section_paths(
        "diff --combined z_secrets/cfg.json\n@@@ -1 -1 +1 @@@\n"
    ) == ["z_secrets/cfg.json"]


def test_git_status_porcelain_z_handles_quoted_arrow_renames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    pol = sandbox_mod.PermissionsPolicy(("secrets/",))

    raw_z = (
        b"## main\x00"
        b"R  public.txt\x00secrets/a -> b.txt\x00"
        b"R  src/new -> name.py\x00src/old -> name.py\x00"
        b"?? non_utf8_\xff.txt\x00"
        b"M  ok.py\x00"
    )
    monkeypatch.setattr(
        git_ops_mod,
        "_run_bounded_subprocess",
        lambda *_a, **_kw: (0, raw_z, b"", False),
    )

    rendered, branch, count = git_ops_mod.run_git_status_porcelain_z(repo, pol)
    assert branch == "main"
    assert count == 2
    assert "secrets/" not in rendered
    assert "public.txt" not in rendered
    assert "R  src/old -> name.py -> src/new -> name.py" in rendered
    assert "M  ok.py" in rendered
    assert "non_utf8_" not in rendered


@pytest.mark.anyio
async def test_repo_file_resource_allows_literal_percent_filename(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "a%20b.txt").write_text("literal percent\n", encoding="utf-8")
    cfg = _make_config(tmp_path, repo)
    with _managed_server(cfg) as mcp:
        contents = list(await mcp.read_resource("repo://file/a%2520b.txt"))
    assert isinstance(contents[0], ReadResourceContents)
    assert "literal percent" in str(contents[0].content)


def test_parse_rg_json_output_drops_stale_pre_context_after_offset_skip() -> None:
    events = [
        {"type": "begin", "data": {"path": {"text": "sample.txt"}}},
        {"type": "context", "data": {"path": {"text": "sample.txt"}, "line_number": 4, "lines": {"text": "pre1\n"}}},
        {"type": "match", "data": {"path": {"text": "sample.txt"}, "line_number": 5, "lines": {"text": "HIT_1\n"}}},
        {"type": "context", "data": {"path": {"text": "sample.txt"}, "line_number": 6, "lines": {"text": "post1\n"}}},
        {"type": "context", "data": {"path": {"text": "sample.txt"}, "line_number": 24, "lines": {"text": "pre2\n"}}},
        {"type": "match", "data": {"path": {"text": "sample.txt"}, "line_number": 25, "lines": {"text": "HIT_2\n"}}},
        {"type": "context", "data": {"path": {"text": "sample.txt"}, "line_number": 26, "lines": {"text": "post2\n"}}},
    ]
    stdout_text = "\n".join(json.dumps(e) for e in events)
    entries, shown, total, capped = tools_mod._parse_rg_json_output(
        stdout_text,
        allowed_files={"sample.txt"},
        context_lines=1,
        offset=1,
    )
    assert (shown, total, capped) == (1, 2, False)
    assert entries == [
        "sample.txt-24- pre2",
        "sample.txt:25: HIT_2",
        "sample.txt-26- post2",
    ]


@pytest.mark.anyio
async def test_search_brace_glob_expansion_in_python_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "a.py").write_text("target_word = 1\n", encoding="utf-8")
    (repo / "b.ts").write_text("const target_word = 2;\n", encoding="utf-8")
    (repo / "c.rs").write_text("let target_word = 3;\n", encoding="utf-8")

    real_which = shutil.which
    monkeypatch.setattr(tools_mod.shutil, "which", lambda name: None if name == "rg" else real_which(name))

    cfg = _make_config(tmp_path, repo)
    with _managed_server(cfg) as mcp:
        out = await _call_text(mcp, "search_codebase", {"pattern": "target_word", "include_glob": "*.{py,ts}"})
    assert "a.py:1:" in out
    assert "b.ts:1:" in out
    assert "c.rs" not in out


def test_apply_hunk_preserves_mixed_line_endings_and_frontmatter_block_scalars() -> None:
    mixed = "a\r\nb\r\nc\nd\n"
    updated = tools_mod._apply_hunk(mixed, "c\nd", "C\nD", use_crlf=True)
    assert updated == "a\r\nb\r\nC\nD\n"

    updated_crlf = tools_mod._apply_hunk(mixed, "a\nb", "A\nB", use_crlf=False)
    assert updated_crlf == "A\r\nB\r\nc\nd\n"

    meta_folded, body_folded = tools_mod._parse_frontmatter(
        "---\nname: demo\ndescription: >\n  line one\n  line two\n---\nbody\n"
    )
    assert meta_folded["description"] == "line one line two"
    assert body_folded == "body\n"

    meta_empty, body_empty = tools_mod._parse_frontmatter("---\n---\nhello\n")
    assert meta_empty == {}
    assert body_empty == "hello\n"


def test_windows_reserved_names_dangling_junction_and_backslash_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()

    for bad in ("CON .txt", "COM0.txt", "LPT0.txt", "CONIN$", "CONOUT$", "CLOCK$"):
        with pytest.raises(sandbox_mod.SandboxError):
            sandbox_mod._validate_windows_segment(bad)

    # Dangling junction (exists()=False, is_symlink()=False, is_junction()=True)
    orig_is_junction = getattr(Path, "is_junction", None)
    if orig_is_junction is not None:
        monkeypatch.setattr(
            Path,
            "is_junction",
            lambda self: True if self.name == "dangling_junc" else orig_is_junction(self),
        )
        with pytest.raises(sandbox_mod.SandboxError, match="Symlink or junction"):
            sandbox_mod._resolve_safe_path(repo, "dangling_junc/sub.txt", allow_missing_leaf=True)

    # Backslash normalization in permissions.json patterns
    pol = sandbox_mod.PermissionsPolicy(("secrets\\api.json",))
    assert pol.is_denied("secrets/api.json", is_dir=False) is True

    # _atomic_write_bytes closes fd if fchmod raises before fdopen
    if os.name != "nt":
        closed_fds: list[int] = []
        orig_close = os.close
        monkeypatch.setattr(os, "fchmod", lambda _fd, _mode: (_ for _ in ()).throw(OSError("boom")))
        monkeypatch.setattr(os, "close", lambda fd: (closed_fds.append(fd), orig_close(fd))[1])
        with pytest.raises(OSError, match="boom"):
            sandbox_mod._atomic_write_bytes(repo / "out.txt", b"data")
        assert len(closed_fds) == 1


@pytest.mark.anyio
async def test_list_tree_rejects_max_depth_zero_and_read_file_caps_header_inclusive(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    (repo / "a.txt").write_text("hi\n", encoding="utf-8")
    cfg = _make_config(tmp_path, repo)
    with _managed_server(cfg) as mcp:
        with pytest.raises(ToolError, match="max_depth|greater than or equal to 1"):
            await mcp.call_tool("list_project_tree", {"max_depth": 0})

        # File whose numbered slice alone is just under MAX_READ_BYTES, but exceeds it with the header line
        line_len = MAX_READ_BYTES - 25
        (repo / "edge.txt").write_bytes(b"x" * line_len)
        with pytest.raises(ToolError, match="byte limit"):
            await mcp.call_tool("read_project_file", {"path": "edge.txt"})

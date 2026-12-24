from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pathspec

from .config import GIT_TIMEOUT_SECONDS
from .sandbox import PermissionsPolicy, SandboxError, _is_reparse_or_symlink, _resolve_safe_path

GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/~^@-]{1,80}$")

GLOBAL_GIT_FLAGS = (
    "--no-optional-locks",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.pager=cat",
    "-c",
    "core.quotepath=false",
)


def _build_git_env() -> dict[str, str]:
    """Minimal sanitized environment for git/rg subprocesses (never leaks OAuth secrets)."""
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    if os.name == "nt":
        for var in ("SYSTEMROOT", "COMSPEC"):
            val = os.environ.get(var)
            if val:
                env[var] = val
    return env


def _run_git(project_root: Path, args: list[str], *, text: bool = True) -> subprocess.CompletedProcess[Any]:  # type: ignore[valid-type]
    git_exe = shutil.which("git")
    if not git_exe:
        raise SandboxError("git executable is not available on PATH.")
    cmd = [git_exe, *GLOBAL_GIT_FLAGS, *args]
    try:
        if text:
            return subprocess.run(
                cmd,
                cwd=project_root,
                env=_build_git_env(),
                shell=False,
                timeout=GIT_TIMEOUT_SECONDS,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        return subprocess.run(
            cmd,
            cwd=project_root,
            env=_build_git_env(),
            shell=False,
            timeout=GIT_TIMEOUT_SECONDS,
            capture_output=True,
            text=False,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"git command timed out after {GIT_TIMEOUT_SECONDS}s.") from exc
    except OSError as exc:
        raise SandboxError(f"Failed to execute git: {exc}") from exc


def _validate_git_ref(ref: str) -> str:
    if not ref:
        return ""
    if ref.startswith("-") or not GIT_REF_RE.match(ref):
        raise SandboxError(f"Invalid git ref '{ref}'.")
    return ref


def _validate_git_path(project_root: Path, path: str, policy: PermissionsPolicy) -> str | None:
    if not path:
        return None
    if path.lstrip().startswith("-"):
        raise SandboxError("Git path argument must not start with '-'.")
    resolved = _resolve_safe_path(project_root, path, allow_missing_leaf=True, policy=policy)
    if resolved == project_root:
        return None
    return resolved.relative_to(project_root).as_posix()


_GIT_C_ESCAPES: dict[str, int] = {
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
    "\\": 0x5C,
    '"': 0x22,
}


def _unquote_git_path(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == '"' and cleaned[-1] == '"':
        inner = cleaned[1:-1]
        buf = bytearray()
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch != "\\" or i + 1 >= n:
                buf.extend(ch.encode("utf-8"))
                i += 1
                continue
            nxt = inner[i + 1]
            if nxt in "01234567":
                oct_digits = nxt
                j = i + 2
                while j < n and j < i + 4 and inner[j] in "01234567":
                    oct_digits += inner[j]
                    j += 1
                buf.append(int(oct_digits, 8) & 0xFF)
                i = j
                continue
            mapped = _GIT_C_ESCAPES.get(nxt)
            if mapped is not None:
                buf.append(mapped)
            else:
                buf.extend(nxt.encode("utf-8"))
            i += 2
        return buf.decode("utf-8", errors="replace").replace("\\", "/")
    return cleaned.replace("\\", "/")


def _extract_diff_section_paths(section: str) -> list[str]:
    paths: list[str] = []
    lines = section.splitlines()
    if lines and lines[0].startswith("diff --git "):
        rest = lines[0][len("diff --git ") :]
        quoted_match = (
            re.match(r'^("(?:\\.|[^"\\])+")\s+("(?:\\.|[^"\\])+")$', rest)
            or re.match(r'^("(?:\\.|[^"\\])+")\s+(b/.+)$', rest)
            or re.match(r'^(a/.+?)\s+("(?:\\.|[^"\\])+")$', rest)
        )
        if quoted_match:
            for grp in (quoted_match.group(1), quoted_match.group(2)):
                unq = _unquote_git_path(grp)
                if unq.startswith(("a/", "b/")):
                    paths.append(unq[2:])
        elif rest.startswith("a/"):
            mid = (len(rest) - 1) // 2
            if len(rest) >= 5 and len(rest) % 2 == 1 and rest[mid : mid + 3] == " b/" and rest[2:mid] == rest[mid + 3 :]:
                paths.append(rest[2:mid].replace("\\", "/"))
            elif " b/" in rest:
                left, right = rest.split(" b/", 1)
                if left.startswith("a/"):
                    paths.append(left[2:].replace("\\", "/"))
                if right:
                    paths.append(right.replace("\\", "/"))

    for line in lines[1:]:
        if line.startswith("@@ "):
            break
        if line.startswith("Binary files ") and line.endswith(" differ"):
            bin_rest = line[len("Binary files ") : -len(" differ")]
            bin_match = (
                re.match(r'^("(?:\\.|[^"\\])+")\s+and\s+("(?:\\.|[^"\\])+")$', bin_rest)
                or re.match(r'^("(?:\\.|[^"\\])+"|/dev/null|a/.+?)\s+and\s+("(?:\\.|[^"\\])+"|/dev/null|b/.+)$', bin_rest)
            )
            if bin_match:
                for grp in (bin_match.group(1), bin_match.group(2)):
                    if grp == "/dev/null":
                        continue
                    unq = _unquote_git_path(grp)
                    if unq.startswith(("a/", "b/")):
                        paths.append(unq[2:])
            continue
        for prefix in ("rename from ", "rename to ", "copy from ", "copy to "):
            if line.startswith(prefix):
                paths.append(_unquote_git_path(line[len(prefix) :]))
                break
        else:
            if line.startswith("--- ") and line != "--- /dev/null":
                candidate = _unquote_git_path(line[4:])
                if candidate.startswith("a/"):
                    paths.append(candidate[2:])
            elif line.startswith("+++ ") and line != "+++ /dev/null":
                candidate = _unquote_git_path(line[4:])
                if candidate.startswith("b/"):
                    paths.append(candidate[2:])
    return paths


def _read_gitignore_lines(file_path: Path) -> list[str]:
    if file_path.is_file() and not _is_reparse_or_symlink(file_path):
        try:
            return file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
    return []


def _walk_non_ignored_hierarchy(
    project_root: Path,
    policy: PermissionsPolicy,
) -> list[str]:
    """Hierarchical fallback walker supporting nested .gitignore files when git index isn't populated."""
    exclude_lines = _read_gitignore_lines(project_root / ".git" / "info" / "exclude")
    base_specs: list[tuple[str, pathspec.GitIgnoreSpec]] = []
    if exclude_lines:
        base_specs.append(("", pathspec.GitIgnoreSpec.from_lines(exclude_lines)))

    results: list[str] = []

    def is_ignored(rel_posix: str, is_dir: bool, specs: list[tuple[str, pathspec.GitIgnoreSpec]]) -> bool:
        ignored = False
        for base_dir, spec in specs:
            if not base_dir:
                sub_rel = rel_posix
            elif rel_posix == base_dir or rel_posix.startswith(base_dir + "/"):
                sub_rel = rel_posix[len(base_dir) + 1 :]
            else:
                continue
            if not sub_rel:
                continue
            target = f"{sub_rel}/" if is_dir else sub_rel
            if spec.match_file(target):
                ignored = True
        return ignored

    def walk(current: Path, rel_dir: str, specs: list[tuple[str, pathspec.GitIgnoreSpec]]) -> None:
        local_specs = specs
        gitignore_lines = _read_gitignore_lines(current / ".gitignore")
        if gitignore_lines:
            local_specs = [*specs, (rel_dir, pathspec.GitIgnoreSpec.from_lines(gitignore_lines))]

        try:
            children = sorted(current.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            return

        for child in children:
            if _is_reparse_or_symlink(child):
                continue
            is_dir = child.is_dir()
            rel_posix = f"{rel_dir}/{child.name}" if rel_dir else child.name
            if policy.is_denied(rel_posix, is_dir=is_dir):
                continue
            if is_ignored(rel_posix, is_dir, local_specs):
                continue
            if is_dir:
                walk(child, rel_posix, local_specs)
            elif child.is_file():
                results.append(rel_posix)

    walk(project_root, "", base_specs)
    return results


def parse_git_branch_header(header_line: str) -> str:
    """Extract current branch name from a `git status --porcelain=v1 -b` header line."""
    raw = header_line.strip()
    if raw.startswith("## "):
        raw = raw[3:].strip()
    if not raw or raw.startswith("HEAD (no branch)"):
        return "(detached/unborn)"
    for prefix in ("No commits yet on ", "Initial commit on "):
        if raw.startswith(prefix):
            branch = raw[len(prefix) :].strip()
            return branch or "(detached/unborn)"
    cleaned = re.sub(r"\s+\[(?:ahead|behind|gone)[^\]]*\]$", "", raw)
    branch = cleaned.split("...", 1)[0].strip()
    return branch or "(detached/unborn)"


def _path_has_denied_or_symlink_segment(
    project_root: Path,
    rel_posix: str,
    policy: PermissionsPolicy,
) -> bool:
    parts = [part for part in rel_posix.split("/") if part not in ("", ".")]
    current = project_root
    for idx, part in enumerate(parts):
        prefix = "/".join(parts[: idx + 1])
        is_parent = idx < len(parts) - 1
        if policy.is_denied(prefix, is_dir=is_parent):
            return True
        current = current / part
        if current.exists() or current.is_symlink():
            if _is_reparse_or_symlink(current):
                return True
    return False


def _path_denied_by_policy(rel_posix: str, policy: PermissionsPolicy) -> bool:
    parts = [part for part in rel_posix.split("/") if part not in ("", ".")]
    for idx, _part in enumerate(parts):
        prefix = "/".join(parts[: idx + 1])
        is_parent = idx < len(parts) - 1
        if policy.is_denied(prefix, is_dir=is_parent):
            return True
    return False


def enumerate_non_ignored_files(
    project_root: Path,
    policy: PermissionsPolicy,
) -> tuple[list[str], bool]:
    """Return sorted non-ignored, policy-allowed relative file paths and whether git ls-files succeeded.

    Uses a single `git ls-files -z --cached --others --exclude-standard` invocation and verifies
    each path exists as a regular non-symlink file on disk (which excludes deleted worktree files
    without spawning a second git subprocess).
    """
    git_exe = shutil.which("git")
    if git_exe:
        try:
            listed = subprocess.run(
                [git_exe, *GLOBAL_GIT_FLAGS, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                cwd=project_root,
                env=_build_git_env(),
                shell=False,
                timeout=GIT_TIMEOUT_SECONDS,
                capture_output=True,
                text=False,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            listed = None

        if listed is not None and listed.returncode == 0:
            raw_entries = [
                entry.decode("utf-8", errors="surrogateescape").replace("\\", "/")
                for entry in listed.stdout.split(b"\x00")
                if entry
            ]
            safe_files: list[str] = []
            for rel_posix in sorted(set(raw_entries)):
                if _path_has_denied_or_symlink_segment(project_root, rel_posix, policy):
                    continue
                target = project_root / rel_posix
                if target.is_file() and not _is_reparse_or_symlink(target):
                    safe_files.append(rel_posix)
            return safe_files, True

    return _walk_non_ignored_hierarchy(project_root, policy), False


def list_untracked_files(
    project_root: Path,
    policy: PermissionsPolicy,
    rel_path: str | None = None,
) -> tuple[list[str], int]:
    """Return allowed untracked non-ignored files plus count of policy-denied omitted untracked files."""
    git_exe = shutil.which("git")
    if not git_exe:
        return [], 0
    cmd = [git_exe, *GLOBAL_GIT_FLAGS, "ls-files", "-z", "--others", "--exclude-standard"]
    if rel_path:
        cmd.extend(["--", rel_path])
    try:
        listed = subprocess.run(
            cmd,
            cwd=project_root,
            env=_build_git_env(),
            shell=False,
            timeout=GIT_TIMEOUT_SECONDS,
            capture_output=True,
            text=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return [], 0

    if listed.returncode != 0:
        return [], 0

    raw_entries = [
        entry.decode("utf-8", errors="surrogateescape").replace("\\", "/")
        for entry in listed.stdout.split(b"\x00")
        if entry
    ]
    allowed: list[str] = []
    omitted = 0
    for u_rel in sorted(set(raw_entries)):
        if _path_denied_by_policy(u_rel, policy):
            omitted += 1
            continue
        if _path_has_denied_or_symlink_segment(project_root, u_rel, policy):
            continue
        target = project_root / u_rel
        if target.is_file() and not _is_reparse_or_symlink(target):
            allowed.append(u_rel)
    return allowed, omitted

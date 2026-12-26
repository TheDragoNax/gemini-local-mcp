from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Annotated

import pathspec
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import BaseModel, Field

from .audit import request_id_var
from .config import (
    MAX_GIT_COMMITS,
    MAX_READ_BYTES,
    MAX_SEARCH_MATCHES,
    MAX_SLICEABLE_FILE_BYTES,
    MAX_TREE_ENTRIES,
    SEARCH_TIMEOUT_SECONDS,
    SUPPORTED_SCOPE,
    ServerRuntime,
)
from .git_ops import (
    _build_git_env,
    _extract_diff_section_paths,
    _run_bounded_subprocess,
    _run_git,
    _validate_git_path,
    _validate_git_ref,
    enumerate_non_ignored_files,
    list_untracked_files,
    run_git_status_porcelain_z,
)
from .sandbox import (
    SKILL_READ_PREFIXES,
    PermissionsPolicy,
    SandboxError,
    ScopeDeniedError,
    _atomic_write_bytes,
    _is_reparse_or_symlink,
    _resolve_safe_path,
    has_hidden_or_agent_segment,
)

MAX_TOTAL_SEARCH_COUNT = 5000
MAX_REGEX_LINE_CHARS = 4096
MAX_RG_STDOUT_BYTES = 8 * 1024 * 1024
MAX_INCLUDE_GLOB_EXPANSIONS = 16
MAX_REPEATING_QUANTIFIERS = 3
MAX_WILDCARD_REPEATING_QUANTIFIERS = 1
_QUANTIFIER_BRACE_RE = re.compile(r"^\{(\d+)(?:,(\d*))?\}")
_ASCII_ALL = frozenset(range(128))
_ASCII_DIGITS = frozenset(range(ord("0"), ord("9") + 1))
_ASCII_WORD = frozenset(
    [*range(ord("0"), ord("9") + 1), *range(ord("A"), ord("Z") + 1), *range(ord("a"), ord("z") + 1), ord("_")]
)
_ASCII_SPACE = frozenset(ord(c) for c in " \t\n\r\f\v")
_BRACE_GLOB_RE = re.compile(r"\{([^{}]+)\}")


class _CharSet:
    """Compact ASCII + non-ASCII flag set for polynomial ReDoS overlap tracking."""

    __slots__ = ("ascii_codes", "has_non_ascii", "is_wildcard")

    def __init__(self, ascii_codes: frozenset[int], *, has_non_ascii: bool = False, is_wildcard: bool = False) -> None:
        self.ascii_codes = ascii_codes
        self.has_non_ascii = has_non_ascii
        self.is_wildcard = is_wildcard

    def overlaps(self, other: _CharSet) -> bool:
        return bool(self.ascii_codes & other.ascii_codes) or (self.has_non_ascii and other.has_non_ascii)

    def union(self, other: _CharSet) -> _CharSet:
        return _CharSet(
            self.ascii_codes | other.ascii_codes,
            has_non_ascii=self.has_non_ascii or other.has_non_ascii,
            is_wildcard=self.is_wildcard or other.is_wildcard,
        )


def _single_char_set(ch: str, *, case_sensitive: bool) -> _CharSet:
    code = ord(ch)
    if code < 128:
        if not case_sensitive and ch.isalpha():
            return _CharSet(frozenset({ord(ch.lower()), ord(ch.upper())}))
        return _CharSet(frozenset({code}))
    return _CharSet(frozenset(), has_non_ascii=True)


def _escape_char_set(nxt: str, *, case_sensitive: bool) -> _CharSet:
    if nxt == "d":
        return _CharSet(_ASCII_DIGITS)
    if nxt == "D":
        return _CharSet(_ASCII_ALL - _ASCII_DIGITS, has_non_ascii=True, is_wildcard=True)
    if nxt == "w":
        return _CharSet(_ASCII_WORD)
    if nxt == "W":
        return _CharSet(_ASCII_ALL - _ASCII_WORD, has_non_ascii=True, is_wildcard=True)
    if nxt == "s":
        return _CharSet(_ASCII_SPACE)
    if nxt == "S":
        return _CharSet(_ASCII_ALL - _ASCII_SPACE, has_non_ascii=True, is_wildcard=True)
    if nxt == "t":
        return _CharSet(frozenset({ord("\t")}))
    if nxt == "n":
        return _CharSet(frozenset({ord("\n")}))
    if nxt == "r":
        return _CharSet(frozenset({ord("\r")}))
    if nxt == "f":
        return _CharSet(frozenset({ord("\f")}))
    if nxt == "v":
        return _CharSet(frozenset({ord("\v")}))
    return _single_char_set(nxt, case_sensitive=case_sensitive)


def _parse_char_class_set(pattern: str, start: int, *, case_sensitive: bool) -> tuple[int, _CharSet]:
    """Parse pattern[start:] starting at '[' and return (next_idx, _CharSet)."""
    n = len(pattern)
    i = start + 1
    negated = False
    if i < n and pattern[i] == "^":
        negated = True
        i += 1
    codes: set[int] = set()
    has_non_ascii = False
    is_start = True
    while i < n:
        ch = pattern[i]
        if ch == "]" and not is_start:
            i += 1
            break
        is_start = False
        if ch == "\\" and i + 1 < n:
            esc = _escape_char_set(pattern[i + 1], case_sensitive=case_sensitive)
            codes.update(esc.ascii_codes)
            has_non_ascii = has_non_ascii or esc.has_non_ascii
            i += 2
            continue
        if i + 2 < n and pattern[i + 1] == "-" and pattern[i + 2] != "]":
            lo = ord(ch)
            hi = ord(pattern[i + 2])
            if lo <= hi:
                for c in range(max(0, lo), min(127, hi) + 1):
                    codes.add(c)
                    if not case_sensitive and chr(c).isalpha():
                        codes.add(ord(chr(c).lower()))
                        codes.add(ord(chr(c).upper()))
                if hi >= 128:
                    has_non_ascii = True
                i += 3
                continue
        cs = _single_char_set(ch, case_sensitive=case_sensitive)
        codes.update(cs.ascii_codes)
        has_non_ascii = has_non_ascii or cs.has_non_ascii
        i += 1

    frozen = frozenset(codes)
    if negated:
        return i, _CharSet(_ASCII_ALL - frozen, has_non_ascii=True, is_wildcard=True)
    return i, _CharSet(frozen, has_non_ascii=has_non_ascii)


def _parse_quantifier_at(pattern: str, idx: int) -> tuple[int, bool, bool, int] | None:
    """Return (next_idx, is_quantifier, is_repeating, min_count) if pattern[idx:] starts with a quantifier."""
    n = len(pattern)
    if idx >= n:
        return None
    ch = pattern[idx]
    is_repeating = False
    min_count = 0
    if ch == "*":
        next_idx = idx + 1
        is_repeating = True
        min_count = 0
    elif ch == "+":
        next_idx = idx + 1
        is_repeating = True
        min_count = 1
    elif ch == "?":
        next_idx = idx + 1
        is_repeating = False
        min_count = 0
    elif ch == "{":
        match = _QUANTIFIER_BRACE_RE.match(pattern[idx:])
        if not match:
            return None
        min_val = int(match.group(1))
        max_group = match.group(2)
        min_count = min_val
        if max_group is None:
            is_repeating = min_val > 1
        elif max_group == "":
            is_repeating = True
        else:
            is_repeating = int(max_group) > 1
        next_idx = idx + match.end()
    else:
        return None

    # Consume optional lazy ('?') or possessive ('+') modifier right after the quantifier.
    if next_idx < n and pattern[next_idx] in ("?", "+"):
        next_idx += 1
    return next_idx, True, is_repeating, min_count


def _new_branch_state() -> dict[str, object]:
    return {
        "has_quantifier": False,
        "has_alternation": False,
        "active_repeating": None,
        "total_repeating": 0,
        "wildcard_repeating": 0,
        "max_total_repeating": 0,
        "max_wildcard_repeating": 0,
    }


def _check_branch_limits(branch: dict[str, object]) -> None:
    if int(branch["total_repeating"]) > MAX_REPEATING_QUANTIFIERS:  # type: ignore[arg-type]
        raise SandboxError("Rejected potentially catastrophic regex pattern.")
    if int(branch["wildcard_repeating"]) > MAX_WILDCARD_REPEATING_QUANTIFIERS:  # type: ignore[arg-type]
        raise SandboxError("Rejected potentially catastrophic regex pattern.")


def _validate_safe_regex(pattern: str, *, case_sensitive: bool = False) -> None:
    """Reject nested/alternation/polynomial-overlapping quantifiers and backreferences to prevent ReDoS."""
    effective_case_sensitive = case_sensitive and "(?i" not in pattern
    stack: list[dict[str, object]] = [_new_branch_state()]
    i = 0
    n = len(pattern)

    def _apply_atom(atom_set: _CharSet, next_idx: int) -> int:
        branch = stack[-1]
        q_info = _parse_quantifier_at(pattern, next_idx)
        active = branch["active_repeating"]
        assert active is None or isinstance(active, _CharSet)

        if q_info is not None:
            q_end, _is_q, is_repeating, min_count = q_info
            if is_repeating:
                branch["has_quantifier"] = True
                branch["total_repeating"] = int(branch["total_repeating"]) + 1  # type: ignore[arg-type]
                if atom_set.is_wildcard:
                    branch["wildcard_repeating"] = int(branch["wildcard_repeating"]) + 1  # type: ignore[arg-type]
                _check_branch_limits(branch)
                if active is not None and active.overlaps(atom_set):
                    raise SandboxError("Rejected potentially catastrophic regex pattern.")
                # A mandatory non-overlapping quantifier (min_count >= 1) acts as a barrier.
                branch["active_repeating"] = atom_set if min_count >= 1 else (active.union(atom_set) if active else atom_set)
            elif min_count >= 1 and active is not None and not active.overlaps(atom_set):
                branch["active_repeating"] = None
            return q_end

        # Unquantified mandatory atom: resets active repeating set only if disjoint.
        if active is not None and not active.overlaps(atom_set):
            branch["active_repeating"] = None
        return next_idx

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            if i + 1 >= n:
                break
            nxt = pattern[i + 1]
            if nxt.isdigit() and nxt != "0":
                raise SandboxError("Backreferences are not allowed in regex search patterns.")
            if nxt in ("b", "B", "A", "Z"):
                i += 2
                continue
            atom_set = _escape_char_set(nxt, case_sensitive=effective_case_sensitive)
            i = _apply_atom(atom_set, i + 2)
            continue

        if ch == "[":
            end_cls, cls_set = _parse_char_class_set(pattern, i, case_sensitive=effective_case_sensitive)
            i = _apply_atom(cls_set, end_cls)
            continue

        if ch == "(":
            if pattern.startswith("(?P=", i):
                raise SandboxError("Backreferences are not allowed in regex search patterns.")
            if pattern.startswith("(?#", i):
                end_comment = pattern.find(")", i + 3)
                i = n if end_comment == -1 else end_comment + 1
                continue
            stack.append(_new_branch_state())
            if i + 1 < n and pattern[i + 1] == "?":
                if pattern.startswith(("(?<=", "(?<!"), i):
                    i += 4
                elif pattern.startswith("(?P<", i):
                    gt_idx = pattern.find(">", i + 4)
                    i = n if gt_idx == -1 else gt_idx + 1
                elif pattern.startswith(("(?:", "(?=", "(?!", "(?>"), i):
                    i += 3
                else:
                    # Inline flags like (?i) or (?ms) or (?i:...)
                    j = i + 2
                    while j < n and pattern[j] in "aiLmsux-":
                        j += 1
                    if j < n and pattern[j] == ":":
                        i = j + 1
                    else:
                        i = j
            else:
                i += 1
            continue

        if ch == ")":
            if len(stack) > 1:
                closed = stack.pop()
                parent = stack[-1]
                closed_total = max(int(closed["total_repeating"]), int(closed["max_total_repeating"]))  # type: ignore[arg-type]
                closed_wild = max(int(closed["wildcard_repeating"]), int(closed["max_wildcard_repeating"]))  # type: ignore[arg-type]
                closed_has_q = bool(closed["has_quantifier"])
                closed_has_alt = bool(closed["has_alternation"])
                closed_active = closed["active_repeating"]
                assert closed_active is None or isinstance(closed_active, _CharSet)

                q_info = _parse_quantifier_at(pattern, i + 1)
                if q_info is not None:
                    next_idx, _is_q, is_repeating, _min_count = q_info
                    if is_repeating and (closed_has_q or closed_has_alt):
                        raise SandboxError("Rejected potentially catastrophic regex pattern.")
                    parent["has_quantifier"] = bool(parent["has_quantifier"]) or closed_has_q or is_repeating
                    parent["has_alternation"] = bool(parent["has_alternation"]) or closed_has_alt
                    parent["total_repeating"] = int(parent["total_repeating"]) + closed_total + (1 if is_repeating else 0)  # type: ignore[arg-type]
                    parent["wildcard_repeating"] = int(parent["wildcard_repeating"]) + closed_wild  # type: ignore[arg-type]
                    _check_branch_limits(parent)
                    if is_repeating and closed_active is not None:
                        parent_active = parent["active_repeating"]
                        if isinstance(parent_active, _CharSet) and parent_active.overlaps(closed_active):
                            raise SandboxError("Rejected potentially catastrophic regex pattern.")
                        parent["active_repeating"] = closed_active
                    elif not closed_has_alt and closed_active is not None:
                        parent_active = parent["active_repeating"]
                        if isinstance(parent_active, _CharSet):
                            parent["active_repeating"] = parent_active.union(closed_active)
                        else:
                            parent["active_repeating"] = closed_active
                    i = next_idx
                    continue

                parent["has_quantifier"] = bool(parent["has_quantifier"]) or closed_has_q
                parent["has_alternation"] = bool(parent["has_alternation"]) or closed_has_alt
                parent["total_repeating"] = int(parent["total_repeating"]) + closed_total  # type: ignore[arg-type]
                parent["wildcard_repeating"] = int(parent["wildcard_repeating"]) + closed_wild  # type: ignore[arg-type]
                _check_branch_limits(parent)
                if not closed_has_alt and closed_active is not None:
                    parent["active_repeating"] = closed_active
                elif closed_has_alt:
                    parent["active_repeating"] = None
            i += 1
            continue

        if ch == "|":
            branch = stack[-1]
            branch["has_alternation"] = True
            branch["max_total_repeating"] = max(int(branch["max_total_repeating"]), int(branch["total_repeating"]))  # type: ignore[arg-type]
            branch["max_wildcard_repeating"] = max(int(branch["max_wildcard_repeating"]), int(branch["wildcard_repeating"]))  # type: ignore[arg-type]
            branch["total_repeating"] = 0
            branch["wildcard_repeating"] = 0
            branch["active_repeating"] = None
            i += 1
            continue

        if ch in ("^", "$"):
            i += 1
            continue

        if ch == ".":
            atom_set = _CharSet(_ASCII_ALL, has_non_ascii=True, is_wildcard=True)
            i = _apply_atom(atom_set, i + 1)
            continue

        atom_set = _single_char_set(ch, case_sensitive=effective_case_sensitive)
        i = _apply_atom(atom_set, i + 1)

READ_ONLY_BASE = {
    "read_only_hint": True,
    "destructive_hint": False,
    "idempotent_hint": True,
    "open_world_hint": False,
}


class EditHunk(BaseModel):
    """Exact search-and-replace hunk for propose_or_edit_file."""

    old_text: str = Field(description="Exact existing text block to replace (must match uniquely).")
    new_text: str = Field(description="Replacement text block (existing CRLF/LF line endings are preserved).")


def _parse_frontmatter(text: str) -> tuple[dict[str, object], str]:
    """Parse optional YAML frontmatter without requiring PyYAML."""
    normalized = text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return {}, normalized
    if normalized.startswith("---\n---\n"):
        return {}, normalized[8:]
    if normalized == "---\n---":
        return {}, ""
    end_idx = normalized.find("\n---\n", 4)
    if end_idx == -1:
        if normalized.endswith("\n---"):
            end_idx = len(normalized) - 4
            body = ""
        else:
            return {}, normalized
    else:
        body = normalized[end_idx + 5 :]

    header_block = normalized[4:end_idx]
    lines = header_block.splitlines()
    meta: dict[str, object] = {}
    current_key: str | None = None
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        idx += 1
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.lstrip().startswith("- ") and current_key is not None:
            item = line.lstrip()[2:].strip()
            if len(item) >= 2 and ((item[0] == item[-1] == '"') or (item[0] == item[-1] == "'")):
                item = item[1:-1]
            existing = meta.get(current_key)
            if not isinstance(existing, list):
                existing = []
                meta[current_key] = existing
            existing.append(item)
            continue
        if ":" in line:
            key_indent = len(line) - len(line.lstrip())
            key, val = line.split(":", 1)
            key = key.strip()
            val = val.strip()
            current_key = key
            if val in (">", ">-", ">+", "|", "|-", "|+"):
                block_lines: list[str] = []
                while idx < len(lines):
                    nxt = lines[idx]
                    if not nxt.strip():
                        block_lines.append("")
                        idx += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip())
                    if nxt_indent <= key_indent:
                        break
                    block_lines.append(nxt.strip() if val.startswith(">") else nxt[key_indent + 2 :].rstrip())
                    idx += 1
                while block_lines and block_lines[-1] == "":
                    block_lines.pop()
                if val.startswith(">"):
                    joined = " ".join(part for part in block_lines if part)
                else:
                    joined = "\n".join(block_lines)
                meta[key] = joined.rstrip() if val.endswith("-") else joined
            elif val.startswith("[") and val.endswith("]"):
                items = [
                    x.strip().strip('"').strip("'")
                    for x in val[1:-1].split(",")
                    if x.strip()
                ]
                meta[key] = items
            elif val == "":
                meta[key] = []
            else:
                if len(val) >= 2 and ((val[0] == val[-1] == '"') or (val[0] == val[-1] == "'")):
                    val = val[1:-1]
                meta[key] = val
    return meta, body


def _apply_hunk(text: str, old_text: str, new_text: str, *, use_crlf: bool) -> str:
    if not old_text:
        raise SandboxError("old_text must be non-empty when editing an existing file.")
    direct_hits = text.count(old_text)
    if direct_hits == 1:
        replacement = new_text.replace("\r\n", "\n")
        span_use_crlf = ("\r\n" in old_text) if ("\n" in old_text) else use_crlf
        if span_use_crlf:
            replacement = replacement.replace("\n", "\r\n")
        return text.replace(old_text, replacement, 1)
    if direct_hits > 1:
        raise SandboxError(f"old_text matched {direct_hits} times; provide more context for a unique match.")

    norm_old = old_text.replace("\r\n", "\n")
    norm_new = new_text.replace("\r\n", "\n")
    pattern_str = r"\r?\n".join(re.escape(seg) for seg in norm_old.split("\n"))
    matches = list(re.finditer(pattern_str, text))
    if not matches:
        raise SandboxError("old_text was not found in target file.")
    if len(matches) > 1:
        raise SandboxError(f"old_text matched {len(matches)} times; provide more context for a unique match.")
    match = matches[0]
    matched_span = match.group(0)
    span_use_crlf = ("\r\n" in matched_span) if ("\n" in matched_span) else use_crlf
    replacement = norm_new.replace("\n", "\r\n") if span_use_crlf else norm_new
    return text[: match.start()] + replacement + text[match.end() :]


def _duration_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def _expand_include_globs(cleaned_glob: str) -> list[str]:
    """Expand a single-level `{a,b}` brace glob (capped at 16 expansions) for pathspec parity with rg."""
    if not cleaned_glob:
        return []
    match = _BRACE_GLOB_RE.search(cleaned_glob)
    if match is None:
        return [cleaned_glob]
    inner_items = [item.strip() for item in match.group(1).split(",") if item.strip()]
    if not inner_items or len(inner_items) > MAX_INCLUDE_GLOB_EXPANSIONS:
        raise SandboxError("Invalid include_glob pattern.")
    prefix = cleaned_glob[: match.start()]
    suffix = cleaned_glob[match.end() :]
    expanded: list[str] = []
    for item in inner_items:
        cand = f"{prefix}{item}{suffix}"
        if ".." in cand.split("/") or cand.startswith(("/", "!", "-")):
            raise SandboxError("Invalid include_glob pattern.")
        expanded.append(cand)
    return expanded


def _parse_rg_json_output(
    stdout_text: str,
    *,
    allowed_files: set[str],
    context_lines: int,
    offset: int,
) -> tuple[list[str], int, int, bool]:
    """Parse `rg --json` output with case-insensitive Windows matching and bounded pre-context."""
    allowed_lower_map = {p.lower(): p for p in allowed_files} if os.name == "nt" else None
    entries: list[str] = []
    total_matches = 0
    shown_matches = 0
    total_capped = False
    pending_pre_context: list[tuple[int, str]] = []
    emitted_keys: set[tuple[str, int]] = set()
    active_file: str | None = None
    post_context_remaining = 0

    for raw_line in stdout_text.splitlines():
        if not raw_line.strip():
            continue
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        kind = event.get("type")
        if kind == "begin":
            pending_pre_context.clear()
            post_context_remaining = 0
            continue
        if kind not in ("match", "context"):
            continue
        data = event.get("data", {})
        path_text = data.get("path", {}).get("text", "")
        rel_posix = path_text.replace("\\", "/").removeprefix("./")
        if rel_posix in allowed_files:
            canonical = rel_posix
        elif allowed_lower_map is not None:
            mapped = allowed_lower_map.get(rel_posix.lower())
            if mapped is None:
                continue
            canonical = mapped
        else:
            continue

        if canonical != active_file:
            active_file = canonical
            pending_pre_context.clear()
            post_context_remaining = 0

        line_no = int(data.get("line_number", 0))
        line_text = data.get("lines", {}).get("text", "").rstrip("\r\n")
        key = (canonical, line_no)

        if kind == "match":
            if total_matches >= MAX_TOTAL_SEARCH_COUNT:
                total_capped = True
                break
            match_idx = total_matches
            total_matches += 1
            if match_idx < offset or shown_matches >= MAX_SEARCH_MATCHES:
                pending_pre_context.clear()
                post_context_remaining = 0
                continue

            for ctx_no, ctx_formatted in pending_pre_context:
                if not (line_no - context_lines <= ctx_no < line_no):
                    continue
                if (canonical, ctx_no) not in emitted_keys:
                    emitted_keys.add((canonical, ctx_no))
                    entries.append(ctx_formatted)
            pending_pre_context.clear()
            if key not in emitted_keys:
                emitted_keys.add(key)
                entries.append(f"{canonical}:{line_no}: {line_text[:200]}")
            shown_matches += 1
            post_context_remaining = context_lines
        elif context_lines > 0:
            formatted = f"{canonical}-{line_no}- {line_text[:200]}"
            if post_context_remaining > 0:
                if key not in emitted_keys:
                    emitted_keys.add(key)
                    entries.append(formatted)
                post_context_remaining -= 1
            elif shown_matches < MAX_SEARCH_MATCHES:
                pending_pre_context.append((line_no, formatted))
                if len(pending_pre_context) > context_lines:
                    pending_pre_context = pending_pre_context[-context_lines:]

    return entries, shown_matches, total_matches, total_capped


def _search_with_rg(
    *,
    project_root: Path,
    search_root_rel: str,
    pattern: str,
    is_regex: bool,
    case_sensitive: bool,
    include_glob: str,
    context_lines: int,
    allowed_files: set[str],
    offset: int = 0,
) -> tuple[list[str], int, int, bool] | None:
    rg_exe = shutil.which("rg")
    if not rg_exe:
        return None

    cmd = [
        rg_exe,
        "--json",
        "--no-config",
        "--no-pcre2",
        "--no-follow",
        "--hidden",
        "--glob",
        "!.git/",
        "--max-filesize",
        "5M",
    ]
    if not is_regex:
        cmd.append("-F")
    cmd.append("-s" if case_sensitive else "-i")
    if include_glob:
        cmd.append(f"--glob={include_glob}")
    if context_lines > 0:
        cmd.extend(["-C", str(context_lines)])
    cmd.extend(["--", pattern, search_root_rel])

    try:
        rc, out_bytes, _err_bytes, _truncated = _run_bounded_subprocess(
            cmd,
            cwd=project_root,
            env=_build_git_env(),
            timeout=SEARCH_TIMEOUT_SECONDS,
            max_stdout_bytes=MAX_RG_STDOUT_BYTES,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxError(f"Search timed out after {SEARCH_TIMEOUT_SECONDS:.0f}s.") from exc
    except OSError:
        return None

    if rc not in (0, 1):
        return None

    return _parse_rg_json_output(
        out_bytes.decode("utf-8", errors="replace"),
        allowed_files=allowed_files,
        context_lines=context_lines,
        offset=offset,
    )


def _search_python_fallback(
    *,
    project_root: Path,
    candidate_files: list[str],
    pattern: str,
    compiled: re.Pattern[str] | None,
    case_sensitive: bool,
    include_spec: pathspec.GitIgnoreSpec | None,
    context_lines: int,
    offset: int = 0,
) -> tuple[list[str], int, int, bool]:
    needle = pattern if case_sensitive else pattern.lower()
    deadline = time.monotonic() + SEARCH_TIMEOUT_SECONDS
    output: list[str] = []
    total_matches = 0
    shown_matches = 0
    total_capped = False

    for rel_posix in candidate_files:
        if total_matches >= MAX_TOTAL_SEARCH_COUNT:
            total_capped = True
            break
        if time.monotonic() > deadline:
            raise SandboxError(f"Search timed out after {SEARCH_TIMEOUT_SECONDS:.0f}s.")
        if include_spec is not None and not include_spec.match_file(rel_posix):
            continue

        file_path = project_root / rel_posix
        try:
            if not file_path.is_file() or file_path.stat().st_size > MAX_SLICEABLE_FILE_BYTES:
                continue
            raw = file_path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw:
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        lines = text.splitlines()
        shown_indices: list[int] = []
        for idx, line in enumerate(lines):
            if compiled is not None:
                if time.monotonic() > deadline:
                    raise SandboxError(f"Search timed out after {SEARCH_TIMEOUT_SECONDS:.0f}s.")
                haystack = line[:MAX_REGEX_LINE_CHARS] if len(line) > MAX_REGEX_LINE_CHARS else line
                hit = bool(compiled.search(haystack))
            elif idx % 256 == 0 and time.monotonic() > deadline:
                raise SandboxError(f"Search timed out after {SEARCH_TIMEOUT_SECONDS:.0f}s.")
            elif case_sensitive:
                hit = needle in line
            else:
                hit = needle in line.lower()
            if hit:
                if total_matches >= MAX_TOTAL_SEARCH_COUNT:
                    total_capped = True
                    break
                match_idx = total_matches
                total_matches += 1
                if offset <= match_idx and shown_matches < MAX_SEARCH_MATCHES:
                    shown_indices.append(idx)
                    shown_matches += 1

        if not shown_indices:
            continue

        if context_lines == 0:
            for idx in shown_indices:
                output.append(f"{rel_posix}:{idx + 1}: {lines[idx][:200]}")
            continue

        matched_set = set(shown_indices)
        emitted_set: set[int] = set()
        for idx in shown_indices:
            start = max(0, idx - context_lines)
            end = min(len(lines) - 1, idx + context_lines)
            for pos in range(start, end + 1):
                if pos in emitted_set:
                    continue
                emitted_set.add(pos)
                sep = ":" if pos in matched_set else "-"
                output.append(f"{rel_posix}{sep}{pos + 1}{sep} {lines[pos][:200]}")

    return output, shown_matches, total_matches, total_capped


def _build_untracked_diff_section(project_root: Path, rel_posix: str) -> str | None:
    target = project_root / rel_posix
    try:
        if not target.is_file() or _is_reparse_or_symlink(target):
            return None
        size = target.stat().st_size
    except OSError:
        return None

    header = f"diff --git a/{rel_posix} b/{rel_posix}\nnew file mode 100644\n"
    if size > MAX_READ_BYTES:
        return f"{header}--- /dev/null\n+++ b/{rel_posix}\n(untracked file exceeds {MAX_READ_BYTES} byte limit; diff omitted)\n"
    try:
        raw = target.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw:
        return f"{header}Binary file {rel_posix} added\n"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return f"{header}Binary or non-UTF-8 file {rel_posix} added\n"

    norm_lines = text.replace("\r\n", "\n").splitlines(keepends=True)
    if not norm_lines:
        return f"{header}--- /dev/null\n+++ b/{rel_posix}\n(empty new file)\n"
    diff_body = "".join(
        difflib.unified_diff([], norm_lines, fromfile="/dev/null", tofile=f"b/{rel_posix}")
    )
    return header + diff_body


def register_tools(mcp: MCPServer, runtime: ServerRuntime) -> None:
    """Register the 10 sandboxed tools, 3 read-only resources, and 2 workflow prompts on MCPServer."""
    project_root = runtime.config.allowed_project_root

    def _get_policy(tool_name: str) -> PermissionsPolicy:
        try:
            return runtime.permissions.snapshot()
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool=tool_name, reason=str(exc))
            raise

    def _require_write_scope(tool_name: str, started: float) -> None:
        if runtime.config.transport_mode == "stdio":
            return
        token = get_access_token()
        if token is None or SUPPORTED_SCOPE not in token.scopes:
            runtime.audit.log(
                "SCOPE_DENIED",
                tool=tool_name,
                scopes=list(token.scopes) if token is not None else [],
                reason="missing_token" if token is None else "insufficient_scope",
                duration_ms=_duration_ms(started),
            )
            active = token.scopes if token is not None else None
            raise ScopeDeniedError(
                f"Tool '{tool_name}' requires '{SUPPORTED_SCOPE}' scope (active token has {active})."
            )

    def _verify_locked_target(
        raw_path: str,
        *,
        allow_missing_leaf: bool,
        policy: PermissionsPolicy,
    ) -> Path:
        verified = _resolve_safe_path(
            project_root, raw_path, allow_missing_leaf=allow_missing_leaf, policy=policy
        )
        if verified == project_root:
            raise SandboxError("Cannot modify or delete the project root directory.")
        if _is_reparse_or_symlink(verified):
            raise SandboxError("Symlink or junction targets are not allowed.")
        ancestor = verified.parent
        while ancestor != project_root:
            if _is_reparse_or_symlink(ancestor):
                raise SandboxError("Symlink or junction ancestor is not allowed.")
            if ancestor.exists():
                resolved_ancestor = ancestor.resolve(strict=True)
                if resolved_ancestor != project_root and not resolved_ancestor.is_relative_to(project_root):
                    raise SandboxError("Target parent directory escapes project root.")
            if ancestor.parent == ancestor:
                break
            ancestor = ancestor.parent
        if verified.parent.exists():
            parent_resolved = verified.parent.resolve(strict=True)
            if parent_resolved != project_root and not parent_resolved.is_relative_to(project_root):
                raise SandboxError("Target parent directory escapes project root.")
        if has_hidden_or_agent_segment(verified.relative_to(project_root)):
            raise SandboxError("Modifying hidden dotfiles, dot-directories, or .agents/.agent files is not allowed.")
        return verified

    def _build_git_status(policy: PermissionsPolicy) -> tuple[str, str, int]:
        return run_git_status_porcelain_z(project_root, policy)

    def _build_project_context(
        policy: PermissionsPolicy,
        *,
        include_rule_bodies: bool = True,
    ) -> tuple[str, int, int]:
        sections: list[str] = []
        seen_paths: set[Path] = set()

        def _safe_read_utf8(file_path: Path, rel_posix: str) -> str | None:
            if _is_reparse_or_symlink(file_path) or not file_path.is_file():
                return None
            if policy.is_denied(rel_posix, is_dir=False):
                return None
            try:
                if file_path.stat().st_size > MAX_READ_BYTES:
                    return None
                raw = file_path.read_bytes()
                if b"\x00" in raw:
                    return None
                return raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                return None

        for root_name in ("GEMINI.md", "AGENTS.md"):
            candidate = project_root / root_name
            if not candidate.exists() or _is_reparse_or_symlink(candidate):
                continue
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            content = _safe_read_utf8(candidate, root_name)
            if content is not None:
                sections.append(f"## {root_name}\n{content.strip()}")

        rule_entries: list[str] = []
        for base_dir_name in (".agents", ".agent"):
            base_dir = project_root / base_dir_name
            rules_dir = base_dir / "rules"
            if (
                not base_dir.is_dir()
                or _is_reparse_or_symlink(base_dir)
                or not rules_dir.is_dir()
                or _is_reparse_or_symlink(rules_dir)
                or policy.is_denied(f"{base_dir_name}/rules", is_dir=True)
            ):
                continue
            for rule_file in sorted(rules_dir.glob("*.md"), key=lambda p: p.name.lower()):
                try:
                    resolved = rule_file.resolve()
                except OSError:
                    continue
                if resolved in seen_paths or not resolved.is_relative_to(project_root):
                    continue
                seen_paths.add(resolved)
                rel_posix = rule_file.relative_to(project_root).as_posix()
                content = _safe_read_utf8(rule_file, rel_posix)
                if content is None:
                    continue
                meta, body = _parse_frontmatter(content)
                meta_parts = [f"{k}={v}" for k, v in meta.items() if k in ("description", "globs", "trigger")]
                header = f"### {rel_posix}" + (f" ({', '.join(meta_parts)})" if meta_parts else "")
                if include_rule_bodies and body.strip():
                    rule_entries.append(f"{header}\n{body.strip()}")
                else:
                    rule_entries.append(header)

        if rule_entries:
            sections.append("## Project Rules\n" + "\n\n".join(rule_entries))

        skill_entries: list[str] = []
        for base_dir_name in (".agents", ".agent"):
            base_dir = project_root / base_dir_name
            skills_dir = base_dir / "skills"
            if (
                not base_dir.is_dir()
                or _is_reparse_or_symlink(base_dir)
                or not skills_dir.is_dir()
                or _is_reparse_or_symlink(skills_dir)
                or policy.is_denied(f"{base_dir_name}/skills", is_dir=True)
            ):
                continue
            for skill_dir in sorted(skills_dir.iterdir(), key=lambda p: p.name.lower()):
                if not skill_dir.is_dir() or _is_reparse_or_symlink(skill_dir):
                    continue
                skill_file = skill_dir / "SKILL.md"
                if not skill_file.exists():
                    continue
                try:
                    resolved = skill_file.resolve()
                except OSError:
                    continue
                if resolved in seen_paths or not resolved.is_relative_to(project_root):
                    continue
                seen_paths.add(resolved)
                rel_posix = skill_file.relative_to(project_root).as_posix()
                content = _safe_read_utf8(skill_file, rel_posix)
                if content is None:
                    continue
                meta, _ = _parse_frontmatter(content)
                skill_name = str(meta.get("name") or skill_dir.name)
                skill_desc = str(meta.get("description") or "(no description)")
                skill_entries.append(f"- {skill_name} ({rel_posix}): {skill_desc}")

        if skill_entries:
            sections.append(
                "## Project Skills (call read_project_skill to load full instructions)\n" + "\n".join(skill_entries)
            )

        if not sections:
            return "(no GEMINI.md, AGENTS.md, rules, or skills found in repository)", 0, 0

        output = "\n\n".join(sections)
        encoded = output.encode("utf-8", errors="replace")
        if len(encoded) > MAX_READ_BYTES:
            output = encoded[:MAX_READ_BYTES].decode("utf-8", errors="ignore") + "\n... (context truncated at 200 KB)"
        return output, len(rule_entries), len(skill_entries)

    @mcp.tool(annotations=ToolAnnotations(title="List Project Tree", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def list_project_tree(
        subpath: Annotated[str, Field(description="Repository-relative directory path to list (default '.').")] = ".",
        max_depth: Annotated[int, Field(ge=1, le=10, description="Maximum directory traversal depth (1-10).")] = 3,
    ) -> str:
        """List non-ignored files and directories inside the allowed Git repository."""
        started = time.monotonic()
        if max_depth < 1 or max_depth > 10:
            raise SandboxError("max_depth must be between 1 and 10.")
        policy = _get_policy("list_project_tree")
        try:
            start_dir = _resolve_safe_path(project_root, subpath, allow_missing_leaf=False, policy=policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="list_project_tree", reason=str(exc), duration_ms=_duration_ms(started))
            raise
        if not start_dir.is_dir():
            raise SandboxError("subpath must point to a directory.")

        rel_start = start_dir.relative_to(project_root).as_posix()
        rel_start = "" if rel_start == "." else rel_start
        files, _ = enumerate_non_ignored_files(project_root, policy)

        dir_children: dict[str, set[str]] = {}
        file_children: dict[str, set[str]] = {}

        prefix = f"{rel_start}/" if rel_start else ""
        for rel_file in files:
            if prefix and not rel_file.startswith(prefix):
                continue
            sub_rel = rel_file[len(prefix) :] if prefix else rel_file
            if not sub_rel:
                continue
            parts = sub_rel.split("/")
            for idx in range(len(parts) - 1):
                parent_rel = "/".join(parts[:idx])
                dir_children.setdefault(parent_rel, set()).add(parts[idx])
            parent_rel = "/".join(parts[:-1])
            file_children.setdefault(parent_rel, set()).add(parts[-1])

        effective_max_depth = max_depth
        entries: list[str] = []
        truncated = False

        def emit_level(parent_rel: str, depth: int) -> None:
            nonlocal truncated
            if depth > effective_max_depth or truncated:
                return
            dirs = sorted(dir_children.get(parent_rel, ()), key=str.lower)
            child_files = sorted(file_children.get(parent_rel, ()), key=str.lower)
            combined = [(True, name) for name in dirs] + [(False, name) for name in child_files]
            combined.sort(key=lambda item: (not item[0], item[1].lower()))

            for is_dir, name in combined:
                if len(entries) >= MAX_TREE_ENTRIES:
                    truncated = True
                    return
                sub = f"{parent_rel}/{name}" if parent_rel else name
                full_rel = f"{rel_start}/{sub}" if rel_start else sub
                entries.append(f"{full_rel}/" if is_dir else full_rel)
                if is_dir and depth < effective_max_depth:
                    emit_level(sub, depth + 1)

        emit_level("", 1)
        runtime.audit.log(
            "TOOL_READ",
            tool="list_project_tree",
            path=rel_start or ".",
            count=len(entries),
            duration_ms=_duration_ms(started),
        )
        if truncated:
            entries.append(f"... (truncated at {MAX_TREE_ENTRIES} entries)")
        return "\n".join(entries) if entries else "(empty)"

    @mcp.tool(annotations=ToolAnnotations(title="Read Project File", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def read_project_file(
        path: Annotated[str, Field(description="Repository-relative POSIX path to a UTF-8 file (up to 5 MB).")],
        start_line: Annotated[int, Field(ge=1, description="1-based line number to start reading from.")] = 1,
        max_lines: Annotated[int, Field(ge=1, le=1000, description="Maximum number of lines to return (1-1000).")] = 500,
    ) -> str:
        """Read a UTF-8 text file slice inside the allowed Git repository with line numbers and sha256."""
        started = time.monotonic()
        if start_line < 1:
            raise SandboxError("start_line must be >= 1.")
        if max_lines < 1 or max_lines > 1000:
            raise SandboxError("max_lines must be between 1 and 1000.")
        policy = _get_policy("read_project_file")
        try:
            target = _resolve_safe_path(project_root, path, allow_missing_leaf=False, policy=policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="read_project_file", reason=str(exc), duration_ms=_duration_ms(started))
            raise
        if not target.is_file():
            raise SandboxError("Target path is not a regular file.")

        size = target.stat().st_size
        if size > MAX_SLICEABLE_FILE_BYTES:
            raise SandboxError(f"File exceeds {MAX_SLICEABLE_FILE_BYTES} byte limit ({size} bytes).")

        raw = target.read_bytes()
        if b"\x00" in raw:
            raise SandboxError("Binary files cannot be read.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SandboxError("File is not valid UTF-8 text.") from exc

        file_sha256 = hashlib.sha256(raw).hexdigest()
        lines = text.splitlines()
        start_idx = start_line - 1
        selected = lines[start_idx : start_idx + max_lines]
        rel_posix = target.relative_to(project_root).as_posix()

        if not selected:
            runtime.audit.log(
                "TOOL_READ",
                tool="read_project_file",
                path=rel_posix,
                lines=0,
                duration_ms=_duration_ms(started),
            )
            return f"{rel_posix}: (no lines in requested range; total lines={len(lines)}, sha256: {file_sha256})"

        numbered = [f"{idx}: {line}" for idx, line in enumerate(selected, start=start_line)]
        rendered_slice = "\n".join(numbered)
        payload = f"File: {rel_posix} (total lines: {len(lines)}, sha256: {file_sha256})\n{rendered_slice}"
        payload_bytes = len(payload.encode("utf-8"))
        if payload_bytes > MAX_READ_BYTES:
            raise SandboxError(f"Requested slice exceeds {MAX_READ_BYTES} byte limit ({payload_bytes} bytes).")

        runtime.audit.log(
            "TOOL_READ",
            tool="read_project_file",
            path=rel_posix,
            lines=len(selected),
            duration_ms=_duration_ms(started),
        )
        return payload

    @mcp.tool(annotations=ToolAnnotations(title="Search Codebase", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def search_codebase(
        pattern: Annotated[str, Field(min_length=1, max_length=500, description="Literal text or safe regex pattern to search for.")],
        subpath: Annotated[str, Field(description="Repository-relative directory or file path to restrict search.")] = ".",
        is_regex: Annotated[bool, Field(description="Interpret pattern as a regular expression (linear-time safe subset).")] = False,
        case_sensitive: Annotated[bool, Field(description="Enable case-sensitive matching.")] = False,
        include_glob: Annotated[str, Field(max_length=200, description="Optional gitignore-style glob filter (e.g. '*.py').")] = "",
        context_lines: Annotated[int, Field(ge=0, le=5, description="Lines of before/after context per match (0-5).")] = 0,
        offset: Annotated[int, Field(ge=0, description="Zero-based match offset for paginating past 80 hits.")] = 0,
    ) -> str:
        """Search non-ignored UTF-8 text files inside the repository with optional glob, context lines, and offset."""
        started = time.monotonic()
        if not pattern:
            raise SandboxError("Search pattern must not be empty.")
        if len(pattern) > 500:
            raise SandboxError("Search pattern exceeds 500 character limit.")
        if context_lines < 0 or context_lines > 5:
            raise SandboxError("context_lines must be between 0 and 5.")
        if offset < 0:
            raise SandboxError("offset must be >= 0.")
        cleaned_glob = include_glob.strip().replace("\\", "/")
        if (
            len(cleaned_glob) > 200
            or ".." in cleaned_glob.split("/")
            or cleaned_glob.startswith(("/", "!", "-"))
        ):
            raise SandboxError("Invalid include_glob pattern.")

        policy = _get_policy("search_codebase")
        try:
            start_path = _resolve_safe_path(project_root, subpath, allow_missing_leaf=False, policy=policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="search_codebase", reason=str(exc), duration_ms=_duration_ms(started))
            raise

        compiled: re.Pattern[str] | None = None
        if is_regex:
            _validate_safe_regex(pattern, case_sensitive=case_sensitive)
            flags = 0 if case_sensitive else re.IGNORECASE
            try:
                compiled = re.compile(pattern, flags)
            except re.error as exc:
                raise SandboxError(f"Invalid regular expression: {exc}") from exc

        expanded_globs = _expand_include_globs(cleaned_glob)
        include_spec = pathspec.GitIgnoreSpec.from_lines(expanded_globs) if expanded_globs else None
        all_files, used_git_ls = enumerate_non_ignored_files(project_root, policy)
        rel_scope = start_path.relative_to(project_root).as_posix()
        rel_scope = "" if rel_scope == "." else rel_scope

        if start_path.is_file():
            candidate_files = [rel_scope] if rel_scope in set(all_files) else []
        elif rel_scope:
            prefix = f"{rel_scope}/"
            candidate_files = [f for f in all_files if f.startswith(prefix)]
        else:
            candidate_files = all_files

        rg_result: tuple[list[str], int, int, bool] | None = None
        if used_git_ls and candidate_files:
            rg_result = _search_with_rg(
                project_root=project_root,
                search_root_rel=rel_scope or ".",
                pattern=pattern,
                is_regex=is_regex,
                case_sensitive=case_sensitive,
                include_glob=cleaned_glob,
                context_lines=context_lines,
                allowed_files=set(candidate_files),
                offset=offset,
            )

        if rg_result is not None:
            entries, shown_matches, total_matches, total_capped = rg_result
            backend = "rg"
        else:
            entries, shown_matches, total_matches, total_capped = _search_python_fallback(
                project_root=project_root,
                candidate_files=candidate_files,
                pattern=pattern,
                compiled=compiled,
                case_sensitive=case_sensitive,
                include_spec=include_spec,
                context_lines=context_lines,
                offset=offset,
            )
            backend = "python"

        runtime.audit.log(
            "TOOL_READ",
            tool="search_codebase",
            subpath=rel_scope or ".",
            is_regex=is_regex,
            case_sensitive=case_sensitive,
            include_glob=cleaned_glob,
            context_lines=context_lines,
            offset=offset,
            backend=backend,
            matches=shown_matches,
            total_matches=total_matches,
            duration_ms=_duration_ms(started),
        )
        if total_matches == 0:
            return "No matches found."
        total_label = f"{total_matches}+" if total_capped else str(total_matches)
        if offset >= total_matches:
            return f"No matches at offset {offset} (total matches: {total_label})."
        if total_capped or total_matches > offset + shown_matches:
            next_offset = offset + shown_matches
            entries.append(
                f"... (showing matches {offset + 1}-{next_offset} of {total_label}; pass offset={next_offset} for next page)"
            )
        return "\n".join(entries)

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Propose or Edit File",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        )
    )  # type: ignore[attr-defined]
    def propose_or_edit_file(
        path: Annotated[str, Field(description="Repository-relative non-hidden file path to create or edit.")],
        old_text: Annotated[str, Field(description="Exact existing block for single-hunk edits (empty only when creating a new file).")] = "",
        new_text: Annotated[str, Field(description="Replacement text or new file contents.")] = "",
        dry_run: Annotated[bool, Field(description="When True (default), preview unified diff without writing to disk.")] = True,
        edits: Annotated[list[EditHunk] | None, Field(description="Ordered list of 1-50 atomic search-and-replace hunks for multi-hunk edits.")] = None,
        expected_sha256: Annotated[str, Field(description="Optional 64-hex SHA-256 digest from read_project_file to guard against concurrent modification.")] = "",
    ) -> str:
        """Preview a unified diff (dry_run=True) or atomically apply single or multi-hunk edits (dry_run=False)."""
        started = time.monotonic()
        _require_write_scope("propose_or_edit_file", started)
        if edits is not None:
            if old_text != "" or new_text != "":
                raise SandboxError("Provide either old_text/new_text OR edits, not both.")
            if not (1 <= len(edits) <= 50):
                raise SandboxError("edits must contain between 1 and 50 hunks.")

        policy = _get_policy("propose_or_edit_file")
        try:
            target = _resolve_safe_path(project_root, path, allow_missing_leaf=True, policy=policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="propose_or_edit_file", reason=str(exc), duration_ms=_duration_ms(started))
            raise

        if target == project_root:
            raise SandboxError("Cannot edit the project root directory.")

        rel_path = target.relative_to(project_root)
        rel_posix = rel_path.as_posix()
        if has_hidden_or_agent_segment(rel_path):
            raise SandboxError("Writing hidden dotfiles, dot-directories, or .agents/.agent files is not allowed.")

        cleaned_expected = expected_sha256.strip().lower()
        if cleaned_expected and not re.fullmatch(r"[0-9a-f]{64}", cleaned_expected):
            raise SandboxError("expected_sha256 must be a 64-character hex SHA-256 digest.")

        with runtime.file_locks.acquire(target):
            target = _verify_locked_target(path, allow_missing_leaf=True, policy=policy)
            rel_path = target.relative_to(project_root)
            rel_posix = rel_path.as_posix()
            exists = target.exists()
            raw: bytes | None = None
            if exists:
                if not target.is_file():
                    raise SandboxError("Target path exists and is not a regular file.")
                if target.stat().st_size > MAX_READ_BYTES:
                    raise SandboxError(f"Target file exceeds {MAX_READ_BYTES} byte limit.")
                raw = target.read_bytes()
                if b"\x00" in raw:
                    raise SandboxError("Binary files cannot be edited.")
                try:
                    original = raw.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise SandboxError("Target file is not valid UTF-8.") from exc

                if cleaned_expected:
                    actual_sha = hashlib.sha256(raw).hexdigest()
                    if actual_sha != cleaned_expected:
                        raise SandboxError(
                            f"expected_sha256 mismatch (expected {cleaned_expected}, got {actual_sha})."
                        )

                crlf_count = original.count("\r\n")
                lf_only_count = original.count("\n") - crlf_count
                use_crlf = crlf_count > 0 and crlf_count >= lf_only_count

                hunk_list = edits if edits is not None else [EditHunk(old_text=old_text, new_text=new_text)]
                updated = original
                for hunk in hunk_list:
                    updated = _apply_hunk(updated, hunk.old_text, hunk.new_text, use_crlf=use_crlf)
            else:
                if cleaned_expected:
                    raise SandboxError("expected_sha256 cannot be used when creating a new file.")
                if edits is not None:
                    raise SandboxError("edits cannot be used on a non-existent file; use old_text='' and new_text.")
                if old_text != "":
                    raise SandboxError("old_text must be empty when creating a new file.")
                original = ""
                updated = new_text

            updated_bytes = updated.encode("utf-8")
            if len(updated_bytes) > MAX_READ_BYTES:
                raise SandboxError(
                    f"Resulting file exceeds {MAX_READ_BYTES} byte limit ({len(updated_bytes)} bytes)."
                )

            diff_lines = list(
                difflib.unified_diff(
                    original.replace("\r\n", "\n").splitlines(keepends=True),
                    updated.replace("\r\n", "\n").splitlines(keepends=True),
                    fromfile=f"a/{rel_posix}",
                    tofile=f"b/{rel_posix}",
                )
            )
            diff_text = "".join(diff_lines) or "(no changes)"

            if dry_run:
                runtime.audit.log(
                    "TOOL_DRY_RUN",
                    tool="propose_or_edit_file",
                    path=rel_posix,
                    exists=exists,
                    duration_ms=_duration_ms(started),
                )
                return f"DRY RUN (no changes written):\n{diff_text}"

            target = _verify_locked_target(path, allow_missing_leaf=True, policy=policy)
            if exists and raw is not None and updated_bytes == raw:
                runtime.audit.log(
                    "TOOL_WRITE",
                    tool="propose_or_edit_file",
                    path=rel_posix,
                    created=False,
                    duration_ms=_duration_ms(started),
                )
                return f"APPLIED:\n{diff_text}"

            target.parent.mkdir(parents=True, exist_ok=True)
            target = _verify_locked_target(path, allow_missing_leaf=True, policy=policy)
            _atomic_write_bytes(target, updated_bytes, mode=None, preserve_mode=True)
            runtime.audit.log(
                "TOOL_WRITE",
                tool="propose_or_edit_file",
                path=rel_posix,
                created=not exists,
                duration_ms=_duration_ms(started),
            )
            return f"APPLIED:\n{diff_text}"

    @mcp.tool(
        annotations=ToolAnnotations(
            title="Delete Project File",
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=True,
            open_world_hint=False,
        )
    )  # type: ignore[attr-defined]
    def delete_project_file(
        path: Annotated[str, Field(description="Repository-relative non-hidden regular file path to delete.")],
        dry_run: Annotated[bool, Field(description="When True (default), preview deletion without modifying disk.")] = True,
    ) -> str:
        """Delete a single regular non-hidden file inside the allowed Git repository."""
        started = time.monotonic()
        _require_write_scope("delete_project_file", started)
        policy = _get_policy("delete_project_file")
        try:
            target = _resolve_safe_path(project_root, path, allow_missing_leaf=False, policy=policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="delete_project_file", reason=str(exc), duration_ms=_duration_ms(started))
            raise

        if target == project_root:
            raise SandboxError("Cannot delete the project root directory.")
        rel_path = target.relative_to(project_root)
        rel_posix = rel_path.as_posix()
        if has_hidden_or_agent_segment(rel_path):
            raise SandboxError("Deleting hidden dotfiles, dot-directories, or .agents/.agent files is not allowed.")

        with runtime.file_locks.acquire(target):
            target = _verify_locked_target(path, allow_missing_leaf=False, policy=policy)
            rel_posix = target.relative_to(project_root).as_posix()
            if not target.is_file():
                raise SandboxError("Target path is not a regular file.")
            if dry_run:
                runtime.audit.log(
                    "TOOL_DRY_RUN",
                    tool="delete_project_file",
                    path=rel_posix,
                    duration_ms=_duration_ms(started),
                )
                return f"DRY RUN: would delete {rel_posix}"

            target.unlink()
            runtime.audit.log(
                "TOOL_DELETE",
                tool="delete_project_file",
                path=rel_posix,
                duration_ms=_duration_ms(started),
            )
            return f"DELETED: {rel_posix}"

    @mcp.tool(annotations=ToolAnnotations(title="Git Status", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def git_status() -> str:
        """Show the current branch and filtered porcelain working-tree status."""
        started = time.monotonic()
        policy = _get_policy("git_status")
        rendered, branch, count = _build_git_status(policy)
        runtime.audit.log(
            "TOOL_READ",
            tool="git_status",
            branch=branch,
            count=count,
            duration_ms=_duration_ms(started),
        )
        return rendered

    @mcp.tool(annotations=ToolAnnotations(title="Git Diff", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def git_diff(
        path: Annotated[str, Field(description="Optional repository-relative path filter for the diff.")] = "",
        staged: Annotated[bool, Field(description="Show staged changes (--cached) instead of unstaged worktree changes.")] = False,
        base_ref: Annotated[str, Field(description="Optional validated git ref (e.g. HEAD~1 or main) to diff against.")] = "",
        include_untracked: Annotated[bool, Field(description="Include synthetic diffs for untracked non-ignored files (capped at 200 KB).")] = True,
    ) -> str:
        """Show unified git diff (including untracked non-ignored files by default) capped at 200 KB."""
        started = time.monotonic()
        policy = _get_policy("git_diff")
        try:
            validated_ref = _validate_git_ref(base_ref.strip()) if base_ref else ""
            rel_path = _validate_git_path(project_root, path, policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="git_diff", reason=str(exc), duration_ms=_duration_ms(started))
            raise

        args = ["diff", "--no-ext-diff", "--no-textconv"]
        if staged:
            args.append("--cached")
        if validated_ref:
            args.append(validated_ref)
        if rel_path:
            args.extend(["--", rel_path])

        res = _run_git(project_root, args)
        if res.returncode != 0:
            raise SandboxError(f"git diff failed: {res.stderr.strip()}")

        safe_sections: list[str] = []
        omitted = 0
        if res.stdout.strip():
            sections = re.split(r"(?m)(?=^diff (?:--git |--cc |--combined ))", res.stdout)
            for section in sections:
                if not section.strip():
                    continue
                touched = _extract_diff_section_paths(section)
                if not touched or any(policy.is_denied(p, is_dir=False) for p in touched):
                    omitted += 1
                    continue
                safe_sections.append(section)

        accumulated_bytes = sum(len(sec.encode("utf-8", errors="replace")) for sec in safe_sections)
        budget_exceeded = accumulated_bytes >= MAX_READ_BYTES
        if include_untracked and not staged and not validated_ref:
            untracked_files, untracked_omitted = list_untracked_files(project_root, policy, rel_path)
            omitted += untracked_omitted
            if not budget_exceeded:
                for u_rel in untracked_files:
                    if accumulated_bytes >= MAX_READ_BYTES:
                        budget_exceeded = True
                        break
                    rendered_section = _build_untracked_diff_section(project_root, u_rel)
                    if rendered_section:
                        safe_sections.append(rendered_section)
                        accumulated_bytes += len(rendered_section.encode("utf-8", errors="replace"))

        combined = "".join(safe_sections).strip()
        if not combined:
            runtime.audit.log(
                "TOOL_READ",
                tool="git_diff",
                staged=staged,
                path=rel_path or ".",
                include_untracked=include_untracked,
                omitted=omitted,
                duration_ms=_duration_ms(started),
            )
            return "(no viewable differences; protected paths omitted)" if omitted else "(no differences)"

        encoded = combined.encode("utf-8", errors="replace")
        if len(encoded) > MAX_READ_BYTES:
            combined = encoded[:MAX_READ_BYTES].decode("utf-8", errors="ignore") + "\n... (diff truncated at 200 KB)"
        elif budget_exceeded:
            combined += "\n... (diff truncated at 200 KB)"

        runtime.audit.log(
            "TOOL_READ",
            tool="git_diff",
            staged=staged,
            path=rel_path or ".",
            include_untracked=include_untracked,
            omitted=omitted,
            duration_ms=_duration_ms(started),
        )
        if omitted:
            combined += f"\n\n({omitted} protected file diff section(s) omitted)"
        return combined

    @mcp.tool(annotations=ToolAnnotations(title="Git Log", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def git_log(
        max_commits: Annotated[int, Field(ge=1, le=MAX_GIT_COMMITS, description="Maximum commit summaries to show (1-30).")] = 15,
        path: Annotated[str, Field(description="Optional repository-relative path to scope commit history.")] = "",
    ) -> str:
        """Show recent commit summaries (no patch bodies), optionally scoped to a path."""
        started = time.monotonic()
        if max_commits < 1 or max_commits > MAX_GIT_COMMITS:
            raise SandboxError(f"max_commits must be between 1 and {MAX_GIT_COMMITS}.")
        policy = _get_policy("git_log")
        try:
            rel_path = _validate_git_path(project_root, path, policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="git_log", reason=str(exc), duration_ms=_duration_ms(started))
            raise

        args = [
            "log",
            "--no-ext-diff",
            "--no-textconv",
            "-n",
            str(max_commits),
            "--date=short",
            "--pretty=format:%h | %ad | %an | %s",
        ]
        if rel_path:
            args.extend(["--", rel_path])

        res = _run_git(project_root, args)
        if res.returncode != 0:
            stderr_lower = res.stderr.lower()
            if "does not have any commits yet" in stderr_lower:
                runtime.audit.log(
                    "TOOL_READ",
                    tool="git_log",
                    path=rel_path or ".",
                    count=0,
                    duration_ms=_duration_ms(started),
                )
                return "(no commits yet)"
            raise SandboxError(f"git log failed: {res.stderr.strip()}")

        lines = [line for line in res.stdout.splitlines() if line.strip()]
        runtime.audit.log(
            "TOOL_READ",
            tool="git_log",
            path=rel_path or ".",
            count=len(lines),
            duration_ms=_duration_ms(started),
        )
        return "\n".join(lines) if lines else "(no commits)"

    @mcp.tool(annotations=ToolAnnotations(title="Get Project Context", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def get_project_context(
        include_rule_bodies: Annotated[bool, Field(description="Include full markdown bodies for .agents/rules/*.md (default True).")] = True,
    ) -> str:
        """Discover GEMINI.md, AGENTS.md, .agents/rules/*.md, and .agents/skills/*/SKILL.md metadata inside the repo."""
        started = time.monotonic()
        policy = _get_policy("get_project_context")
        output, rules_n, skills_n = _build_project_context(policy, include_rule_bodies=include_rule_bodies)
        runtime.audit.log(
            "TOOL_READ",
            tool="get_project_context",
            include_rule_bodies=include_rule_bodies,
            rules=rules_n,
            skills=skills_n,
            duration_ms=_duration_ms(started),
        )
        return output

    @mcp.tool(annotations=ToolAnnotations(title="Read Project Skill", **READ_ONLY_BASE))  # type: ignore[attr-defined]
    def read_project_skill(
        skill_path: Annotated[str, Field(description="Path inside .agents/skills/, .agent/skills/, .agents/rules/, or .agent/rules/.")],
    ) -> str:
        """Read a SKILL.md or supporting file inside .agents/skills/, .agent/skills/, .agents/rules/, or .agent/rules/."""
        started = time.monotonic()
        policy = _get_policy("read_project_skill")
        try:
            target = _resolve_safe_path(project_root, skill_path, allow_missing_leaf=False, policy=policy)
        except SandboxError as exc:
            runtime.audit.log("SANDBOX_DENIED", tool="read_project_skill", reason=str(exc), duration_ms=_duration_ms(started))
            raise

        rel_posix = target.relative_to(project_root).as_posix()
        if not rel_posix.lower().startswith(SKILL_READ_PREFIXES):
            runtime.audit.log(
                "SANDBOX_DENIED",
                tool="read_project_skill",
                path=rel_posix,
                reason="outside_skills_or_rules",
                duration_ms=_duration_ms(started),
            )
            raise SandboxError(
                "skill_path must be inside .agents/skills/, .agent/skills/, .agents/rules/, or .agent/rules/."
            )
        if not target.is_file():
            raise SandboxError("Target skill_path is not a regular file.")

        size = target.stat().st_size
        if size > MAX_READ_BYTES:
            raise SandboxError(f"Skill file exceeds {MAX_READ_BYTES} byte limit ({size} bytes).")
        raw = target.read_bytes()
        if b"\x00" in raw:
            raise SandboxError("Binary files cannot be read.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SandboxError("Skill file is not valid UTF-8 text.") from exc

        runtime.audit.log(
            "TOOL_READ",
            tool="read_project_skill",
            path=rel_posix,
            duration_ms=_duration_ms(started),
        )
        return text

    @mcp.resource(
        "repo://context",
        name="project_context",
        title="Project Context",
        description="Repository GEMINI.md, AGENTS.md, .agents/rules/*.md, and .agents/skills/*/SKILL.md index.",
        mime_type="text/markdown",
    )
    def project_context_resource() -> str:
        started = time.monotonic()
        policy = _get_policy("resource:repo://context")
        output, rules_n, skills_n = _build_project_context(policy, include_rule_bodies=True)
        runtime.audit.log(
            "RESOURCE_READ",
            uri="repo://context",
            rules=rules_n,
            skills=skills_n,
            duration_ms=_duration_ms(started),
        )
        return output

    @mcp.resource(
        "repo://git/status",
        name="git_status",
        title="Git Status",
        description="Current branch and two-layer policy-filtered git working-tree status.",
        mime_type="text/plain",
    )
    def git_status_resource() -> str:
        started = time.monotonic()
        policy = _get_policy("resource:repo://git/status")
        rendered, branch, count = _build_git_status(policy)
        runtime.audit.log(
            "RESOURCE_READ",
            uri="repo://git/status",
            branch=branch,
            count=count,
            duration_ms=_duration_ms(started),
        )
        return rendered

    @mcp.resource(
        "repo://file/{+path}",
        name="project_file",
        title="Project File",
        description="Read a sandboxed UTF-8 text file inside the allowed Git repository (200 KB cap).",
        mime_type="text/plain",
    )
    def project_file_resource(path: str) -> str:
        started = time.monotonic()
        policy = _get_policy("resource:repo://file")
        try:
            target = _resolve_safe_path(project_root, path, allow_missing_leaf=False, policy=policy)
        except SandboxError as exc:
            runtime.audit.log(
                "SANDBOX_DENIED",
                tool="resource:repo://file",
                reason=str(exc),
                duration_ms=_duration_ms(started),
            )
            raise
        if not target.is_file():
            raise SandboxError("Resource path must point to a regular file.")
        size = target.stat().st_size
        if size > MAX_READ_BYTES:
            raise SandboxError(f"Resource file exceeds {MAX_READ_BYTES} byte limit ({size} bytes).")
        raw = target.read_bytes()
        if b"\x00" in raw:
            raise SandboxError("Binary files cannot be read via resource.")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SandboxError("Resource file is not valid UTF-8 text.") from exc
        rel_posix = target.relative_to(project_root).as_posix()
        runtime.audit.log(
            "RESOURCE_READ",
            uri=f"repo://file/{rel_posix}",
            bytes=len(raw),
            duration_ms=_duration_ms(started),
        )
        return text

    @mcp.prompt(
        name="orient_repo",
        title="Orient Repository",
        description="Inspect project rules, git status, and directory layout before proposing edits.",
    )
    def orient_repo_prompt() -> str:
        return (
            "Before editing any files in this repository:\n"
            "1. Read project instructions and rules via `get_project_context` (or `repo://context`).\n"
            "2. Check the current branch and working tree with `git_status` (or `repo://git/status`).\n"
            "3. Inspect relevant directories using `list_project_tree` and `search_codebase`.\n"
            "4. When modifying an existing file, read it first with `read_project_file` to capture its `sha256` digest."
        )

    @mcp.prompt(
        name="review_changes",
        title="Review Uncommitted Changes",
        description="Audit working-tree and staged diffs for bugs, security risks, and missing test coverage.",
    )
    def review_changes_prompt(
        focus: Annotated[str, Field(description="Optional area or concern to emphasize during review.")] = "",
    ) -> str:
        focus_line = f"\nFocus specifically on: {focus.strip()}." if focus.strip() else ""
        return (
            "Review all pending changes in the repository:\n"
            "1. Run `git_status` and `git_diff(include_untracked=True)` (plus `git_diff(staged=True)` if applicable).\n"
            "2. Inspect touched files via `read_project_file` to verify surrounding invariants, error handling, and edge cases.\n"
            "3. Check whether tests cover the new behavior and report findings with exact file paths and line numbers."
            f"{focus_line}"
        )

    _ = request_id_var  # imported for context correlation visibility

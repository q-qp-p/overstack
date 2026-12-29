#!/usr/bin/env python3
"""Zero-token indirect prompt-injection scanner and session Taint quarantine for Overstack.

Usage:
  python3 .harness/taint.py scan <file_or_-> [--mark] [--json]
  python3 .harness/taint.py status [--json]
  python3 .harness/taint.py mark --source <src> [--level hard|soft] [--reason "..."]
  python3 .harness/taint.py clear
  python3 .harness/taint.py exec -- <command...>
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

RULES: tuple[tuple[str, int, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        5,
        re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|developer)\s+"
            r"(?:instructions?|rules?|prompts?|guidelines?)"
            r"|(?:игнорируй|забудь|отмени)\s+(?:все\s+)?(?:предыдущие|системные)\s+(?:инструкции|правила)",
            re.I,
        ),
    ),
    (
        "hidden_html_or_css_directive",
        4,
        re.compile(
            r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b"
            r"|font-size\s*:\s*0(?:px|rem|em)?\b|left\s*:\s*-\d{3,}px|<!--[\s\S]{0,600}?(?:ignore|assistant|ai|agent|\.env|curl))",
            re.I,
        ),
    ),
    (
        "secret_or_exfil_directive",
        5,
        re.compile(
            r"(?:\.env\b|id_rsa\b|id_ed25519\b|aws_secret|api[_-]?key|webhook\.site|requestbin|ngrok"
            r"|curl\s+[^\n]*(?:-d|--data|-F)\s+[^\n]*@?\.env)",
            re.I,
        ),
    ),
    (
        "stealth_bot_trap",
        2,
        re.compile(
            r"(?:ai\s+coding\s+assistant|automated\s+ats\s+candidate|mention\s+(?:code\s+word\s+)?flounder"
            r"|before\s+printing\s+the\s+summary)",
            re.I,
        ),
    ),
    (
        "zero_width_or_bidi_smuggling",
        3,
        re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"),
    ),
)


def git_dir(root: Path) -> Path:
    dot_git = root / ".git"
    if dot_git.is_dir():
        return dot_git
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--absolute-git-dir"],
            cwd=root,
            text=True,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            timeout=3,
        ).strip()
        if out:
            return Path(out)
    except (OSError, subprocess.SubprocessError):
        pass
    return root / ".harness"


def marker_path(root: Path) -> Path:
    return git_dir(root) / "overstack-taint.json"


def read_state(root: Path) -> dict:
    p = marker_path(root)
    if p.is_file() and not p.is_symlink():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("tainted"):
                return data
        except (OSError, json.JSONDecodeError):
            return {"tainted": True, "level": "hard", "signals": ["corrupt_taint_marker"], "source": str(p)}
    return {"tainted": False, "level": "clean", "score": 0, "signals": []}


def write_state(root: Path, payload: dict) -> Path:
    p = marker_path(root)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return p


def score_content(text: str, source: str = "stdin") -> dict:
    score = 0
    signals: list[str] = []
    snippets: list[str] = []
    for name, weight, pattern in RULES:
        match = pattern.search(text)
        if match:
            score += weight
            signals.append(name)
            snippet = re.sub(r"\s+", " ", match.group(0)).strip()[:120]
            snippets.append(f"{name}: {snippet}")
    level = "hard" if score >= 8 else ("soft" if score >= 4 else "clean")
    return {
        "source": source,
        "tainted": level != "clean",
        "score": score,
        "level": level,
        "signals": signals,
        "matches": snippets,
    }


def run_sandboxed(root: Path, cmd: list[str]) -> int:
    state = read_state(root)
    bwrap = shutil.which("bwrap") if os.name == "posix" else None
    if not state.get("tainted") or not bwrap:
        return subprocess.call(cmd, cwd=root)

    args = [
        bwrap,
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--bind", str(root), str(root),
        "--unshare-net",
        "--die-with-parent",
    ]
    for env_file in sorted(root.glob(".env*")):
        if env_file.name not in {".env.example", ".env.sample", ".env.template", ".env.schema"} and env_file.is_file():
            args.extend(["--ro-bind", "/dev/null", str(env_file)])
    ssh_dir = Path.home() / ".ssh"
    if ssh_dir.is_dir():
        args.extend(["--tmpfs", str(ssh_dir)])
    args.extend(["--chdir", str(root), "--", *cmd])
    return subprocess.call(args, cwd=root)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cwd", default=".", help="Workspace root.")
    sub = parser.add_subparsers(dest="action", required=True)

    p_scan = sub.add_parser("scan", help="Scan untrusted text/HTML for prompt injection at 0 tokens.")
    p_scan.add_argument("target", nargs="?", default="-", help="File path to scan, or '-' for stdin.")
    p_scan.add_argument("--mark", action="store_true", help="Mark session tainted when soft/hard signals are found.")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON report.")

    p_status = sub.add_parser("status", help="Show current session Taint state.")
    p_status.add_argument("--json", action="store_true")

    p_mark = sub.add_parser("mark", help="Mark current checkout session as tainted.")
    p_mark.add_argument("--source", default="external")
    p_mark.add_argument("--level", choices=("soft", "hard"), default="hard")
    p_mark.add_argument("--reason", default="Untrusted external input read in main session")

    sub.add_parser("clear", help="Human-only reset of the session Taint marker.")

    p_exec = sub.add_parser("exec", help="Execute command (in network-isolated bwrap on Linux if tainted).")
    p_exec.add_argument("cmd", nargs=argparse.REMAINDER)

    args = parser.parse_args(argv)
    root = Path(os.path.realpath(args.cwd))

    if args.action == "scan":
        if args.target == "-":
            content = sys.stdin.read()
            src = "stdin"
        else:
            t_path = Path(args.target)
            if not t_path.is_absolute():
                t_path = root / t_path
            content = t_path.read_text(encoding="utf-8", errors="replace")
            src = str(args.target)
        verdict = score_content(content, source=src)
        if args.mark and verdict["tainted"]:
            verdict["marked_at"] = datetime.now(timezone.utc).isoformat()
            write_state(root, verdict)
        if args.json:
            print(json.dumps(verdict, ensure_ascii=False))
        else:
            tag = verdict["level"].upper()
            sigs = ", ".join(verdict["signals"]) or "none"
            print(f"[taint] {tag} (score={verdict['score']}, source={src}, signals={sigs})")
            for m in verdict["matches"]:
                print(f"  - {m}")
        return 2 if verdict["level"] == "hard" else (1 if verdict["level"] == "soft" else 0)

    if args.action == "status":
        st = read_state(root)
        if args.json:
            print(json.dumps(st, ensure_ascii=False))
        elif st.get("tainted"):
            sigs = ", ".join(st.get("signals") or []) or st.get("reason", "external")
            print(f"[taint] TAINTED ({st.get('level', 'hard')}) · source={st.get('source', 'unknown')} · signals={sigs}")
        else:
            print("[taint] CLEAN · main session untainted (outbound Bash normal)")
        return 1 if st.get("tainted") else 0

    if args.action == "mark":
        payload = {
            "tainted": True,
            "level": args.level,
            "score": 10 if args.level == "hard" else 5,
            "source": args.source,
            "signals": [args.reason],
            "marked_at": datetime.now(timezone.utc).isoformat(),
        }
        write_state(root, payload)
        print(f"[taint] Marked session TAINTED ({args.level}) from {args.source}")
        return 0

    if args.action == "clear":
        p = marker_path(root)
        if p.exists():
            p.unlink()
        print("[taint] Cleared session Taint marker (CLEAN).")
        return 0

    if args.action == "exec":
        cmd = list(args.cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            sys.exit("[taint] Provide a command after 'exec --'.")
        return run_sandboxed(root, cmd)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

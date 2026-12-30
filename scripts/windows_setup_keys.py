#!/usr/bin/env python3
"""Windows read-only key diagnostic & setup helper for WeChat Readonly MCP (WeChat 4.x).

Supports:
  1. Environment check (`--check`) — detects custom storage directories (`xwechat/config/*.ini` + Registry),
     WeChat 4.x (`Weixin.exe`) vs legacy 3.x (`WeChat.exe`), `OpenProcess(0x0410)` access-denied elevation mismatches,
     and cached key health.
  2. Fast read-only 3-phase live key extraction (~2.5s measured on Windows WeChat 4.2.1.57 / 24 DBs):
     - Phase 1: `Config.Cipher` fast path (`MEM_IMAGE+RO` -> `MEM_PRIVATE+RW`, `+0x88`)
     - Phase 2: Struct offset-drift probe (`+0x40..+0x100`) & broad-region fallback
     - Phase 3: WeChat 4.0.x raw `x'<hex>'` literal & salt-anchored fallback
  3. Offline import of existing `all_keys.json` (`--import-keys`, e.g. from `wcdb-key-tool`).
  4. Multi-account / multi-instance pinning (`--account` / `WECHAT_ACCOUNT`, `--account-dir` / `WECHAT_ACCOUNT_DIR`, `--pid`).

Security guarantees:
  - Strictly read-only: zero DLL injection, zero hooking, zero binary patching, zero message sending.
  - Rejects any state directory overlapping any discovered WeChat account directory or `xwechat_files` root.
  - Never prints raw keys to stdout or stderr (all error messages are sanitized).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = REPO_ROOT / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from crypto_engine import (  # noqa: E402
    SafeArgumentParser,
    _write_keys_file,
    check_windows_environment,
    collect_db_files,
    discover_wechat_account_dir,
    extract_windows_db_keys,
    resolve_account_state_dir,
    sanitize_error_message,
    strip_key_metadata,
    sync_keys_file_to_targets,
    validate_state_dir_outside_wechat,
    verify_enc_key,
)


def _target_state_dirs(
    effective_account: str,
    account_dir: Path,
    extra_state_dir: str = "",
    *,
    effective_account_dir: str = "",
) -> list[Path]:
    if extra_state_dir.strip():
        r = Path(extra_state_dir).expanduser().resolve(strict=False)
        return [
            resolve_account_state_dir(
                r,
                account_dir.name,
                effective_account,
                configured_dir=effective_account_dir,
                account_dir=account_dir,
            )
        ]

    home = Path.home()
    roots = [
        home / ".wechat-readonly-mcp",
        home / ".gemini" / "config" / "plugins" / "wechat-readonly" / "data",
    ]
    dirs: list[Path] = []
    seen: set[str] = set()
    for r in roots:
        target = resolve_account_state_dir(
            r,
            account_dir.name,
            effective_account,
            configured_dir=effective_account_dir,
            account_dir=account_dir,
        )
        key = str(target).lower() if os.name == "nt" else str(target)
        if key not in seen:
            seen.add(key)
            dirs.append(target)
    return dirs


def _sync_keys_to_targets(
    source_keys: Path,
    targets: list[Path],
    account_dir: Path,
    *,
    db_dir: str = "",
) -> None:
    sync_keys_file_to_targets(
        source_keys,
        targets,
        db_dir=db_dir,
        account_dir=account_dir,
        enforce_posix_mode=False,
    )


def _run_cli(args: argparse.Namespace) -> int:
    effective_account = args.account.strip() or os.environ.get("WECHAT_ACCOUNT", "").strip()
    effective_account_dir = args.account_dir.strip() or os.environ.get("WECHAT_ACCOUNT_DIR", "").strip()

    if args.check:
        info = check_windows_environment(
            state_dir=Path(args.state_dir).expanduser().resolve(strict=False) if args.state_dir.strip() else None,
            account=effective_account,
            account_dir=effective_account_dir,
        )
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    acct = discover_wechat_account_dir(
        effective_account_dir,
        account=effective_account,
    )
    if not acct:
        print("[error] Could not locate Windows WeChat 4.x `xwechat_files/<wxid>/db_storage` directory.", file=sys.stderr)
        print("        Run `python scripts/windows_setup_keys.py --check` or pass `--account-dir <path>`.", file=sys.stderr)
        return 1

    acct = acct.resolve(strict=False)
    db_dir = str(acct / "db_storage")
    targets = _target_state_dirs(
        effective_account,
        acct,
        args.state_dir,
        effective_account_dir=effective_account_dir,
    )
    targets = [validate_state_dir_outside_wechat(tdir, acct) for tdir in targets]

    primary_state = targets[0]
    primary_state.mkdir(parents=True, exist_ok=True)
    keys_out = primary_state / "all_keys.json"

    # Mode A: Offline import of existing all_keys.json
    if args.import_keys:
        src = Path(args.import_keys).expanduser()
        if not src.is_file():
            print(f"[error] Keys file not found: {sanitize_error_message(str(src))}", file=sys.stderr)
            return 1
        loaded = strip_key_metadata(json.loads(src.read_text(encoding="utf-8")))
        db_files, _ = collect_db_files(db_dir)
        verified_map: dict[str, str] = {}
        for rel, _fp, _sz, _salt_hex, page1 in db_files:
            info = loaded.get(rel) or loaded.get(rel.replace("/", "\\"))
            if not info:
                continue
            khex = str(info.get("enc_key", "")).strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", khex) and verify_enc_key(
                bytes.fromhex(khex), page1, allow_v3_fallback=False
            ):
                verified_map[rel] = khex
        if not verified_map:
            print("[error] None of the imported keys verified against local WeChat 4.x databases.", file=sys.stderr)
            return 1
        verified_rels: list[str] = []
        _write_keys_file(db_files, verified_map, keys_out, db_dir=db_dir, verified_rels_out=verified_rels)
        _sync_keys_to_targets(keys_out, targets, acct, db_dir=db_dir)
        print(f"[ok] Imported & verified {len(verified_rels)}/{len(db_files)} database keys into {keys_out}.")
        return 0

    # Mode B: Fast live read-only extraction from running Weixin.exe
    print(f"[info] Account directory: {acct}")
    print("[info] Running fast read-only Windows key scan (Config.Cipher -> offset probe -> raw fallback)...")
    res = extract_windows_db_keys(
        db_dir,
        keys_out,
        target_pid=args.pid if args.pid > 0 else None,
        merge_existing=not args.no_merge_existing,
    )
    _sync_keys_to_targets(keys_out, targets, acct, db_dir=db_dir)

    print(
        f"[ok] Unlocked {res['matched']}/{res['total']} databases in {res['elapsed_sec']}s "
        f"(source={res['source']}). Saved to {keys_out}."
    )
    unmatched = res.get("unmatched_dbs") or []
    if unmatched:
        print(
            f"[info] Unmatched dormant/unopened DBs ({len(unmatched)}): {', '.join(unmatched)} "
            "(normal if WeChat has not opened those modules yet)."
        )
    if res.get("access_denied_pids"):
        print(
            f"[warn] OpenProcess was denied for PID(s) {res['access_denied_pids']} "
            "(if another WeChat instance is running as Administrator, relaunch it normally)."
        )
    print(
        f"[ok] Synced keys to {len(targets)} state dir(s): {', '.join(str(d) for d in targets)}. "
        "Restart your MCP client if it was already open."
    )
    return 0


def main() -> int:
    parser = SafeArgumentParser(description="WeChat 4.x Windows Read-Only Key Diagnostic & Setup Helper")
    parser.add_argument("--check", action="store_true", help="Inspect Windows environment, paths, and permissions and exit")
    parser.add_argument("--account", default="", help="Pin setup to a specific WeChat account folder or wxid")
    parser.add_argument("--account-dir", default="", help="Explicit path to xwechat_files/<wxid>")
    parser.add_argument("--state-dir", default="", help="Optional custom state directory (must be outside xwechat_files)")
    parser.add_argument("--pid", type=int, default=0, help="Target a specific running Weixin.exe PID (multi-instance)")
    parser.add_argument("--import-keys", default="", help="Import & verify an existing all_keys.json offline")
    parser.add_argument(
        "--no-merge-existing",
        action="store_true",
        help="Do not carry forward verified keys for unopened/dormant DBs from an existing all_keys.json",
    )
    args = parser.parse_args()
    try:
        return _run_cli(args)
    except Exception as exc:
        print(f"[error] {sanitize_error_message(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

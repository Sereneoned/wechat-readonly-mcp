#!/usr/bin/env python3
"""macOS one-time key setup & offline PBKDF2 derivation helper for WeChat Readonly MCP (WeChat 4.x).

This helper keeps the MCP server itself 100% non-root and non-interactive:
1. Run `python3 scripts/macos_setup_keys.py --check` to inspect WeChat 4.x sandbox & prerequisites.
2. If Hardened Runtime is active (WeChat 4.x default):
       sudo python3 scripts/macos_setup_keys.py --resign
   Then quit & reopen WeChat.
3. Run once to capture passphrase via LLDB (`CCKeyDerivationPBKDF`) or scan 4.0.x memory and derive all DB keys:
       sudo python3 scripts/macos_setup_keys.py
   Secrets are written strictly with `0600` permissions (and owned by your normal user, never left root-only).
   Raw keys and passphrases are NEVER printed to stdout or stderr.
4. Thereafter, the MCP server unlocks new message shards automatically via PBKDF2 without `sudo` or LLDB.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_DEBUG_APP_PATH = "/tmp/WeChat-lldb.app"
RESTRICTED_ADHOC_ENTITLEMENTS = (
    "com.apple.application-identifier",
    "com.apple.developer.team-identifier",
    "com.apple.security.app-sandbox",
    "com.apple.security.application-groups",
    "keychain-access-groups",
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = REPO_ROOT / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

import crypto_engine as ce  # noqa: E402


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
            ce.resolve_account_state_dir(
                r,
                account_dir.name,
                effective_account,
                configured_dir=effective_account_dir,
                account_dir=account_dir,
            )
        ]

    home = ce._effective_user_home()
    roots = [
        home / ".wechat-readonly-mcp",
        home / ".gemini" / "config" / "plugins" / "wechat-readonly" / "data",
    ]
    dirs: list[Path] = []
    seen: set[Path] = set()
    for r in roots:
        target = ce.resolve_account_state_dir(
            r,
            account_dir.name,
            effective_account,
            configured_dir=effective_account_dir,
            account_dir=account_dir,
        )
        if target not in seen:
            seen.add(target)
            dirs.append(target)
    return dirs


def _sync_keys_to_targets(
    primary_keys: Path,
    targets: list[Path],
    *,
    passphrase_src: Path | None = None,
    account_dir: Path | None = None,
    db_dir: str = "",
) -> None:
    ce.sync_keys_file_to_targets(
        primary_keys,
        targets,
        db_dir=db_dir,
        account_dir=account_dir,
        passphrase_src=passphrase_src,
        passphrase_filename="macos_passphrase.json",
        enforce_posix_mode=True,
    )


def _cmd_check(app_path: str, state_dir: Path | None, account: str, account_dir: str) -> int:
    info = ce.check_macos_environment(
        app_path=app_path,
        state_dir=state_dir,
        account=account,
        account_dir=account_dir,
    )
    print("=== WeChat Readonly MCP — macOS Environment Check ===")
    print(f"Platform / Arch       : {info['platform']} ({info['arch']})")
    print(f"WeChat.app present    : {'YES' if info['wechat_app_exists'] else 'NO'} ({app_path})")
    print(f"WeChat running        : {'YES' if info['wechat_running'] else 'NO'} (PIDs: {info['wechat_pids']})")
    print(f"WeChat 4.x account    : {info['account_dir'] or 'NOT FOUND (ensure WeChat 4.x is logged in & Terminal has Full Disk Access)'}")
    print(f"State directory       : {info['state_dir'] or '(none)'}")
    print(f"LLDB available        : {'YES' if info['lldb_available'] else 'NO (install via: xcode-select --install)'}")
    if info["codesign_note"]:
        print(f"Code signature        : {info['codesign_note']}")
    print(f"Cached passphrase     : {'YES (non-root PBKDF2 ready)' if info['passphrase_cached'] else 'NO'}")
    keys_file = (Path(info["state_dir"]) / "all_keys.json") if info["state_dir"] else None
    print(f"Cached all_keys.json  : {'YES' if (keys_file and keys_file.is_file()) else 'NO'} ({keys_file or 'N/A'})")
    return 0


def _extract_adhoc_entitlements(app_path: str) -> dict:
    """Export original entitlements from WeChat.app and sanitize them for ad-hoc LLDB signing."""
    proc = subprocess.run(
        ["codesign", "-d", "--entitlements", "-", "--xml", app_path],
        capture_output=True,
        check=False,
    )
    entitlements: dict = {}
    raw = proc.stdout or b""
    plist_start = raw.find(b"<?xml")
    if plist_start != -1:
        try:
            parsed = plistlib.loads(raw[plist_start:])
            if isinstance(parsed, dict):
                entitlements = parsed
        except Exception:
            entitlements = {}

    for key in RESTRICTED_ADHOC_ENTITLEMENTS:
        entitlements.pop(key, None)
    entitlements["com.apple.security.get-task-allow"] = True
    return entitlements


def _cmd_cleanup_debug_app(debug_app_path: str) -> int:
    target = Path(debug_app_path).expanduser().resolve(strict=False)
    if target == Path(ce.MACOS_DEFAULT_APP_PATH).resolve(strict=False):
        print("ERROR: Refusing to delete /Applications/WeChat.app.", file=sys.stderr)
        return 1
    if not target.exists():
        print(f"Debug copy not present: {target}")
        return 0
    shutil.rmtree(target)
    print(f"Removed temporary debug copy: {target}")
    return 0


def _cmd_resign(app_path: str, debug_app_path: str = DEFAULT_DEBUG_APP_PATH, in_place: bool = False) -> int:
    if sys.platform != "darwin":
        print("ERROR: --resign can only be executed on macOS.", file=sys.stderr)
        return 1
    src = Path(app_path).expanduser().resolve(strict=False)
    if not src.exists():
        print(f"ERROR: WeChat app not found at {ce.sanitize_error_message(str(src))}", file=sys.stderr)
        return 1

    if in_place:
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            print("ERROR: --in-place requires sudo.", file=sys.stderr)
            return 1
        target = src
    else:
        target = Path(debug_app_path).expanduser().resolve(strict=False)
        if target == src:
            print("ERROR: --debug-app-path must differ from --app-path (use --in-place to override).", file=sys.stderr)
            return 1
        if target.exists():
            shutil.rmtree(target)
        print(f"Copying {src} -> {target} (original WeChat.app will NOT be modified)...")
        subprocess.run(["ditto", str(src), str(target)], check=True)

    entitlements = _extract_adhoc_entitlements(str(src))
    subprocess.run(["xattr", "-cr", str(target)], check=False)

    with tempfile.NamedTemporaryFile(suffix=".plist", prefix="wxro_ent_", delete=False) as tf:
        plist_path = Path(tf.name)
        plistlib.dump(entitlements, tf)

    try:
        cmd = [
            "codesign",
            "--force",
            "--sign",
            "-",
            "--entitlements",
            str(plist_path),
            str(target),
        ]
        print(f"Running: {' '.join(cmd)}")
        subprocess.run(cmd, check=True)
    finally:
        try:
            plist_path.unlink()
        except OSError:
            pass

    if in_place:
        print("\nIn-place ad-hoc re-sign complete! Quit (Cmd+Q) and reopen WeChat, then run:")
        print("  sudo python3 scripts/macos_setup_keys.py")
    else:
        print(f"\nSafe debug copy ready at: {target}")
        print("Original /Applications/WeChat.app was NOT modified.")
        print("\nNext steps:")
        print("  1. Quit official WeChat completely (Cmd+Q).")
        print("  2. Launch the temporary debug copy directly in Terminal 1:")
        print(f"       '{target}/Contents/MacOS/WeChat'")
        print("     (Run the binary directly instead of `open` so LaunchServices does not collide with /Applications/WeChat.app.)")
        print("  3. In Terminal 2, run one-time key capture:")
        print("       sudo python3 scripts/macos_setup_keys.py")
        print("  4. After capture succeeds, quit the debug copy, remove it with:")
        print("       python3 scripts/macos_setup_keys.py --cleanup-debug-app")
        print("     and reopen official /Applications/WeChat.app for daily use.")
    return 0


def _run_cli(args: argparse.Namespace) -> int:
    effective_account = args.account.strip() or os.environ.get("WECHAT_ACCOUNT", "").strip()
    effective_account_dir = args.account_dir.strip() or os.environ.get("WECHAT_ACCOUNT_DIR", "").strip()
    extra_state = Path(args.state_dir).expanduser().resolve(strict=False) if args.state_dir.strip() else None

    if args.check:
        return _cmd_check(args.app_path, extra_state, effective_account, effective_account_dir)
    if args.cleanup_debug_app:
        return _cmd_cleanup_debug_app(args.debug_app_path)
    if args.resign:
        return _cmd_resign(args.app_path, debug_app_path=args.debug_app_path, in_place=args.in_place)

    acct = ce.discover_wechat_account_dir(effective_account_dir, account=effective_account)
    if not acct:
        print(
            "ERROR: Could not locate macOS WeChat 4.x xwechat_files account directory.\n"
            "  1. Make sure WeChat 4.x is installed and logged in.\n"
            "  2. Grant your Terminal app Full Disk Access if macOS blocks ~/Library/Containers/com.tencent.xinWeChat.\n"
            "  3. Or pass --account-dir explicitly.",
            file=sys.stderr,
        )
        return 1

    acct = acct.resolve(strict=False)
    db_dir = str(acct / "db_storage")
    targets = _target_state_dirs(
        effective_account,
        acct,
        args.state_dir,
        effective_account_dir=effective_account_dir,
    )
    targets = [ce.validate_state_dir_outside_wechat(tdir, acct) for tdir in targets]
    state_dir = targets[0]
    state_dir.mkdir(parents=True, exist_ok=True)
    ce._fix_posix_ownership_and_mode(state_dir, 0o700)
    keys_path = state_dir / "all_keys.json"

    # Optional offline import of an existing all_keys.json
    if args.import_keys:
        src = Path(args.import_keys).expanduser().resolve(strict=False)
        if not src.is_file():
            print(f"ERROR: File not found: {ce.sanitize_error_message(str(src))}", file=sys.stderr)
            return 1
        raw_keys = ce.strip_key_metadata(json.loads(src.read_text(encoding="utf-8")))
        db_files, _ = ce.collect_db_files(db_dir)
        verified_map: dict[str, str] = {}
        for rel, _fp, _sz, _salt_hex, page1 in db_files:
            info = ce.normalize_key_lookup(raw_keys, rel)
            if not info:
                continue
            khex = str(info.get("enc_key", "")).strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", khex) and ce.verify_enc_key(
                bytes.fromhex(khex), page1, allow_v3_fallback=False
            ):
                verified_map[rel] = khex
        if not verified_map:
            print("ERROR: None of the imported keys verified against local WeChat 4.x databases.", file=sys.stderr)
            return 1
        verified_rels: list[str] = []
        ce._write_keys_file(db_files, verified_map, keys_path, db_dir=db_dir, verified_rels_out=verified_rels)
        _sync_keys_to_targets(keys_path, targets, account_dir=acct, db_dir=db_dir)
        print(f"Imported & verified {len(verified_rels)}/{len(db_files)} databases into {keys_path} (mode 0600).")
        return 0

    passphrase_hex = ""
    if args.import_passphrase_file:
        pf = Path(args.import_passphrase_file).expanduser().resolve(strict=False)
        if not pf.is_file():
            print(f"ERROR: Passphrase file not found: {ce.sanitize_error_message(str(pf))}", file=sys.stderr)
            return 1
        data = json.loads(pf.read_text(encoding="utf-8"))
        passphrase_hex = str(data.get("passphrase") or "").strip().lower()

    if sys.platform != "darwin" and not passphrase_hex:
        print("ERROR: Live macOS extraction requires macOS (or pass --import-passphrase-file / --import-keys).", file=sys.stderr)
        return 1

    if not passphrase_hex and ce.load_macos_passphrase(state_dir) is None:
        print("============================================================")
        print("  WeChat Readonly MCP — macOS Key Setup")
        print("============================================================")
        print("If your WeChat is 4.1.10+ and LLDB capture starts:")
        print("  1. Keep this Terminal window open.")
        print("  2. In WeChat Settings -> Sign Out (account logout, keep WeChat open).")
        print("  3. Sign back in via QR code / phone confirmation.")
        print(f"  4. Waiting up to {args.timeout}s for CCKeyDerivationPBKDF hit...")
        print("  (Raw passphrase/keys are NEVER printed and are stored chmod 0600.)\n")

    res = ce.extract_macos_db_keys(
        db_dir,
        keys_path,
        allow_interactive_lldb=True,
        timeout=args.timeout,
        passphrase_hex=passphrase_hex,
    )

    ph_path = state_dir / "macos_passphrase.json"
    _sync_keys_to_targets(
        keys_path,
        targets,
        passphrase_src=ph_path if ph_path.is_file() else None,
        account_dir=acct,
        db_dir=db_dir,
    )
    print(
        f"\nSUCCESS: Unlocked {res['matched']}/{res['total']} databases "
        f"(source={res['source']}, elapsed={res['elapsed_sec']}s)."
    )
    print(f"Saved securely (0600) to: {keys_path}")
    print("You can now run WeChat Readonly MCP normally WITHOUT sudo!")
    return 0


def main() -> int:
    parser = ce.SafeArgumentParser(
        description="macOS key setup & offline PBKDF2 derivation helper for WeChat Readonly MCP"
    )
    parser.add_argument("--check", action="store_true", help="Inspect macOS WeChat 4.x prerequisites without making changes")
    parser.add_argument("--resign", action="store_true", help="Create a safe ad-hoc re-signed copy of WeChat.app with preserved entitlements + get-task-allow")
    parser.add_argument("--debug-app-path", default=DEFAULT_DEBUG_APP_PATH, help=f"Path for temporary re-signed WeChat copy (default: {DEFAULT_DEBUG_APP_PATH})")
    parser.add_argument("--in-place", action="store_true", help="Modify --app-path directly instead of creating a temporary copy (not recommended)")
    parser.add_argument("--cleanup-debug-app", action="store_true", help="Remove the temporary re-signed WeChat copy created by --resign")
    parser.add_argument("--app-path", default=ce.MACOS_DEFAULT_APP_PATH, help="Path to WeChat.app (default: /Applications/WeChat.app)")
    parser.add_argument("--account", default="", help="Pin setup to a specific WeChat account folder or wxid")
    parser.add_argument("--account-dir", default="", help="Override WeChat 4.x account folder (<wxid> or db_storage)")
    parser.add_argument("--state-dir", default="", help="Optional custom state directory (must be outside xwechat_files)")
    parser.add_argument("--timeout", type=int, default=180, help="LLDB breakpoint capture timeout in seconds (default: 180)")
    parser.add_argument("--import-keys", default="", help="Import an existing all_keys.json (e.g. from wcdb-key-tool) and verify against local DBs")
    parser.add_argument("--import-passphrase-file", default="", help="Import a JSON file containing {\"passphrase\": \"<64hex>\"} and derive keys offline")
    args = parser.parse_args()
    try:
        return _run_cli(args)
    except Exception as exc:
        print(f"ERROR: {ce.sanitize_error_message(str(exc))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Read-only SQLCipher 4 DB cache, Windows/macOS/Linux key extraction & PBKDF2 derivation, and .dat image decoder for WeChat 4.x."""

from __future__ import annotations

import argparse
import csv
import ctypes
import ctypes.util
import errno
import hashlib
import hmac as hmac_mod
import json
import os
import platform
import re
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from Crypto.Cipher import AES

if os.name == "nt":
    import ctypes.wintypes as wt
else:
    wt = None  # type: ignore[assignment]

PAGE_SZ = 4096
KEY_SZ = 32
SALT_SZ = 16
RESERVE_SZ = 80  # IV(16) + HMAC-SHA512(64)
SQLITE_HDR = b"SQLite format 3\x00"
WAL_HEADER_SZ = 32
WAL_FRAME_HEADER_SZ = 24

# Windows 4.1+/4.2+ Config.Cipher scanner constants
WINDOWS_CONFIG_CIPHER_NAME = b"com.Tencent.WCDB.Config.Cipher"
WINDOWS_CONFIG_XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
WINDOWS_MAX_USER_ADDRESS = 0x0000_8000_0000_0000
WINDOWS_CONFIG_BLOB_MAX = 1024
WINDOWS_CONFIG_LITERAL_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")

V1_MAGIC = b"\x07\x08V1\x08\x07"
V2_MAGIC = b"\x07\x08V2\x08\x07"
V1_AES_KEY = b"cfcd208495d565ef"
WXGF_MAGIC = b"wxgf"
IMAGE_MAGICS = (
    (b"\xff\xd8\xff\xe0", ".jpg"),
    (b"\xff\xd8\xff\xe1", ".jpg"),
    (b"\xff\xd8\xff\xdb", ".jpg"),
    (b"\xff\xd8\xff\xee", ".jpg"),
    (b"\xff\xd8\xff\xfe", ".jpg"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"GIF87a", ".gif"),
    (b"GIF89a", ".gif"),
    (b"RIFF", ".webp"),
    (WXGF_MAGIC, ".wxgf"),
)


def default_state_dir() -> Path:
    return Path.home() / ".wechat-readonly-mcp"


def safe_account_slug(name: str) -> str:
    slug = re.sub(r"[^0-9A-Za-z._-]+", "_", (name or "").strip()).strip("._-")
    return slug or "default"


def _is_reparse_or_symlink(path: Path) -> bool:
    """Return True if `path` itself is a symlink or Windows reparse point; fail closed on unexpected stat errors."""
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        raise ValueError(
            f"Cannot verify private directory attributes for `{sanitize_error_message(path.name)}`: "
            f"{sanitize_error_message(str(exc))}"
        ) from None
    if path.is_symlink():
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if os.name == "nt" and (attrs & 0x0400):  # FILE_ATTRIBUTE_REPARSE_POINT
        return True
    return False


def assert_non_redirected_subdir(parent: Path, *rel_parts: str) -> Path:
    """Ensure `parent / rel_parts` resolves canonically to the exact expected child without symlink/junction redirection."""
    canon_parent = _canonical_path_for_compare(parent)
    cur = parent.expanduser().resolve(strict=False)
    expected = canon_parent
    for part in rel_parts:
        cur = cur / part
        expected = expected / (os.path.normcase(part) if os.name == "nt" else part)
        if _is_reparse_or_symlink(cur):
            raise ValueError(
                f"Refusing redirected symlink/junction private directory: {sanitize_error_message(part)}"
            )
        actual = _canonical_path_for_compare(cur)
        if actual != expected:
            raise ValueError(
                f"Refusing redirected private directory outside expected path: {sanitize_error_message(part)}"
            )
    return cur


def resolve_account_state_dir(
    base_state_dir: Path,
    account_folder_name: str,
    pinned_account: str = "",
    *,
    configured_dir: str = "",
    account_dir: Path | None = None,
) -> Path:
    """Resolve collision-free, non-redirected private state directory for default vs pinned/explicit-dir mode."""
    base_resolved = base_state_dir.expanduser().resolve(strict=False)
    isolate = bool((pinned_account or "").strip() or (configured_dir or "").strip())
    if not isolate:
        return base_resolved
    if account_dir is not None:
        canon = _canonical_path_for_compare(account_dir)
        folder_name = canon.name or account_folder_name
        identity_key = str(canon)
    else:
        folder_name = (account_folder_name or "").strip()
        identity_key = folder_name.lower() if os.name == "nt" else folder_name
    if not folder_name:
        raise ValueError("Cannot isolate account state directory with empty account folder name.")
    short_hash = hashlib.sha256(identity_key.encode("utf-8")).hexdigest()[:10]
    slug_dir = f"{short_hash}_{safe_account_slug(folder_name)}"
    return assert_non_redirected_subdir(base_resolved, "accounts", slug_dir)


def _canonical_path_for_compare(path: Path) -> Path:
    """Resolve symlinks/junctions canonically for boundary comparisons even if leaf does not exist yet."""
    expanded = path.expanduser()
    try:
        real = os.path.realpath(str(expanded))
        return Path(os.path.normcase(real)) if os.name == "nt" else Path(real)
    except OSError:
        resolved = expanded.resolve(strict=False)
        return Path(os.path.normcase(str(resolved))) if os.name == "nt" else resolved


def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)


def validate_state_dir_outside_wechat(state_dir: Path, account_dir: Path) -> Path:
    """Reject any private state directory that overlaps confirmed WeChat account dirs or xwechat_files roots."""
    canon_state = _canonical_path_for_compare(state_dir)
    canon_acct = _canonical_path_for_compare(account_dir)
    if _paths_overlap(canon_state, canon_acct):
        raise ValueError(
            "State directory must not overlap WeChat's account directory (strict read-only & key-isolation boundary)."
        )
    if any(part.lower() == "xwechat_files" for part in canon_state.parts):
        raise ValueError(
            "State directory must not be placed inside any `xwechat_files` directory."
        )
    protected_roots: list[Path] = []
    if canon_acct.parent.name.lower() == "xwechat_files":
        protected_roots.append(canon_acct.parent)
    # Protect every actually discovered WeChat account directory and its `xwechat_files` container
    # (never blindly protect broad parent search roots like ~/Documents or virtual user home).
    for item in discover_all_wechat_account_dirs():
        adir = item.get("account_dir")
        if not adir:
            continue
        c_adir = _canonical_path_for_compare(Path(adir))
        protected_roots.append(c_adir)
        if c_adir.parent.name.lower() == "xwechat_files":
            protected_roots.append(c_adir.parent)
    for root in _candidate_xwechat_roots():
        try:
            c_root = _canonical_path_for_compare(root)
            if c_root.name.lower() == "xwechat_files" and root.is_dir():
                protected_roots.append(c_root)
        except OSError:
            continue

    for prot in protected_roots:
        if _paths_overlap(canon_state, prot):
            raise ValueError(
                "State directory must not overlap any WeChat data root or account directory."
            )
    return state_dir.expanduser().resolve(strict=False)


_REDACT_SQLCIPHER_LIT_RE = re.compile(r"""[xX]\\*['"][0-9a-fA-F]{16,}\\*['"]""")
_REDACT_ESC_DQUOTED_SECRET_RE = re.compile(
    r"""((?:\\*["']?)(?:enc_key|passphrase|v2_aes_key)(?:\\*["']?)\s*[:=]\s*\\+")((?:[^"\\]|\\(?!").)*)(\\+")""",
    re.IGNORECASE,
)
_REDACT_ESC_SQUOTED_SECRET_RE = re.compile(
    r"""((?:\\*["']?)(?:enc_key|passphrase|v2_aes_key)(?:\\*["']?)\s*[:=]\s*\\+')((?:[^'\\]|\\(?!').)*)(\\+')""",
    re.IGNORECASE,
)
_REDACT_DQUOTED_SECRET_RE = re.compile(
    r"""((?:["']?)(?:enc_key|passphrase|v2_aes_key)(?:["']?)\s*[:=]\s*")((?:[^"\\]|\\.)*)(")""",
    re.IGNORECASE,
)
_REDACT_SQUOTED_SECRET_RE = re.compile(
    r"""((?:["']?)(?:enc_key|passphrase|v2_aes_key)(?:["']?)\s*[:=]\s*')((?:[^'\\]|\\.)*)(')""",
    re.IGNORECASE,
)
_REDACT_KV_SECRET_RE = re.compile(
    r"""\b(enc_key|passphrase|v2_aes_key)\s*[:=]\s*([^\s,;'"}\]]+)""",
    re.IGNORECASE,
)
_REDACT_HEX_SECRET_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])")


def sanitize_error_message(message: str, *, max_len: int = 1200) -> str:
    """Redact any potential hex keys, SQLCipher literals (0..N escape layers), passphrases, or sensitive payloads."""
    text = str(message or "")
    # Redact SQLCipher x'<hex>' (including single/multi-layer escaped x\\'<hex>\\') FIRST
    text = _REDACT_SQLCIPHER_LIT_RE.sub("x'[REDACTED]'", text)
    text = _REDACT_ESC_DQUOTED_SECRET_RE.sub(r"\1[REDACTED]\3", text)
    text = _REDACT_ESC_SQUOTED_SECRET_RE.sub(r"\1[REDACTED]\3", text)
    text = _REDACT_DQUOTED_SECRET_RE.sub(r"\1[REDACTED]\3", text)
    text = _REDACT_SQUOTED_SECRET_RE.sub(r"\1[REDACTED]\3", text)
    text = _REDACT_KV_SECRET_RE.sub(r"\1=[REDACTED]", text)
    text = _REDACT_HEX_SECRET_RE.sub("[REDACTED_HEX]", text)
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


class SafeArgumentParser(argparse.ArgumentParser):
    """ArgumentParser using a pure constant error template — zero bytes of raw user input are ever echoed."""

    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        sys.stderr.write(
            f"{self.prog}: error: invalid command-line arguments (run with --help to see supported options)\n"
        )
        raise SystemExit(2)


def _effective_user_home() -> Path:
    """Resolve invoking user's home directory even when executed under `sudo` on macOS/Linux."""
    sudo_user = os.environ.get("SUDO_USER", "").strip()
    if os.name != "nt" and sudo_user and sudo_user != "root":
        try:
            import pwd

            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except Exception:
            pass
    return Path.home()


def _fix_posix_ownership_and_mode(path: Path, mode: int = 0o600) -> None:
    """Set strict file permissions on POSIX and restore ownership when invoked via `sudo`."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass
    sudo_uid = os.environ.get("SUDO_UID", "").strip()
    sudo_gid = os.environ.get("SUDO_GID", "").strip()
    if sudo_uid.isdigit() and sudo_gid.isdigit():
        try:
            os.chown(path, int(sudo_uid), int(sudo_gid))
        except OSError:
            pass


def strip_key_metadata(keys: dict[str, Any]) -> dict[str, Any]:
    """Filter metadata entries (e.g. `_db_dir` from wcdb-key-tool) from a keys JSON dict."""
    return {
        k: v
        for k, v in (keys or {}).items()
        if isinstance(k, str) and not k.startswith("_") and isinstance(v, dict) and v.get("enc_key")
    }


def _linux_xdg_documents_dir(home: Path) -> Path | None:
    """Resolve XDG_DOCUMENTS_DIR on Linux (handles localized directories such as `~/文档`)."""
    env_docs = os.environ.get("XDG_DOCUMENTS_DIR", "").strip()
    if env_docs:
        expanded = env_docs.replace("$HOME", str(home)).replace("${HOME}", str(home))
        return Path(expanded).expanduser()
    cfg = home / ".config" / "user-dirs.dirs"
    if cfg.is_file():
        try:
            for raw_line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#") or not line.startswith("XDG_DOCUMENTS_DIR="):
                    continue
                val = line.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    val = val.replace("$HOME", str(home)).replace("${HOME}", str(home))
                    return Path(val).expanduser()
        except OSError:
            pass
    return None


def _parse_windows_config_ini_bytes(raw: bytes) -> str:
    """Decode a WeChat 4.x `%APPDATA%/Tencent/xwechat/config/*.ini` path payload safely."""
    if not raw:
        return ""
    text = ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")) or (len(raw) >= 4 and raw[1::2].count(0) > len(raw) // 4):
        try:
            text = raw.decode("utf-16", errors="ignore")
        except Exception:
            text = ""
    if not text:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            try:
                text = raw.decode("gb18030", errors="ignore")
            except Exception:
                text = raw.decode("latin-1", errors="ignore")
    cleaned = text.replace("\x00", "").strip().strip('"').strip("'")
    if not cleaned or cleaned.lower().startswith("mydocument:"):
        return ""
    # Only accept plausible absolute Windows drive or UNC paths
    if re.match(r"^[A-Za-z]:[\\/]", cleaned) or cleaned.startswith("\\\\"):
        return cleaned
    return ""


def _windows_xwechat_roots_from_config(
    *,
    appdata_dir: Path | None = None,
    read_registry: bool = True,
) -> list[Path]:
    """Discover custom Windows WeChat 4.x storage roots from xwechat/config/*.ini, Registry, and env."""
    roots: list[Path] = []

    def _add_path_candidates(raw_path: str) -> None:
        cleaned = (raw_path or "").strip().strip('"').strip("'")
        if not cleaned or cleaned.lower().startswith("mydocument:"):
            return
        p = Path(cleaned)
        if p.name.lower() == "xwechat_files":
            roots.append(p)
        else:
            roots.append(p / "xwechat_files")
            roots.append(p)

    env_root = os.environ.get("WECHAT_XWECHAT_ROOT", "").strip()
    if env_root:
        _add_path_candidates(env_root)

    # 1. WeChat 4.x `%APPDATA%\Tencent\xwechat\config\*.ini`
    cfg_bases: list[Path] = []
    if appdata_dir is not None:
        cfg_bases.append(appdata_dir / "Tencent" / "xwechat" / "config")
    else:
        appdata_env = os.environ.get("APPDATA", "").strip()
        if appdata_env:
            cfg_bases.append(Path(appdata_env) / "Tencent" / "xwechat" / "config")
        cfg_bases.append(Path.home() / "AppData" / "Roaming" / "Tencent" / "xwechat" / "config")

    for cfg_dir in cfg_bases:
        if not cfg_dir.is_dir():
            continue
        try:
            ini_files = sorted(cfg_dir.glob("*.ini"))
        except OSError:
            continue
        for ini_path in ini_files:
            try:
                if ini_path.stat().st_size > 16 * 1024:
                    continue
                parsed = _parse_windows_config_ini_bytes(ini_path.read_bytes())
                if parsed:
                    _add_path_candidates(parsed)
            except OSError:
                continue

    # 2. Windows Registry (`HKCU\Software\Tencent\Weixin` / `WeChat` -> `FileSavePath`)
    if read_registry and os.name == "nt":
        try:
            import winreg

            for subkey in (r"Software\Tencent\Weixin", r"Software\Tencent\WeChat"):
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey) as key:
                        for val_name in ("FileSavePath", "DataPath"):
                            try:
                                val, _ = winreg.QueryValueEx(key, val_name)
                                if isinstance(val, str) and val.strip():
                                    _add_path_candidates(val)
                            except OSError:
                                continue
                except OSError:
                    continue
        except Exception:
            pass

    return roots


def _candidate_xwechat_roots() -> list[Path]:
    """Return platform-ordered candidate roots that contain WeChat 4.x `<wxid>/db_storage` folders."""
    home = _effective_user_home()
    candidates_root: list[Path] = []
    if sys.platform == "darwin":
        candidates_root.extend(
            [
                home / "Library" / "Containers" / "com.tencent.xinWeChat" / "Data" / "Documents" / "xwechat_files",
                home
                / "Library"
                / "Containers"
                / "com.tencent.xinWeChat"
                / "Data"
                / "Library"
                / "Application Support"
                / "com.tencent.xinWeChat"
                / "xwechat_files",
                home / "Documents" / "xwechat_files",
            ]
        )
    elif sys.platform.startswith("linux"):
        xdg_docs = _linux_xdg_documents_dir(home)
        if xdg_docs is not None:
            candidates_root.append(xdg_docs / "xwechat_files")
        candidates_root.extend(
            [
                home / "Documents" / "xwechat_files",
                home / "文档" / "xwechat_files",
                home / "xwechat_files",
                home / ".local" / "share" / "xwechat_files",
                # Flatpak com.tencent.WeChat
                home / ".var" / "app" / "com.tencent.WeChat" / "xwechat_files",
                home / ".var" / "app" / "com.tencent.WeChat" / "Documents" / "xwechat_files",
                home / ".var" / "app" / "com.tencent.WeChat" / "文档" / "xwechat_files",
                home / ".var" / "app" / "com.tencent.WeChat" / "data" / "xwechat_files",
                # Snap wechat
                home / "snap" / "wechat" / "current" / "Documents" / "xwechat_files",
                home / "snap" / "wechat" / "common" / "xwechat_files",
            ]
        )
    else:
        # Custom Windows storage paths from xwechat/config/*.ini, Registry, and env first
        candidates_root.extend(_windows_xwechat_roots_from_config())
        candidates_root.append(home / "Documents" / "xwechat_files")
        # Also check Windows shell MyDocuments if redirected (e.g., OneDrive)
        if os.name == "nt":
            try:
                buf = ctypes.create_unicode_buffer(260)
                ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf)
                if buf.value:
                    sh_docs = Path(buf.value) / "xwechat_files"
                    candidates_root.append(sh_docs)
            except Exception:
                pass

    deduped: list[Path] = []
    seen: set[str] = set()
    for r in candidates_root:
        key = str(r).lower() if os.name == "nt" else str(r)
        if key not in seen:
            seen.add(key)
            deduped.append(r)
    return deduped


def infer_account_username(account_dir_name: str) -> str:
    """Strip trailing WeChat 4.x random hex suffix (e.g. `wxid_abc_1234` -> `wxid_abc`)."""
    m = re.fullmatch(r"(.+)_([0-9a-fA-F]{4,})", account_dir_name or "")
    return m.group(1) if m else (account_dir_name or "")


_FORBIDDEN_ACCOUNT_DIR_NAMES = {
    "xwechat_files",
    "all_users",
    "backup",
    "applet",
    "wxid_anonymous",
}


def is_valid_wechat_account_dir(candidate: Path) -> bool:
    """Return True iff `candidate` is a single WeChat 4.x account directory (never a container root)."""
    try:
        resolved = candidate.expanduser().resolve(strict=False)
        if not resolved.is_dir() or not resolved.name:
            return False
        if resolved.name.lower() in _FORBIDDEN_ACCOUNT_DIR_NAMES:
            return False
        if not (resolved / "db_storage").is_dir():
            return False
        for child in resolved.iterdir():
            if child.is_dir() and child.name.lower() != "db_storage" and (child / "db_storage").is_dir():
                return False
        return True
    except OSError:
        return False


def discover_all_wechat_account_dirs() -> list[dict[str, Any]]:
    """Discover all local WeChat 4.x account folders sorted by most recent activity descending."""
    found: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for root in _candidate_xwechat_roots():
        if not root.is_dir():
            continue
        try:
            children = list(root.iterdir())
        except OSError:
            continue
        for child in children:
            if not is_valid_wechat_account_dir(child):
                continue
            resolved_child = child.expanduser().resolve(strict=False)
            db_storage = resolved_child / "db_storage"
            resolved_key = str(_canonical_path_for_compare(resolved_child))
            if resolved_key in seen_paths:
                continue
            seen_paths.add(resolved_key)
            try:
                mtime = (db_storage / "session" / "session.db").stat().st_mtime
            except OSError:
                try:
                    mtime = db_storage.stat().st_mtime
                except OSError:
                    mtime = 0.0
            db_count = 0
            try:
                for _r, _ds, fs in os.walk(db_storage):
                    db_count += sum(
                        1 for f in fs if f.endswith(".db") and not f.endswith("-wal") and not f.endswith("-shm")
                    )
            except OSError:
                pass
            found.append(
                {
                    "account_id": resolved_child.name,
                    "username": infer_account_username(resolved_child.name),
                    "account_dir": str(resolved_child),
                    "db_count": db_count,
                    "last_active": datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M:%S") if mtime > 0 else "",
                    "mtime": mtime,
                }
            )
    found.sort(key=lambda item: item["mtime"], reverse=True)
    return found


def discover_wechat_account_dir(configured_dir: str = "", account: str = "") -> Path | None:
    """Auto-discover the active or explicitly selected WeChat 4.x account folder on Windows, macOS, or Linux."""
    acct_filter = (account or "").strip()
    if (configured_dir or "").strip():
        p = Path(configured_dir).expanduser().resolve(strict=False)
        resolved_acct: Path | None = None
        if (p / "db_storage").is_dir():
            resolved_acct = p.resolve(strict=False)
        elif p.name.lower() == "db_storage" and p.is_dir():
            resolved_acct = p.parent.resolve(strict=False)
        if resolved_acct is None or not is_valid_wechat_account_dir(resolved_acct):
            raise ValueError(
                "Configured WeChat account directory is invalid or missing `db_storage`: "
                f"{sanitize_error_message(str(p))}"
            )
        if acct_filter:
            al = acct_filter.lower()
            folder_l = resolved_acct.name.lower()
            uname_l = infer_account_username(resolved_acct.name).lower()
            if al != folder_l and al != uname_l:
                raise ValueError(
                    f"Conflicting account configuration: account '{sanitize_error_message(acct_filter)}' "
                    f"does not exactly match account_dir '{resolved_acct.name}'."
                )
        return resolved_acct

    accounts = discover_all_wechat_account_dirs()
    if not accounts:
        return None

    if acct_filter:
        al = acct_filter.lower()
        # Priority 1: exact match on folder name or stripped username
        for item in accounts:
            if item["account_id"].lower() == al or item["username"].lower() == al:
                cand = Path(item["account_dir"]).resolve(strict=False)
                if is_valid_wechat_account_dir(cand):
                    return cand
        # Priority 2: substring match (most recently active first)
        for item in accounts:
            if al in item["account_id"].lower() or al in item["username"].lower():
                cand = Path(item["account_dir"]).resolve(strict=False)
                if is_valid_wechat_account_dir(cand):
                    return cand
        return None

    cand = Path(accounts[0]["account_dir"]).resolve(strict=False)
    return cand if is_valid_wechat_account_dir(cand) else None


def verify_enc_key(enc_key: bytes, db_page1: bytes, *, allow_v3_fallback: bool = True) -> bool:
    """Verify SQLCipher 4 (HMAC-SHA512, 2 iters) or optionally 3.9+ (HMAC-SHA1, 64000 iters) page 1 MAC."""
    if len(enc_key) != KEY_SZ or len(db_page1) < PAGE_SZ:
        return False
    salt = db_page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    # SQLCipher 4 (HMAC-SHA512, WeChat 4.x — ~0.05 ms)
    try:
        mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
        hmac_data = db_page1[SALT_SZ: PAGE_SZ - RESERVE_SZ + 16]
        stored_hmac = db_page1[PAGE_SZ - 64: PAGE_SZ]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
        hm.update(struct.pack("<I", 1))
        if hm.digest() == stored_hmac:
            return True
    except Exception:
        pass
    if not allow_v3_fallback:
        return False
    # Fallback HMAC-SHA1 (legacy SQLCipher 3 — ~38 ms per miss; skip during WeChat 4.x memory scans)
    try:
        mac_key = hashlib.pbkdf2_hmac("sha1", enc_key, mac_salt, 64000, dklen=KEY_SZ)
        hmac_data = db_page1[SALT_SZ: PAGE_SZ - 32]
        stored_hmac = db_page1[PAGE_SZ - 32: PAGE_SZ - 12]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha1)
        hm.update(struct.pack("<I", 1))
        return hm.digest()[:20] == stored_hmac
    except Exception:
        return False


def decrypt_page(enc_key: bytes, page_data: bytes, pgno: int) -> bytes:
    iv = page_data[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
    if pgno == 1:
        decrypted = cipher.decrypt(page_data[SALT_SZ: PAGE_SZ - RESERVE_SZ])
        return SQLITE_HDR + decrypted + b"\x00" * RESERVE_SZ
    decrypted = cipher.decrypt(page_data[: PAGE_SZ - RESERVE_SZ])
    return decrypted + b"\x00" * RESERVE_SZ


def full_decrypt(db_path: str, out_path: str, enc_key: bytes) -> int:
    """Decrypt entire SQLCipher 4 database in buffered chunks to an atomic target file."""
    file_size = os.path.getsize(db_path)
    total_pages = file_size // PAGE_SZ
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp_out = out_path + f".tmp.{os.getpid()}"
    chunk_pages = 256  # 1 MiB read/write buffer
    zero_res = b"\x00" * RESERVE_SZ
    try:
        with open(db_path, "rb") as fin, open(tmp_out, "wb") as fout:
            pgno = 1
            while pgno <= total_pages:
                n_pages = min(chunk_pages, total_pages - pgno + 1)
                raw = fin.read(n_pages * PAGE_SZ)
                if not raw:
                    break
                out_parts = []
                actual = len(raw) // PAGE_SZ
                for i in range(actual):
                    off = i * PAGE_SZ
                    page = raw[off: off + PAGE_SZ]
                    iv = page[PAGE_SZ - RESERVE_SZ: PAGE_SZ - RESERVE_SZ + 16]
                    cipher = AES.new(enc_key, AES.MODE_CBC, iv)
                    if pgno == 1:
                        dec = cipher.decrypt(page[SALT_SZ: PAGE_SZ - RESERVE_SZ])
                        out_parts.append(SQLITE_HDR + dec + zero_res)
                    else:
                        dec = cipher.decrypt(page[: PAGE_SZ - RESERVE_SZ])
                        out_parts.append(dec + zero_res)
                    pgno += 1
                fout.write(b"".join(out_parts))
        os.replace(tmp_out, out_path)
    except Exception:
        try:
            os.remove(tmp_out)
        except OSError:
            pass
        raise
    return total_pages


def read_wal_salts(wal_path: str) -> tuple[int, int, int]:
    """Return (salt1, salt2, wal_size) for a SQLite WAL file."""
    if not os.path.exists(wal_path):
        return (0, 0, 0)
    try:
        sz = os.path.getsize(wal_path)
        if sz < WAL_HEADER_SZ:
            return (0, 0, sz)
        with open(wal_path, "rb") as f:
            hdr = f.read(WAL_HEADER_SZ)
        if len(hdr) < WAL_HEADER_SZ:
            return (0, 0, sz)
        s1, s2 = struct.unpack(">II", hdr[16:24])
        return (s1, s2, sz)
    except OSError:
        return (0, 0, 0)


def decrypt_wal(wal_path: str, out_path: str, enc_key: bytes, start_offset: int = WAL_HEADER_SZ) -> tuple[int, int]:
    """Patch decrypted WAL frames onto out_path. Returns (patched_frames, end_offset)."""
    if not os.path.exists(wal_path):
        return (0, 0)
    wal_size = os.path.getsize(wal_path)
    if wal_size <= WAL_HEADER_SZ:
        return (0, WAL_HEADER_SZ)
    patched = 0
    end_off = start_offset
    with open(wal_path, "rb") as wf, open(out_path, "r+b") as df:
        wal_hdr = wf.read(WAL_HEADER_SZ)
        if len(wal_hdr) < WAL_HEADER_SZ:
            return (0, 0)
        wal_salt1, wal_salt2 = struct.unpack(">II", wal_hdr[16:24])
        frame_size = WAL_FRAME_HEADER_SZ + PAGE_SZ
        pos = max(WAL_HEADER_SZ, start_offset)
        wf.seek(pos)
        while pos + frame_size <= wal_size:
            fh = wf.read(WAL_FRAME_HEADER_SZ)
            if len(fh) < WAL_FRAME_HEADER_SZ:
                break
            pgno = struct.unpack(">I", fh[0:4])[0]
            frame_salt1, frame_salt2 = struct.unpack(">II", fh[8:16])
            ep = wf.read(PAGE_SZ)
            if len(ep) < PAGE_SZ:
                break
            pos += frame_size
            end_off = pos
            if pgno == 0 or pgno > 2_000_000:
                continue
            if frame_salt1 != wal_salt1 or frame_salt2 != wal_salt2:
                continue
            dec = decrypt_page(enc_key, ep, pgno)
            df.seek((pgno - 1) * PAGE_SZ)
            df.write(dec)
            patched += 1
    return (patched, end_off)


def normalize_key_lookup(all_keys: dict[str, Any], rel_key: str) -> dict[str, Any] | None:
    """Match key entry regardless of slash direction."""
    variants = (
        rel_key,
        rel_key.replace("/", "\\"),
        rel_key.replace("\\", "/"),
    )
    for v in variants:
        if v in all_keys:
            return all_keys[v]
    return None


class FastDBCache:
    """Thread-safe mtime + incremental-WAL decrypted SQLite cache."""

    def __init__(self, all_keys: dict[str, Any], db_dir: str, cache_dir: Path) -> None:
        self._all_keys = all_keys
        self._db_dir = db_dir
        self._cache_dir = cache_dir
        self._meta_file = cache_dir / "_mtimes.json"
        self._lock = threading.RLock()
        self._meta: dict[str, dict[str, Any]] = {}
        cache_dir.mkdir(parents=True, exist_ok=True)
        self._load_meta()

    def update_keys(self, all_keys: dict[str, Any]) -> None:
        with self._lock:
            self._all_keys = all_keys

    def _cache_path(self, rel_key: str) -> str:
        norm = rel_key.replace("\\", "/")
        h = hashlib.md5(norm.encode("utf-8")).hexdigest()[:12]
        stem = Path(norm).stem
        return str(self._cache_dir / f"{stem}_{h}.db")

    def _load_meta(self) -> None:
        if not self._meta_file.exists():
            return
        try:
            self._meta = json.loads(self._meta_file.read_text(encoding="utf-8"))
        except Exception:
            self._meta = {}

    def _save_meta(self) -> None:
        try:
            tmp = str(self._meta_file) + ".tmp"
            Path(tmp).write_text(json.dumps(self._meta, indent=2), encoding="utf-8")
            os.replace(tmp, self._meta_file)
        except OSError:
            pass

    def get(self, rel_key: str) -> str | None:
        with self._lock:
            key_info = normalize_key_lookup(self._all_keys, rel_key)
            if not key_info:
                return None
            norm_key = rel_key.replace("\\", "/")
            db_path = os.path.join(self._db_dir, *norm_key.split("/"))
            wal_path = db_path + "-wal"
            if not os.path.exists(db_path):
                return None

            try:
                db_st = os.stat(db_path)
                db_mt, db_sz = db_st.st_mtime, db_st.st_size
                wal_mt = os.path.getmtime(wal_path) if os.path.exists(wal_path) else 0.0
            except OSError:
                return None

            wal_s1, wal_s2, wal_sz = read_wal_salts(wal_path)
            out_path = self._cache_path(norm_key)
            prev = self._meta.get(norm_key)

            # Fast path 1: completely unchanged
            if (
                prev
                and os.path.exists(out_path)
                and prev.get("db_mt") == db_mt
                and prev.get("db_sz") == db_sz
                and prev.get("wal_mt") == wal_mt
                and prev.get("wal_sz") == wal_sz
            ):
                return out_path

            enc_key = bytes.fromhex(key_info["enc_key"])

            # Fast path 2: base DB unchanged, WAL grew monotonically with same salt -> incremental patch!
            if (
                prev
                and os.path.exists(out_path)
                and prev.get("db_mt") == db_mt
                and prev.get("db_sz") == db_sz
                and wal_s1 != 0
                and prev.get("wal_s1") == wal_s1
                and prev.get("wal_s2") == wal_s2
                and wal_sz >= int(prev.get("wal_end", WAL_HEADER_SZ))
            ):
                _, end_off = decrypt_wal(
                    wal_path,
                    out_path,
                    enc_key,
                    start_offset=int(prev.get("wal_end", WAL_HEADER_SZ)),
                )
                self._meta[norm_key] = {
                    "db_mt": db_mt,
                    "db_sz": db_sz,
                    "wal_mt": wal_mt,
                    "wal_sz": wal_sz,
                    "wal_s1": wal_s1,
                    "wal_s2": wal_s2,
                    "wal_end": end_off,
                    "path": out_path,
                }
                self._save_meta()
                return out_path

            # Full decrypt base DB + apply WAL
            full_decrypt(db_path, out_path, enc_key)
            end_off = WAL_HEADER_SZ
            if os.path.exists(wal_path) and wal_sz > WAL_HEADER_SZ:
                _, end_off = decrypt_wal(wal_path, out_path, enc_key, start_offset=WAL_HEADER_SZ)
            self._meta[norm_key] = {
                "db_mt": db_mt,
                "db_sz": db_sz,
                "wal_mt": wal_mt,
                "wal_sz": wal_sz,
                "wal_s1": wal_s1,
                "wal_s2": wal_s2,
                "wal_end": end_off,
                "path": out_path,
            }
            self._save_meta()
            return out_path


# ============================================================
# Windows Read-Only Config.Cipher DB Key Scanner (WeChat 4.0+/4.1+/4.2+)
# ============================================================

_WIN_READABLE_PROTECTS = {0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80}
_WIN_WRITABLE_PROTECTS = {0x04, 0x08, 0x40, 0x80}
_WIN_MEM_COMMIT = 0x1000
_WIN_MEM_PRIVATE = 0x20000
_WIN_MEM_IMAGE = 0x1000000
_WIN_ERROR_ACCESS_DENIED = 5

if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _kernel32.OpenProcess.restype = wt.HANDLE
    _kernel32.CloseHandle.argtypes = [wt.HANDLE]
    _kernel32.CloseHandle.restype = wt.BOOL
    _kernel32.ReadProcessMemory.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _kernel32.ReadProcessMemory.restype = wt.BOOL
    _kernel32.VirtualQueryEx.argtypes = [
        wt.HANDLE,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    _kernel32.VirtualQueryEx.restype = ctypes.c_size_t

    class _MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD),
            ("_pad1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
            ("_pad2", wt.DWORD),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD),
            ("cntUsage", wt.DWORD),
            ("th32ProcessID", wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wt.DWORD),
            ("cntThreads", wt.DWORD),
            ("th32ParentProcessID", wt.DWORD),
            ("pcPriClassBase", ctypes.c_long),
            ("dwFlags", wt.DWORD),
            ("szExeFile", wt.WCHAR * 260),
        ]

    _kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    _kernel32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = wt.BOOL
    _kernel32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wt.BOOL
else:
    _kernel32: Any = None


def _win_set_last_error(code: int = 0) -> None:
    fn = getattr(ctypes, "set_last_error", None)
    if fn is not None:
        fn(code)


def _win_get_last_error() -> int:
    fn = getattr(ctypes, "get_last_error", None)
    return int(fn()) if fn is not None else 0


def _parse_tasklist_csv(stdout: str, image_name: str = "") -> list[tuple[int, int]]:
    """Parse `tasklist /FO CSV /NH` output across arbitrary Windows locales without crashing on memory units."""
    pids: list[tuple[int, int]] = []
    img_lower = (image_name or "").strip().lower()
    for row in csv.reader((stdout or "").splitlines()):
        if len(row) < 5:
            continue
        if img_lower and row[0].strip().lower() != img_lower:
            continue
        pid_str = row[1].strip()
        if not pid_str.isdigit():
            continue
        mem_digits = re.sub(r"\D+", "", row[4])
        mem_kb = int(mem_digits) if mem_digits else 0
        pids.append((int(pid_str), mem_kb))
    pids.sort(key=lambda x: x[1], reverse=True)
    return pids


def _enum_windows_pids_toolhelp(image_name: str) -> list[tuple[int, int]]:
    """Native Win32 CreateToolhelp32Snapshot fallback when `tasklist` is unavailable or blocked."""
    if os.name != "nt":
        return []
    snap = _kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    if not snap or snap == ctypes.c_void_p(-1).value:
        return []
    target_lower = image_name.lower()
    found: list[tuple[int, int]] = []
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            if (pe.szExeFile or "").lower() == target_lower:
                found.append((int(pe.th32ProcessID), 0))
            ok = _kernel32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        _kernel32.CloseHandle(snap)
    return found


def _get_windows_pids_by_name(image_name: str, target_pid: int | None = None) -> list[tuple[int, int]]:
    pids: list[tuple[int, int]] = []
    if os.name == "nt":
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {image_name}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            if r.returncode == 0:
                pids = _parse_tasklist_csv(r.stdout, image_name=image_name)
        except Exception:
            pids = []
        if not pids:
            pids = _enum_windows_pids_toolhelp(image_name)
    if target_pid is not None and target_pid > 0:
        filtered = [item for item in pids if item[0] == target_pid]
        return filtered if filtered else [(target_pid, 0)]
    return pids


def _get_weixin_pids(target_pid: int | None = None) -> list[tuple[int, int]]:
    return _get_windows_pids_by_name("Weixin.exe", target_pid=target_pid)


def _get_legacy_wechat3_pids() -> list[tuple[int, int]]:
    return _get_windows_pids_by_name("WeChat.exe")


def _windows_is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _read_proc_mem(h: Any, addr: int, sz: int) -> bytes | None:
    if sz <= 0:
        return None
    buf = ctypes.create_string_buffer(sz)
    n = ctypes.c_size_t(0)
    if _kernel32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, sz, ctypes.byref(n)):
        return buf.raw[: n.value]
    return None


def _enum_proc_regions_detailed(h: Any) -> list[tuple[int, int, int, int]]:
    """Return committed readable Windows memory regions as `(base, size, protect, mem_type)`."""
    regs: list[tuple[int, int, int, int]] = []
    addr = 0
    mbi = _MBI()
    while addr < 0x7FFFFFFFFFFF:
        if _kernel32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        if (
            mbi.State == _WIN_MEM_COMMIT
            and mbi.Protect in _WIN_READABLE_PROTECTS
            and 0 < mbi.RegionSize < 500 * 1024 * 1024
        ):
            regs.append((int(mbi.BaseAddress), int(mbi.RegionSize), int(mbi.Protect), int(mbi.Type)))
        nxt = mbi.BaseAddress + mbi.RegionSize
        if nxt <= addr:
            break
        addr = nxt
    return regs


def _enum_proc_regions(h: Any) -> list[tuple[int, int]]:
    return [(base, size) for base, size, _prot, _mtype in _enum_proc_regions_detailed(h)]


def _iter_win_region_chunks(
    h: Any,
    base: int,
    size: int,
    *,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 256,
) -> Iterator[tuple[int, bytes]]:
    """Read a Windows memory region directly when small, or in overlapping chunks when large."""
    if size <= chunk_size:
        data = _read_proc_mem(h, base, size)
        if data:
            yield base, data
        return
    offset = 0
    tail = b""
    while offset < size:
        to_read = min(chunk_size, size - offset)
        data = _read_proc_mem(h, base + offset, to_read)
        if not data:
            offset += to_read
            tail = b""
            continue
        window = tail + data
        yield base + offset - len(tail), window
        tail = data[-overlap:] if overlap > 0 and len(data) >= overlap else data
        offset += len(data)


def _xor_repeat(data: bytes, mask: bytes) -> bytes:
    mlen = len(mask)
    return bytes(b ^ mask[i % mlen] for i, b in enumerate(data))


def _u64(data: bytes, off: int) -> int:
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from("<Q", data, off)[0]


def _probable_key(data: bytes) -> bool:
    return len(data) == KEY_SZ and len(set(data)) >= 15 and data not in {b"\x00" * KEY_SZ, b"\xff" * KEY_SZ}


def collect_db_files(db_dir: str) -> tuple[list[tuple[str, str, int, str, bytes]], dict[str, list[str]]]:
    """Walk WeChat 4.x db_storage and collect all SQLCipher `.db` files with page 1 and salt."""
    db_files: list[tuple[str, str, int, str, bytes]] = []
    salt_to_dbs: dict[str, list[str]] = {}
    for root, _, files in os.walk(db_dir):
        for name in files:
            if not name.endswith(".db") or name.endswith("-wal") or name.endswith("-shm"):
                continue
            fp = os.path.join(root, name)
            try:
                sz = os.path.getsize(fp)
            except OSError:
                continue
            if sz < PAGE_SZ:
                continue
            try:
                with open(fp, "rb") as f:
                    page1 = f.read(PAGE_SZ)
            except OSError:
                continue
            if len(page1) < PAGE_SZ:
                continue
            rel = os.path.relpath(fp, db_dir).replace("\\", "/")
            salt_hex = page1[:SALT_SZ].hex()
            db_files.append((rel, fp, sz, salt_hex, page1))
            salt_to_dbs.setdefault(salt_hex, []).append(rel)
    return db_files, salt_to_dbs


def derive_keys_from_passphrase(
    passphrase_hex: str,
    db_files: list[tuple[str, str, int, str, bytes]],
    salt_to_dbs: dict[str, list[str]],
) -> dict[str, str]:
    """Derive per-salt SQLCipher 4 keys (PBKDF2-HMAC-SHA512, 256000 iters) and HMAC-verify page 1."""
    clean = (passphrase_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", clean):
        raise ValueError("Passphrase must be a 64-character hex string (32 bytes)")
    passphrase_bytes = bytes.fromhex(clean)
    key_map: dict[str, str] = {}
    for salt_hex in salt_to_dbs:
        salt = bytes.fromhex(salt_hex)
        enc_key = hashlib.pbkdf2_hmac("sha512", passphrase_bytes, salt, 256000, dklen=KEY_SZ)
        for _rel, _fp, _sz, s, page1 in db_files:
            if s == salt_hex and verify_enc_key(enc_key, page1, allow_v3_fallback=False):
                key_map[salt_hex] = enc_key.hex()
                break
    return key_map


def classify_db_path_status(db_path: Path) -> str:
    """Classify a database path via direct os.stat/open: 'readable', 'confirmed_missing', or 'unreadable'.

    Unlike `Path.exists()`, never conflates transient OS errors (such as WinError 21/1921) with file deletion.
    """
    try:
        os.stat(db_path)
    except (FileNotFoundError, NotADirectoryError):
        return "confirmed_missing"
    except OSError:
        return "unreadable"
    try:
        with open(db_path, "rb") as f:
            f.read(1)
        return "readable"
    except (FileNotFoundError, NotADirectoryError):
        return "confirmed_missing"
    except OSError:
        return "unreadable"


def _should_preserve_existing_entry(
    norm_rel: str,
    info: dict[str, Any],
    db_dir: str,
    collected_rels: set[str] | None,
) -> bool:
    """Decide whether an existing cached key entry not in the newly built result should be preserved.

    Preserves entries whose DB was NOT scanned in this pass (`norm_rel not in collected_rels`) and is either:
    - currently unreadable/uncertain (e.g. PermissionError / WinError 21 / 1921), OR
    - recovered to readable after scan failure and cryptographically verifies against page 1.
    Never preserves confirmed-missing DBs (`FileNotFoundError` / `NotADirectoryError`).
    """
    if not db_dir:
        return False
    if collected_rels is not None and norm_rel in collected_rels:
        return False
    db_path = Path(db_dir) / Path(*norm_rel.split("/"))
    st = classify_db_path_status(db_path)
    if st == "confirmed_missing":
        return False
    if st == "unreadable":
        return True
    # Recovered between scan and write: verify cached enc_key against page 1 (fail-safe: preserve on transient OSError)
    try:
        with open(db_path, "rb") as f:
            p1 = f.read(PAGE_SZ)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if len(p1) < PAGE_SZ:
        return False
    khex = str(info.get("enc_key", "")).strip().lower()
    return bool(re.fullmatch(r"[0-9a-f]{64}", khex) and verify_enc_key(bytes.fromhex(khex), p1, allow_v3_fallback=False))


def _load_existing_keys_strict_io(path: Path) -> dict[str, Any]:
    """Read optional existing keys JSON; propagate all non-ENOENT OSErrors (including WinError 21/1921)."""
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return {}
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return {}
    try:
        parsed = json.loads(raw_text)
        return strip_key_metadata(parsed) if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, ValueError, TypeError):
        return {}


def _load_required_keys_strict(source_keys: Path) -> dict[str, Any]:
    """Strictly read and validate a required sync source keys JSON; fail on any missing, unreadable, corrupt, empty, or malformed entry."""
    raw_text = source_keys.read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError("Sync source keys file must contain a JSON object.")
    cleaned: dict[str, Any] = {}
    for k, v in parsed.items():
        if not isinstance(k, str) or not k.strip():
            raise ValueError("Sync source keys file contains an invalid database path key.")
        if k.startswith("_"):
            continue
        if not isinstance(v, dict):
            raise ValueError("Sync source keys file contains a non-object database key entry.")
        raw_enc = v.get("enc_key")
        if not isinstance(raw_enc, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", raw_enc):
            raise ValueError("Sync source keys file contains a missing, non-string, or malformed `enc_key`.")
        entry = dict(v)
        entry["enc_key"] = raw_enc.lower()
        if "salt" in v:
            raw_salt = v["salt"]
            if not isinstance(raw_salt, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", raw_salt):
                raise ValueError("Sync source keys file contains a non-string or malformed `salt`.")
            entry["salt"] = raw_salt.lower()
        cleaned[k] = entry
    if not cleaned:
        raise ValueError("Sync source keys file contains no valid database keys.")
    return cleaned


def _write_keys_file(
    db_files: list[tuple[str, str, int, str, bytes]],
    key_map: dict[str, str],
    output_path: Path,
    *,
    db_dir: str = "",
    preserve_unreadable: bool = True,
    verified_rels_out: list[str] | None = None,
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    verified_rels_local: list[str] = []
    for rel, _fp, sz, salt_hex, page1 in db_files:
        khex = str(key_map.get(rel) or key_map.get(salt_hex) or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", khex):
            continue
        if not verify_enc_key(bytes.fromhex(khex), page1, allow_v3_fallback=False):
            continue
        result[rel] = {
            "enc_key": khex,
            "salt": salt_hex,
            "size_mb": round(sz / 1024 / 1024, 1),
        }
        verified_rels_local.append(rel)
    if verified_rels_out is not None:
        verified_rels_out.clear()
        verified_rels_out.extend(verified_rels_local)
    # Require at least one newly verified database BEFORE merging any preserved entries!
    if not result:
        raise RuntimeError("No database keys could be verified against WeChat 4.x databases")
    # Preserve existing cached entries whose on-disk DB was temporarily unreadable during scan or write.
    # Call _load_existing_keys_strict_io directly (NO is_file() pre-check that swallows WinError 21/1921!).
    if preserve_unreadable and db_dir:
        existing = _load_existing_keys_strict_io(output_path)
        collected_rels = {rel.replace("\\", "/") for rel, _fp, _sz, _s, _p1 in db_files}
        for raw_rel, info in existing.items():
            norm = raw_rel.replace("\\", "/")
            if norm in result:
                continue
            if _should_preserve_existing_entry(norm, info, db_dir, collected_rels):
                result[norm] = info
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _fix_posix_ownership_and_mode(output_path.parent, 0o700)
    tmp = Path(str(output_path) + f".tmp.{os.getpid()}")
    try:
        tmp.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        _fix_posix_ownership_and_mode(tmp, 0o600)
        os.replace(tmp, output_path)
        _fix_posix_ownership_and_mode(output_path, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return result


def sync_keys_file_to_targets(
    source_keys: Path,
    targets: list[Path],
    *,
    db_dir: str = "",
    account_dir: Path | None = None,
    passphrase_src: Path | None = None,
    passphrase_filename: str = "",
    enforce_posix_mode: bool = False,
) -> None:
    """Atomically sync keys (and optional passphrase) to additional state dirs while preserving unreadable-DB entries."""
    # Required sync source MUST exist, be readable, and contain valid keys (fail loudly otherwise!)
    src_dict = _load_required_keys_strict(source_keys)
    raw_ph = passphrase_src.read_bytes() if passphrase_src is not None else None
    src_resolved = source_keys.resolve(strict=False)

    # Pass 1: validate all target boundaries & strictly pre-read all existing target caches BEFORE writing any target
    prepared: list[tuple[Path, Path | None, dict[str, Any] | None]] = []
    for d in targets:
        if account_dir is not None:
            validate_state_dir_outside_wechat(d, account_dir)
        dst_keys = d / "all_keys.json"
        if dst_keys.resolve(strict=False) != src_resolved:
            merged = dict(src_dict)
            if db_dir:
                # Direct strict I/O without is_file() pre-check so WinError 21/1921 aborts before touching any target
                dst_existing = _load_existing_keys_strict_io(dst_keys)
                for raw_rel, info in dst_existing.items():
                    norm = raw_rel.replace("\\", "/")
                    if norm in merged:
                        continue
                    if _should_preserve_existing_entry(norm, info, db_dir, collected_rels=None):
                        merged[norm] = info
            prepared.append((d, dst_keys, merged))
        else:
            prepared.append((d, None, None))

    # Pass 2: create dirs and atomically replace each prepared target
    for d, dst_keys, merged in prepared:
        d.mkdir(parents=True, exist_ok=True)
        if enforce_posix_mode:
            _fix_posix_ownership_and_mode(d, 0o700)

        if dst_keys is not None and merged is not None:
            tmp = Path(str(dst_keys) + f".tmp.{os.getpid()}")
            try:
                tmp.write_text(json.dumps(merged, indent=2, ensure_ascii=False), encoding="utf-8")
                if enforce_posix_mode:
                    _fix_posix_ownership_and_mode(tmp, 0o600)
                os.replace(tmp, dst_keys)
                if enforce_posix_mode:
                    _fix_posix_ownership_and_mode(dst_keys, 0o600)
            except Exception:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                raise

        if raw_ph is not None and passphrase_filename:
            dst_ph = d / passphrase_filename
            if passphrase_src is None or dst_ph.resolve(strict=False) != passphrase_src.resolve(strict=False):
                tmp_p = Path(str(dst_ph) + f".tmp.{os.getpid()}")
                try:
                    tmp_p.write_bytes(raw_ph)
                    if enforce_posix_mode:
                        _fix_posix_ownership_and_mode(tmp_p, 0o600)
                    os.replace(tmp_p, dst_ph)
                    if enforce_posix_mode:
                        _fix_posix_ownership_and_mode(dst_ph, 0o600)
                except Exception:
                    try:
                        tmp_p.unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise


# ============================================================
# macOS Read-Only DB Key Pipeline (4.0.x Mach VM + 4.1.10+ LLDB/PBKDF2)
# ============================================================

MACOS_RAW_KEY_RE = re.compile(rb"[xX]'([0-9a-fA-F]{96})'")
MACOS_DEFAULT_APP_PATH = "/Applications/WeChat.app"


def default_macos_passphrase_paths(state_dir: Path | None = None) -> list[Path]:
    home = _effective_user_home()
    default_dir = home / ".wechat-readonly-mcp"
    if state_dir is not None:
        canon_s = _canonical_path_for_compare(state_dir)
        canon_d = _canonical_path_for_compare(default_dir)
        # Isolated per-account state directories must NEVER fall back to shared global passphrases
        if canon_s != canon_d:
            return [state_dir / "macos_passphrase.json"]
    return [
        default_dir / "macos_passphrase.json",
        # Also interoperate seamlessly with wcdb-key-tool's saved passphrase in default single-account mode
        home / ".wcdb-key-tool" / "wechat-passphrase.json",
    ]


def load_macos_passphrase(state_dir: Path | None = None) -> str | None:
    for p in default_macos_passphrase_paths(state_dir):
        if not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            ph = str(data.get("passphrase") or "").strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", ph):
                return ph
        except Exception:
            continue
    return None


def save_macos_passphrase(passphrase_hex: str, state_dir: Path | None = None) -> Path:
    clean = (passphrase_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", clean):
        raise ValueError("Invalid passphrase format; expected 64 hex chars (32 bytes)")
    target_dir = state_dir or (_effective_user_home() / ".wechat-readonly-mcp")
    target_dir.mkdir(parents=True, exist_ok=True)
    _fix_posix_ownership_and_mode(target_dir, 0o700)
    path = target_dir / "macos_passphrase.json"
    tmp = Path(str(path) + f".tmp.{os.getpid()}")
    try:
        tmp.write_text(json.dumps({"passphrase": clean}, indent=2), encoding="utf-8")
        _fix_posix_ownership_and_mode(tmp, 0o600)
        os.replace(tmp, path)
        _fix_posix_ownership_and_mode(path, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def parse_lldb_passphrase(lldb_output: str) -> str | None:
    """Parse 32-byte hex passphrase from `lldb` `memory read --size 1 --count 32 --format x` output."""
    hex_bytes: list[str] = []
    for line in (lldb_output or "").splitlines():
        m = re.match(r"\s*0x[0-9a-fA-F]+:\s+((?:0x[0-9a-fA-F]{2}\s*)+)$", line)
        if m:
            hex_bytes.extend(re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))
    if len(hex_bytes) >= KEY_SZ:
        return "".join(hex_bytes[:KEY_SZ]).lower()
    return None


def check_macos_environment(
    app_path: str = MACOS_DEFAULT_APP_PATH,
    state_dir: Path | None = None,
    account: str = "",
    account_dir: str = "",
) -> dict[str, Any]:
    """Inspect macOS prerequisites without modifying files or printing secrets."""
    effective_account = (account or os.environ.get("WECHAT_ACCOUNT", "")).strip()
    effective_account_dir = (account_dir or os.environ.get("WECHAT_ACCOUNT_DIR", "")).strip()
    acct = discover_wechat_account_dir(effective_account_dir, account=effective_account)
    base_state = (state_dir or (_effective_user_home() / ".wechat-readonly-mcp")).expanduser().resolve(strict=False)
    effective_state: Path | None = None
    if acct is not None:
        effective_state = resolve_account_state_dir(
            base_state,
            acct.name,
            effective_account,
            configured_dir=effective_account_dir,
            account_dir=acct,
        )
        effective_state = validate_state_dir_outside_wechat(effective_state, acct)
    elif not effective_account and not effective_account_dir:
        effective_state = base_state
    app_exists = Path(app_path).exists()
    lldb_path = shutil.which("lldb") or ""
    hardened_runtime = None
    codesign_note = ""
    if sys.platform == "darwin" and app_exists and shutil.which("codesign"):
        try:
            proc = subprocess.run(
                ["codesign", "-dv", "--verbose=2", app_path],
                capture_output=True,
                text=True,
                timeout=10,
            )
            combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
            hardened_runtime = "flags=" in combined and "(runtime)" in combined
            codesign_note = "Hardened Runtime active (run --resign once before LLDB capture)" if hardened_runtime else "Ad-hoc / debuggable signature ready"
        except Exception as exc:
            codesign_note = f"codesign check failed: {exc}"

    pids: list[int] = []
    if sys.platform == "darwin" and shutil.which("pgrep"):
        try:
            r = subprocess.run(["pgrep", "-x", "WeChat"], capture_output=True, text=True, timeout=5)
            pids = [int(x) for x in r.stdout.split() if x.strip().isdigit()]
        except Exception:
            pass

    return {
        "platform": sys.platform,
        "arch": platform.machine(),
        "wechat_app_exists": app_exists,
        "wechat_running": bool(pids),
        "wechat_pids": pids,
        "account_dir": str(acct) if acct else "",
        "lldb_available": bool(lldb_path),
        "lldb_path": lldb_path,
        "hardened_runtime": hardened_runtime,
        "codesign_note": codesign_note,
        "state_dir": str(effective_state) if effective_state is not None else "",
        "passphrase_cached": (load_macos_passphrase(effective_state) is not None) if effective_state is not None else False,
    }


def _macos_find_wechat_pids() -> list[int]:
    try:
        r = subprocess.run(["pgrep", "-x", "WeChat"], capture_output=True, text=True, timeout=5)
        return [int(p) for p in r.stdout.split() if p.strip().isdigit()]
    except Exception:
        return []


def scan_macos_memory_raw_keys(
    db_files: list[tuple[str, str, int, str, bytes]],
    salt_to_dbs: dict[str, list[str]],
) -> dict[str, str]:
    """Read-only Mach VM memory scan for WeChat 4.0.x on macOS (requires root & ad-hoc signed WeChat)."""
    if sys.platform != "darwin":
        raise RuntimeError("macOS Mach VM scanner requires macOS")

    lib_path = ctypes.util.find_library("System")
    if not lib_path:
        raise RuntimeError("Could not locate macOS libSystem")
    lib = ctypes.CDLL(lib_path)

    class _VMRegionBasicInfo64(ctypes.Structure):
        _fields_ = [
            ("protection", ctypes.c_int32),
            ("max_protection", ctypes.c_int32),
            ("inheritance", ctypes.c_uint32),
            ("shared", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
            ("offset", ctypes.c_uint64),
            ("behavior", ctypes.c_int32),
            ("user_wired_count", ctypes.c_uint16),
        ]

    pids = _macos_find_wechat_pids()
    if not pids:
        raise RuntimeError("WeChat is not running on macOS; open WeChat first.")

    key_map: dict[str, str] = {}
    remaining = set(salt_to_dbs.keys())
    attached_any = False

    for pid in pids:
        if not remaining:
            break
        task = ctypes.c_uint32(0)
        kr = lib.task_for_pid(lib.mach_task_self(), ctypes.c_int(pid), ctypes.byref(task))
        if kr != 0:
            continue
        attached_any = True

        address = ctypes.c_uint64(0)
        size = ctypes.c_uint64(0)
        info = _VMRegionBasicInfo64()
        info_count = ctypes.c_uint32(9)
        obj_name = ctypes.c_uint32(0)

        while remaining:
            kr = lib.mach_vm_region(
                ctypes.c_uint32(task.value),
                ctypes.byref(address),
                ctypes.byref(size),
                ctypes.c_int(9),
                ctypes.byref(info),
                ctypes.byref(info_count),
                ctypes.byref(obj_name),
            )
            if kr != 0:
                break
            reg_size = size.value
            if (info.protection & 0x01) and 0 < reg_size < 500 * 1024 * 1024:
                data_ptr = ctypes.c_uint64(0)
                data_size = ctypes.c_uint64(0)
                rk = lib.mach_vm_read(
                    ctypes.c_uint32(task.value),
                    ctypes.c_uint64(address.value),
                    ctypes.c_uint64(reg_size),
                    ctypes.byref(data_ptr),
                    ctypes.byref(data_size),
                )
                if rk == 0:
                    try:
                        chunk = ctypes.string_at(data_ptr.value, data_size.value)
                    finally:
                        lib.mach_vm_deallocate(lib.mach_task_self(), data_ptr, data_size)
                    for m in MACOS_RAW_KEY_RE.finditer(chunk):
                        run = m.group(1).decode("ascii").lower()
                        khex, shex = run[:64], run[64:96]
                        if shex not in remaining:
                            continue
                        kbytes = bytes.fromhex(khex)
                        if not _probable_key(kbytes):
                            continue
                        for _rel, _fp, _sz, s, p1 in db_files:
                            if s == shex and verify_enc_key(kbytes, p1):
                                key_map[shex] = khex
                                remaining.discard(shex)
                                break
            nxt = address.value + reg_size
            if nxt <= address.value:
                break
            address.value = nxt

    if not attached_any:
        raise PermissionError(
            "task_for_pid denied on macOS. Re-sign WeChat (`sudo codesign --force --deep --sign - /Applications/WeChat.app`), "
            "restart WeChat, and run `sudo python3 scripts/macos_setup_keys.py`."
        )
    return key_map


def capture_macos_passphrase_lldb(
    timeout: int = 180,
    validator: Any = None,
) -> str:
    """Attach LLDB to macOS WeChat on CCKeyDerivationPBKDF to capture 32-byte SQLCipher 4 passphrase (4.1.10+).

    When `validator` is provided, keeps continuing across non-DB PBKDF2 calls until a candidate
    actually verifies against local WeChat 4.x SQLCipher databases.
    """
    if sys.platform != "darwin":
        raise RuntimeError("LLDB passphrase capture requires macOS")
    if not shutil.which("lldb"):
        raise RuntimeError("lldb not found. Install Xcode Command Line Tools via `xcode-select --install`.")
    pids = _macos_find_wechat_pids()
    if not pids:
        raise RuntimeError("WeChat is not running. Launch WeChat before starting LLDB capture.")

    pid = pids[0]
    is_arm = platform.machine().lower() in ("arm64", "aarch64")
    pw_reg, len_reg = ("x1", "x2") if is_arm else ("rsi", "rdx")

    if validator is not None:
        cond = f"${len_reg} == 32 && $x4 == 16 && $x6 == 256000" if is_arm else f"${len_reg} == 32"
        script = (
            "settings set target.preload-symbols false\n"
            "settings set auto-confirm true\n"
            f"process attach -p {pid}\n"
            f"breakpoint set -n CCKeyDerivationPBKDF -c '{cond}'\n"
            "breakpoint command add 1\n"
            f"memory read --size 1 --count 32 --format x ${pw_reg}\n"
            "continue\n"
            "DONE\n"
            "process continue\n"
        )
    else:
        script = (
            "settings set target.preload-symbols false\n"
            f"process attach -p {pid}\n"
            f"breakpoint set -n CCKeyDerivationPBKDF -c '${len_reg} == 32'\n"
            "breakpoint command add 1\n"
            f"memory read --size 1 --count 32 --format x ${pw_reg}\n"
            "detach\n"
            "quit\n"
            "DONE\n"
            "process continue\n"
        )
    fd, sp = tempfile.mkstemp(suffix=".lldb", prefix="wxro_cap_")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(script)

    proc = subprocess.Popen(
        ["bash", "-c", f"( cat '{sp}'; sleep {int(timeout)} ) | TERM=dumb lldb"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    buf = ""
    pending_bytes: list[str] = []
    seen_candidates: set[str] = set()
    verified_ph: str | None = None
    deadline = time.time() + max(10, int(timeout))
    try:
        while time.time() < deadline:
            if proc.stdout is None:
                break
            r, _, _ = select.select([proc.stdout], [], [], 2.0)
            if r:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                if validator is not None:
                    m = re.match(r"\s*0x[0-9a-fA-F]+:\s+((?:0x[0-9a-fA-F]{2}\s*)+)$", line)
                    if m:
                        pending_bytes.extend(re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))
                        while len(pending_bytes) >= KEY_SZ:
                            cand = "".join(pending_bytes[:KEY_SZ]).lower()
                            pending_bytes = pending_bytes[KEY_SZ:]
                            if cand not in seen_candidates:
                                seen_candidates.add(cand)
                                try:
                                    if validator(cand):
                                        verified_ph = cand
                                        break
                                except Exception:
                                    pass
                        if verified_ph:
                            break
                else:
                    buf += line
                    if parse_lldb_passphrase(buf):
                        break
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            os.unlink(sp)
        except OSError:
            pass

    if validator is not None:
        if verified_ph:
            return verified_ph
        raise RuntimeError(
            f"Timed out waiting for a valid SQLCipher 4 CCKeyDerivationPBKDF passphrase "
            f"(checked {len(seen_candidates)} candidate(s)). "
            "Confirm you signed out & signed back in during capture."
        )

    ph = parse_lldb_passphrase(buf)
    if ph:
        return ph
    raise RuntimeError(
        "Timed out waiting for CCKeyDerivationPBKDF breakpoint. "
        "Confirm WeChat was ad-hoc re-signed, restarted, and that you signed out & signed back in during capture."
    )


def _prune_deleted_cached_keys(
    existing: dict[str, Any],
    db_dir: str,
    db_files: list[tuple[str, str, int, str, bytes]],
    output_path: Path,
) -> tuple[dict[str, Any], bool]:
    """Prune cached entries ONLY when their .db file is confirmed deleted on disk (never on transient OSError)."""
    collected_rels = {rel.replace("\\", "/") for rel, _fp, _sz, _s, _p1 in db_files}
    has_unreadable_existing = False
    confirmed_deleted = False
    for raw_rel in existing:
        norm = raw_rel.replace("\\", "/")
        if norm in collected_rels:
            continue
        db_path = Path(db_dir) / Path(*norm.split("/"))
        st = classify_db_path_status(db_path)
        if st == "confirmed_missing":
            confirmed_deleted = True
        else:
            # File still exists or returned transient OS error (e.g. PermissionError / WinError 21/1921)
            has_unreadable_existing = True

    if has_unreadable_existing:
        return existing, True
    if confirmed_deleted:
        active_map = {
            rel: str(info["enc_key"]).strip().lower()
            for rel, _fp, _sz, _salt_hex, _p1 in db_files
            if (info := normalize_key_lookup(existing, rel)) is not None
        }
        pruned = _write_keys_file(db_files, active_map, output_path, db_dir=db_dir)
        return pruned, False
    return existing, False


def extract_macos_db_keys(
    db_dir: str,
    output_path: Path,
    *,
    allow_interactive_lldb: bool = False,
    timeout: int = 180,
    passphrase_hex: str = "",
) -> dict[str, Any]:
    """4-tier macOS WeChat 4.x read-only key derivation & extraction pipeline."""
    t0 = time.time()
    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"No WeChat SQLCipher .db files found under: {db_dir}")

    state_dir = output_path.parent

    # Tier 1: Verify existing cached all_keys.json (no root or LLDB required!)
    if output_path.is_file() and not passphrase_hex:
        try:
            existing = strip_key_metadata(json.loads(output_path.read_text(encoding="utf-8")))
            if existing and all(
                (info := normalize_key_lookup(existing, rel)) is not None
                and verify_enc_key(bytes.fromhex(info["enc_key"]), page1, allow_v3_fallback=False)
                for rel, _fp, _sz, _salt, page1 in db_files
            ):
                final_keys, had_unreadable = _prune_deleted_cached_keys(existing, db_dir, db_files, output_path)
                return {
                    "matched": len(db_files),
                    "total": len(db_files),
                    "unreadable_cached": had_unreadable,
                    "elapsed_sec": round(time.time() - t0, 2),
                    "source": "cached_keys",
                    "keys": final_keys,
                }
        except Exception:
            pass

    # Tier 2: Offline PBKDF2 derivation from provided or saved passphrase (works non-root forever after initial capture!)
    ph = (passphrase_hex or "").strip().lower() or (load_macos_passphrase(state_dir) or "")
    if ph:
        key_map = derive_keys_from_passphrase(ph, db_files, salt_to_dbs)
        if key_map:
            if passphrase_hex:
                save_macos_passphrase(ph, state_dir)
            verified_rels: list[str] = []
            result = _write_keys_file(db_files, key_map, output_path, db_dir=db_dir, verified_rels_out=verified_rels)
            return {
                "matched": len(verified_rels),
                "total": len(db_files),
                "elapsed_sec": round(time.time() - t0, 2),
                "source": "pbkdf2_passphrase",
                "keys": result,
            }

    # Tier 3: Read-only Mach VM scan for WeChat 4.0.x (only when running as root on macOS)
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if sys.platform == "darwin" and is_root:
        try:
            key_map = scan_macos_memory_raw_keys(db_files, salt_to_dbs)
            if key_map:
                verified_rels = []
                result = _write_keys_file(db_files, key_map, output_path, db_dir=db_dir, verified_rels_out=verified_rels)
                return {
                    "matched": len(verified_rels),
                    "total": len(db_files),
                    "elapsed_sec": round(time.time() - t0, 2),
                    "source": "macos_memory_scan",
                    "keys": result,
                }
        except PermissionError:
            if not allow_interactive_lldb:
                raise
        except Exception:
            pass

    # Tier 4: Interactive LLDB CCKeyDerivationPBKDF capture (WeChat 4.1.10+; CLI helper only)
    if sys.platform == "darwin" and allow_interactive_lldb:
        if not is_root:
            raise PermissionError("LLDB capture on macOS requires sudo. Run: sudo python3 scripts/macos_setup_keys.py")
        sample_salts = dict(list(salt_to_dbs.items())[:3])

        def _validate_candidate(cand: str) -> bool:
            return bool(derive_keys_from_passphrase(cand, db_files, sample_salts))

        captured = capture_macos_passphrase_lldb(timeout=timeout, validator=_validate_candidate)
        key_map = derive_keys_from_passphrase(captured, db_files, salt_to_dbs)
        if not key_map:
            raise RuntimeError("Captured passphrase did not verify against any local WeChat 4.x database.")
        save_macos_passphrase(captured, state_dir)
        verified_rels = []
        result = _write_keys_file(db_files, key_map, output_path, db_dir=db_dir, verified_rels_out=verified_rels)
        return {
            "matched": len(verified_rels),
            "total": len(db_files),
            "elapsed_sec": round(time.time() - t0, 2),
            "source": "macos_lldb_pbkdf2",
            "keys": result,
        }

    raise RuntimeError(
        "macOS WeChat 4.x database keys are not initialized yet (or passphrase expired). "
        "Run once in Terminal: `sudo python3 scripts/macos_setup_keys.py` "
        "(after that, all future reads & new message shards unlock automatically without sudo)."
    )


# ============================================================
# Linux Read-Only DB Key Pipeline (/proc + process_vm_readv + PBKDF2/GDB)
# ============================================================

LINUX_RAW_KEY_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")
_LINUX_SKIP_CMDLINE_TOKENS = (
    "--type=",
    "wechatappex",
    "crashpad",
    "zygote",
    "gpu-process",
    "renderer",
    "utility",
    "wechat-readonly",
    "mcp_server",
    "linux_setup_keys",
)
_LINUX_WECHAT_COMM_NAMES = {"wechat", "weixin", "wechat-universa"}
_LINUX_WECHAT_BIN_SUFFIXES = ("/wechat", "/weixin", "/opt/wechat/wechat", "/app/bin/wechat", "/usr/bin/wechat")


class _LinuxIOVec(ctypes.Structure):
    _fields_ = [
        ("iov_base", ctypes.c_void_p),
        ("iov_len", ctypes.c_size_t),
    ]


def _linux_read_ptrace_scope() -> int | None:
    p = Path("/proc/sys/kernel/yama/ptrace_scope")
    if not p.is_file():
        return None
    try:
        return int(p.read_text(encoding="ascii").strip())
    except Exception:
        return None


def _linux_read_vm_rss_kb(pid: int) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return int(parts[1])
    except OSError:
        pass
    return 0


def _linux_find_wechat_pids(target_pid: int | None = None) -> list[tuple[int, int]]:
    """Find running native Linux WeChat 4.x main processes sorted by VmRSS descending."""
    if target_pid is not None and target_pid > 0:
        if Path(f"/proc/{target_pid}").is_dir():
            return [(target_pid, _linux_read_vm_rss_kb(target_pid))]
        return []

    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []

    my_pid = os.getpid()
    found: list[tuple[int, int]] = []
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip().lower()
            raw_cmd = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw_cmd:
            continue
        argv = [part.decode("utf-8", errors="ignore") for part in raw_cmd.split(b"\x00") if part]
        if not argv:
            continue
        exe0 = argv[0].strip().lower()
        joined = " ".join(argv).lower()
        if any(tok in joined for tok in _LINUX_SKIP_CMDLINE_TOKENS):
            continue
        is_match = comm in _LINUX_WECHAT_COMM_NAMES or exe0.endswith(_LINUX_WECHAT_BIN_SUFFIXES)
        if not is_match:
            continue
        found.append((pid, _linux_read_vm_rss_kb(pid)))

    found.sort(key=lambda item: item[1], reverse=True)
    return found


def list_running_wechat_pids() -> list[int]:
    """Return running WeChat 4.x main process PIDs on the current OS."""
    if os.name == "nt":
        return [pid for pid, _ in _get_weixin_pids()]
    if sys.platform == "darwin":
        return _macos_find_wechat_pids()
    if sys.platform.startswith("linux"):
        return [pid for pid, _ in _linux_find_wechat_pids()]
    return []


def _parse_proc_maps(
    maps_text: str,
    *,
    max_region_size: int = 500 * 1024 * 1024,
) -> list[tuple[int, int, str, str]]:
    """Parse `/proc/<pid>/maps` into readable private candidate memory regions `(start, end, perms, path)`."""
    regions: list[tuple[int, int, str, str]] = []
    for line in (maps_text or "").splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        addr_range, perms = parts[0], parts[1]
        pathname = parts[5].strip() if len(parts) >= 6 else ""
        if "-" not in addr_range or len(perms) < 4:
            continue
        if perms[0] != "r" or perms[3] != "p":
            continue
        if pathname in {"[vvar]", "[vdso]", "[vsyscall]"} or pathname.startswith("/dev/"):
            continue
        try:
            s_hex, e_hex = addr_range.split("-", 1)
            start, end = int(s_hex, 16), int(e_hex, 16)
        except ValueError:
            continue
        size = end - start
        if size <= 0 or size > max_region_size:
            continue
        # Scan all private writable regions plus anonymous / heap / wechat read-only data pages
        is_writable = perms[1] == "w"
        is_interesting_ro = (not pathname) or pathname in {"[heap]", "[stack]"} or "wechat" in pathname.lower()
        if not (is_writable or is_interesting_ro):
            continue
        regions.append((start, end, perms, pathname))
    return regions


def _linux_iter_mem_chunks(
    pid: int,
    regions: list[tuple[int, int, str, str]],
    *,
    chunk_size: int = 8 * 1024 * 1024,
    overlap: int = 256,
) -> Iterator[tuple[int, bytes]]:
    """Read-only memory iterator using `process_vm_readv` with `/proc/<pid>/mem` fallback."""
    libc = ctypes.CDLL(None, use_errno=True)
    vm_readv = getattr(libc, "process_vm_readv", None)
    use_vm_readv = vm_readv is not None
    if use_vm_readv:
        vm_readv.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(_LinuxIOVec),
            ctypes.c_ulong,
            ctypes.POINTER(_LinuxIOVec),
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        vm_readv.restype = ctypes.c_ssize_t

    read_any = False
    perm_denied = False
    mem_fd: int | None = None

    def _open_mem_fallback() -> int | None:
        nonlocal mem_fd, perm_denied
        if mem_fd is not None:
            return mem_fd
        try:
            mem_fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
            return mem_fd
        except PermissionError:
            perm_denied = True
            return None
        except OSError as exc:
            if exc.errno in (errno.EPERM, errno.EACCES):
                perm_denied = True
            return None

    try:
        for start, end, _perms, _path in regions:
            addr = start
            tail = b""
            while addr < end:
                to_read = min(chunk_size, end - addr)
                data: bytes | None = None
                if use_vm_readv:
                    buf = ctypes.create_string_buffer(to_read)
                    local_iov = _LinuxIOVec(ctypes.cast(buf, ctypes.c_void_p), to_read)
                    remote_iov = _LinuxIOVec(ctypes.c_void_p(addr), to_read)
                    ctypes.set_errno(0)
                    nread = vm_readv(
                        int(pid),
                        ctypes.byref(local_iov),
                        1,
                        ctypes.byref(remote_iov),
                        1,
                        0,
                    )
                    if nread > 0:
                        data = buf.raw[: int(nread)]
                        read_any = True
                    else:
                        err = ctypes.get_errno()
                        if err == errno.ENOSYS:
                            use_vm_readv = False
                        elif err in (errno.EPERM, errno.EACCES):
                            perm_denied = True
                            break
                        else:
                            addr += to_read
                            tail = b""
                            continue

                if not use_vm_readv:
                    fd = _open_mem_fallback()
                    if fd is None:
                        break
                    try:
                        chunk = os.pread(fd, to_read, addr)
                        if chunk:
                            data = chunk
                            read_any = True
                    except PermissionError:
                        perm_denied = True
                        break
                    except OSError:
                        addr += to_read
                        tail = b""
                        continue

                if not data:
                    addr += to_read
                    tail = b""
                    continue

                window = tail + data
                base_addr = addr - len(tail)
                yield base_addr, window
                tail = data[-overlap:] if overlap > 0 and len(data) >= overlap else data
                addr += len(data)
            if perm_denied and not read_any:
                break
    finally:
        if mem_fd is not None:
            try:
                os.close(mem_fd)
            except OSError:
                pass

    if perm_denied and not read_any:
        scope = _linux_read_ptrace_scope()
        raise PermissionError(
            f"Permission denied reading memory of Linux PID {pid} (ptrace_scope={scope}). "
            "Run one-time setup with `sudo python3 scripts/linux_setup_keys.py` "
            "(or set kernel.yama.ptrace_scope=0 / grant CAP_SYS_PTRACE)."
        )


def scan_linux_memory_keys(
    db_files: list[tuple[str, str, int, str, bytes]],
    salt_to_dbs: dict[str, list[str]],
    *,
    target_pid: int | None = None,
    pids_override: list[int] | None = None,
) -> dict[str, str]:
    """Read-only Linux `/proc/<pid>/maps` + `process_vm_readv` scanner for WeChat 4.x SQLCipher 4 keys."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux memory scanner requires Linux")

    if pids_override is not None:
        pids = [int(p) for p in pids_override]
    else:
        pids = [pid for pid, _ in _linux_find_wechat_pids(target_pid=target_pid)]
    if not pids:
        raise RuntimeError("Linux WeChat 4.x process is not running; open WeChat first.")

    key_map: dict[str, str] = {}
    remaining = set(salt_to_dbs.keys())
    salt_bytes_map = {sh: bytes.fromhex(sh) for sh in remaining}
    seen_cands: set[tuple[str, str | None]] = set()
    last_perm_err: PermissionError | None = None

    for pid in pids:
        if not remaining:
            break
        maps_path = Path(f"/proc/{pid}/maps")
        try:
            maps_text = maps_path.read_text(encoding="utf-8", errors="ignore")
        except PermissionError as exc:
            last_perm_err = PermissionError(
                f"Permission denied reading /proc/{pid}/maps. Run `sudo python3 scripts/linux_setup_keys.py` once."
            )
            continue
        except OSError:
            continue

        regions = _parse_proc_maps(maps_text)
        if not regions:
            continue

        try:
            for _addr, chunk in _linux_iter_mem_chunks(pid, regions):
                if not remaining:
                    break

                # Strategy 1: SQLCipher raw hex literals x'<64hex>[<32hex_salt>]'
                for m in LINUX_RAW_KEY_RE.finditer(chunk):
                    run = m.group(1).decode("ascii").lower()
                    if len(run) < 64:
                        continue
                    khex = run[:64]
                    esalt = run[64:96] if len(run) >= 96 else None
                    cand = (khex, esalt)
                    if cand in seen_cands:
                        continue
                    seen_cands.add(cand)
                    kbytes = bytes.fromhex(khex)
                    if not _probable_key(kbytes):
                        continue
                    targets = [esalt] if esalt in remaining else list(remaining)
                    for sh in targets:
                        for _rel, _fp, _sz, s, p1 in db_files:
                            if s == sh and verify_enc_key(kbytes, p1):
                                key_map[sh] = khex
                                remaining.discard(sh)
                                break

                # Strategy 2: Salt-anchored raw 32-byte key structs in WCDB/SQLCipher heap contexts
                if remaining:
                    for sh in list(remaining):
                        sb = salt_bytes_map[sh]
                        pos = chunk.find(sb)
                        while pos >= 0 and sh in remaining:
                            w_start = max(0, (pos - 128) & ~7)
                            w_end = min(len(chunk) - KEY_SZ, pos + 128)
                            cand_offsets = list(range(w_start, w_end + 1, 8))
                            for rel_off in (-32, -48, -64, 16, 24, 32):
                                off = pos + rel_off
                                if 0 <= off <= len(chunk) - KEY_SZ and off not in cand_offsets:
                                    cand_offsets.append(off)
                            for off in cand_offsets:
                                kbytes = chunk[off : off + KEY_SZ]
                                if not _probable_key(kbytes):
                                    continue
                                khex = kbytes.hex()
                                cand = (khex, sh)
                                if cand in seen_cands:
                                    continue
                                seen_cands.add(cand)
                                for _rel, _fp, _sz, s, p1 in db_files:
                                    if s == sh and verify_enc_key(kbytes, p1):
                                        key_map[sh] = khex
                                        remaining.discard(sh)
                                        break
                                if sh not in remaining:
                                    break
                            pos = chunk.find(sb, pos + 16)
        except PermissionError as exc:
            last_perm_err = exc
            continue

    if not key_map and last_perm_err is not None:
        raise last_perm_err
    return key_map


def default_linux_passphrase_paths(state_dir: Path | None = None) -> list[Path]:
    home = _effective_user_home()
    default_dir = home / ".wechat-readonly-mcp"
    if state_dir is not None:
        canon_s = _canonical_path_for_compare(state_dir)
        canon_d = _canonical_path_for_compare(default_dir)
        # Isolated per-account state directories must NEVER fall back to shared global passphrases
        if canon_s != canon_d:
            return [state_dir / "linux_passphrase.json"]
    return [
        default_dir / "linux_passphrase.json",
        home / ".wcdb-key-tool" / "wechat-passphrase.json",
    ]


def load_linux_passphrase(state_dir: Path | None = None) -> str | None:
    for p in default_linux_passphrase_paths(state_dir):
        if not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            ph = str(data.get("passphrase") or "").strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", ph):
                return ph
        except Exception:
            continue
    return None


def save_linux_passphrase(passphrase_hex: str, state_dir: Path | None = None) -> Path:
    clean = (passphrase_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", clean):
        raise ValueError("Invalid passphrase format; expected 64 hex chars (32 bytes)")
    target_dir = state_dir or (_effective_user_home() / ".wechat-readonly-mcp")
    target_dir.mkdir(parents=True, exist_ok=True)
    _fix_posix_ownership_and_mode(target_dir, 0o700)
    path = target_dir / "linux_passphrase.json"
    tmp = Path(str(path) + f".tmp.{os.getpid()}")
    try:
        tmp.write_text(json.dumps({"passphrase": clean}, indent=2), encoding="utf-8")
        _fix_posix_ownership_and_mode(tmp, 0o600)
        os.replace(tmp, path)
        _fix_posix_ownership_and_mode(path, 0o600)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def parse_gdb_passphrase(output: str) -> str | None:
    """Parse 32-byte hex passphrase from GDB (`x/32bx`) or LLDB (`memory read`) output."""
    parsed = parse_lldb_passphrase(output)
    if parsed:
        return parsed
    hex_bytes: list[str] = []
    for line in (output or "").splitlines():
        m = re.match(r"\s*0x[0-9a-fA-F]+[^:]*:\s+((?:0x[0-9a-fA-F]{2}\s*)+)$", line)
        if m:
            hex_bytes.extend(re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))
    if len(hex_bytes) >= KEY_SZ:
        return "".join(hex_bytes[:KEY_SZ]).lower()
    return None


def check_linux_environment(
    state_dir: Path | None = None,
    account: str = "",
    account_dir: str = "",
) -> dict[str, Any]:
    """Inspect Linux prerequisites without modifying files or printing secrets."""
    accounts = discover_all_wechat_account_dirs()
    effective_account = (account or os.environ.get("WECHAT_ACCOUNT", "")).strip()
    effective_account_dir = (account_dir or os.environ.get("WECHAT_ACCOUNT_DIR", "")).strip()
    acct = discover_wechat_account_dir(
        effective_account_dir,
        account=effective_account,
    )
    pids = [pid for pid, _ in _linux_find_wechat_pids()]
    ptrace_scope = _linux_read_ptrace_scope()
    gdb_path = shutil.which("gdb") or ""
    lldb_path = shutil.which("lldb") or ""
    base_state = (state_dir or (_effective_user_home() / ".wechat-readonly-mcp")).expanduser().resolve(strict=False)
    effective_state: Path | None = None
    if acct is not None:
        effective_state = resolve_account_state_dir(
            base_state,
            acct.name,
            effective_account,
            configured_dir=effective_account_dir,
            account_dir=acct,
        )
        effective_state = validate_state_dir_outside_wechat(effective_state, acct)
    elif not effective_account and not effective_account_dir:
        effective_state = base_state
    notes: list[str] = []
    if (effective_account or effective_account_dir) and acct is None:
        notes.append("Requested WeChat account was not discovered; refusing to inspect shared global cache.")
    if ptrace_scope is not None and ptrace_scope != 0:
        notes.append(
            f"kernel.yama.ptrace_scope={ptrace_scope}: run `sudo python3 scripts/linux_setup_keys.py` once "
            "(future MCP reads run non-root)."
        )
    elif ptrace_scope == 0:
        notes.append("ptrace_scope=0: non-root read-only /proc memory scan is permitted.")
    if not gdb_path and not lldb_path:
        notes.append("Neither gdb nor lldb found (optional: only needed if WeChat 4.1+ requires PBKDF2 passphrase capture).")

    return {
        "platform": sys.platform,
        "arch": platform.machine(),
        "wechat_running": bool(pids),
        "wechat_pids": pids,
        "account_dir": str(acct) if acct else "",
        "state_dir": str(effective_state) if effective_state is not None else "",
        "available_accounts": accounts,
        "ptrace_scope": ptrace_scope,
        "gdb_available": bool(gdb_path),
        "gdb_path": gdb_path,
        "lldb_available": bool(lldb_path),
        "lldb_path": lldb_path,
        "passphrase_cached": (load_linux_passphrase(effective_state) is not None) if effective_state is not None else False,
        "all_keys_cached": (effective_state / "all_keys.json").is_file() if effective_state is not None else False,
        "notes": notes,
    }


def capture_linux_passphrase_debugger(
    timeout: int = 180,
    *,
    target_pid: int | None = None,
) -> str:
    """Attach GDB (or LLDB fallback) read-only to PKCS5_PBKDF2_HMAC on Linux to capture 32-byte SQLCipher passphrase."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux debugger passphrase capture requires Linux")
    gdb_bin = shutil.which("gdb")
    lldb_bin = shutil.which("lldb")
    if not gdb_bin and not lldb_bin:
        raise RuntimeError("Neither `gdb` nor `lldb` found. Install gdb (`sudo apt install gdb`) and retry.")

    pids = [pid for pid, _ in _linux_find_wechat_pids(target_pid=target_pid)]
    if not pids:
        raise RuntimeError("Linux WeChat 4.x is not running. Launch WeChat before starting capture.")
    pid = pids[0]
    is_arm = platform.machine().lower() in ("arm64", "aarch64")

    if gdb_bin:
        # OpenSSL PKCS5_PBKDF2_HMAC(const char *pass, int passlen, ...)
        # System V AMD64 ABI: rdi=pass, esi=passlen | AArch64 ABI: x0=pass, w1=passlen
        pw_reg, len_reg = ("$x0", "$w1") if is_arm else ("$rdi", "$esi")
        script = (
            "set pagination off\n"
            "set confirm off\n"
            "set breakpoint pending on\n"
            f"attach {pid}\n"
            f"break PKCS5_PBKDF2_HMAC if {len_reg} == 32\n"
            "commands 1\n"
            "silent\n"
            f"x/32bx {pw_reg}\n"
            "detach\n"
            "quit\n"
            "end\n"
            "continue\n"
        )
        fd, sp = tempfile.mkstemp(suffix=".gdb", prefix="wxro_cap_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(script)
        cmd = [gdb_bin, "-q", "-batch", "-x", sp]
    else:
        pw_reg, len_reg = ("x0", "x1") if is_arm else ("rdi", "rsi")
        script = (
            "settings set target.preload-symbols false\n"
            f"process attach -p {pid}\n"
            f"breakpoint set -n PKCS5_PBKDF2_HMAC -c '${len_reg} == 32'\n"
            "breakpoint command add 1\n"
            f"memory read --size 1 --count 32 --format x ${pw_reg}\n"
            "detach\n"
            "quit\n"
            "DONE\n"
            "process continue\n"
        )
        fd, sp = tempfile.mkstemp(suffix=".lldb", prefix="wxro_cap_")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(script)
        cmd = ["bash", "-c", f"( cat '{sp}'; sleep {int(timeout)} ) | TERM=dumb {lldb_bin}"]

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    buf = ""
    deadline = time.time() + max(10, int(timeout))
    try:
        while time.time() < deadline:
            if proc.stdout is None:
                break
            r, _, _ = select.select([proc.stdout], [], [], 2.0)
            if r:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    continue
                buf += line
                if parse_gdb_passphrase(buf):
                    break
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            os.unlink(sp)
        except OSError:
            pass

    ph = parse_gdb_passphrase(buf)
    if ph:
        return ph
    raise RuntimeError(
        "Timed out waiting for PKCS5_PBKDF2_HMAC breakpoint on Linux. "
        "Sign out and log back in to WeChat while capture is running, or import keys via `--import-keys`."
    )


def extract_linux_db_keys(
    db_dir: str,
    output_path: Path,
    *,
    allow_interactive_debugger: bool = False,
    timeout: int = 180,
    passphrase_hex: str = "",
    target_pid: int | None = None,
) -> dict[str, Any]:
    """4-tier Linux WeChat 4.x read-only key derivation & extraction pipeline."""
    t0 = time.time()
    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"No WeChat SQLCipher .db files found under: {db_dir}")

    state_dir = output_path.parent

    # Tier 1: Verify existing cached all_keys.json (zero privileges required)
    if output_path.is_file() and not passphrase_hex:
        try:
            existing = strip_key_metadata(json.loads(output_path.read_text(encoding="utf-8")))
            if existing and all(
                (info := normalize_key_lookup(existing, rel)) is not None
                and verify_enc_key(bytes.fromhex(info["enc_key"]), page1, allow_v3_fallback=False)
                for rel, _fp, _sz, _salt, page1 in db_files
            ):
                final_keys, had_unreadable = _prune_deleted_cached_keys(existing, db_dir, db_files, output_path)
                return {
                    "matched": len(db_files),
                    "total": len(db_files),
                    "unreadable_cached": had_unreadable,
                    "elapsed_sec": round(time.time() - t0, 2),
                    "source": "cached_keys",
                    "keys": final_keys,
                }
        except Exception:
            pass

    # Tier 2: Offline PBKDF2-HMAC-SHA512 derivation from provided or saved passphrase (non-root forever!)
    ph = (passphrase_hex or "").strip().lower() or (load_linux_passphrase(state_dir) or "")
    if ph:
        key_map = derive_keys_from_passphrase(ph, db_files, salt_to_dbs)
        if key_map:
            if passphrase_hex:
                save_linux_passphrase(ph, state_dir)
            verified_rels: list[str] = []
            result = _write_keys_file(db_files, key_map, output_path, db_dir=db_dir, verified_rels_out=verified_rels)
            return {
                "matched": len(verified_rels),
                "total": len(db_files),
                "elapsed_sec": round(time.time() - t0, 2),
                "source": "pbkdf2_passphrase",
                "keys": result,
            }

    # Tier 3: Live read-only `/proc/<pid>/maps` + `process_vm_readv` scan (works non-root if ptrace_scope==0, or under sudo)
    if sys.platform.startswith("linux"):
        try:
            key_map = scan_linux_memory_keys(db_files, salt_to_dbs, target_pid=target_pid)
            if key_map:
                verified_rels = []
                result = _write_keys_file(db_files, key_map, output_path, db_dir=db_dir, verified_rels_out=verified_rels)
                return {
                    "matched": len(verified_rels),
                    "total": len(db_files),
                    "elapsed_sec": round(time.time() - t0, 2),
                    "source": "linux_memory_scan",
                    "keys": result,
                }
        except PermissionError:
            if not allow_interactive_debugger:
                raise
        except Exception:
            pass

    # Tier 4: Interactive GDB/LLDB PKCS5_PBKDF2_HMAC capture (WeChat 4.1+; CLI helper only)
    if sys.platform.startswith("linux") and allow_interactive_debugger:
        captured = capture_linux_passphrase_debugger(timeout=timeout, target_pid=target_pid)
        save_linux_passphrase(captured, state_dir)
        key_map = derive_keys_from_passphrase(captured, db_files, salt_to_dbs)
        if not key_map:
            raise RuntimeError("Captured passphrase did not verify against any local Linux WeChat 4.x database.")
        verified_rels = []
        result = _write_keys_file(db_files, key_map, output_path, db_dir=db_dir, verified_rels_out=verified_rels)
        return {
            "matched": len(verified_rels),
            "total": len(db_files),
            "elapsed_sec": round(time.time() - t0, 2),
            "source": "linux_debugger_pbkdf2",
            "keys": result,
        }

    raise RuntimeError(
        "Linux WeChat 4.x database keys are not initialized yet (or ptrace is restricted). "
        "Run once in Terminal: `sudo python3 scripts/linux_setup_keys.py` "
        "(or import keys offline via `--import-keys`)."
    )


def check_windows_environment(
    state_dir: Path | None = None,
    account: str = "",
    account_dir: str = "",
) -> dict[str, Any]:
    """Inspect Windows WeChat 4.x prerequisites without modifying files or printing secrets."""
    candidate_roots = _candidate_xwechat_roots()
    accounts = discover_all_wechat_account_dirs()
    effective_account = (account or os.environ.get("WECHAT_ACCOUNT", "")).strip()
    effective_account_dir = (account_dir or os.environ.get("WECHAT_ACCOUNT_DIR", "")).strip()
    acct = discover_wechat_account_dir(
        effective_account_dir,
        account=effective_account,
    )
    weixin_pids = _get_weixin_pids()
    legacy_pids = _get_legacy_wechat3_pids()
    pid_details: list[dict[str, Any]] = []
    access_denied_any = False
    for pid, mem_kb in weixin_pids:
        can_open = False
        open_err = 0
        if os.name == "nt" and _kernel32 is not None:
            _win_set_last_error(0)
            h = _kernel32.OpenProcess(0x0410, False, pid)
            if h:
                can_open = True
                _kernel32.CloseHandle(h)
            else:
                open_err = _win_get_last_error()
                if open_err == _WIN_ERROR_ACCESS_DENIED:
                    access_denied_any = True
        pid_details.append(
            {
                "pid": pid,
                "rss_mb": round(mem_kb / 1024.0, 1),
                "can_open": can_open,
                "open_error": open_err,
            }
        )

    base_state = (state_dir or default_state_dir()).expanduser().resolve(strict=False)
    effective_state: Path | None = None
    if acct is not None:
        effective_state = resolve_account_state_dir(
            base_state,
            acct.name,
            effective_account,
            configured_dir=effective_account_dir,
            account_dir=acct,
        )
        effective_state = validate_state_dir_outside_wechat(effective_state, acct)
    elif not effective_account and not effective_account_dir:
        effective_state = base_state
    keys_path = (effective_state / "all_keys.json") if effective_state is not None else None
    all_keys_cached = bool(keys_path is not None and keys_path.is_file())
    db_count = 0
    cached_keys_total = 0
    cached_keys_valid = 0
    if all_keys_cached and keys_path is not None:
        try:
            cached_keys_total = len(strip_key_metadata(json.loads(keys_path.read_text(encoding="utf-8"))))
        except Exception:
            cached_keys_total = 0
    if acct and (acct / "db_storage").is_dir():
        db_files, _ = collect_db_files(str(acct / "db_storage"))
        db_count = len(db_files)
        if all_keys_cached and keys_path is not None and db_files:
            try:
                loaded = strip_key_metadata(json.loads(keys_path.read_text(encoding="utf-8")))
                for rel, _fp, _sz, _sh, p1 in db_files:
                    info = normalize_key_lookup(loaded, rel)
                    if not info:
                        continue
                    khex = str(info.get("enc_key", "")).strip().lower()
                    if re.fullmatch(r"[0-9a-f]{64}", khex) and verify_enc_key(
                        bytes.fromhex(khex), p1, allow_v3_fallback=False
                    ):
                        cached_keys_valid += 1
            except Exception:
                pass

    notes: list[str] = []
    if not weixin_pids:
        if legacy_pids:
            notes.append(
                "Detected WeChat 3.x (WeChat.exe), not WeChat 4.x (Weixin.exe). "
                "WeChat Readonly MCP requires WeChat 4.x."
            )
        else:
            notes.append("Weixin.exe is not running. Launch and log in to WeChat 4.x first.")
    if access_denied_any:
        notes.append(
            "OpenProcess returned ERROR_ACCESS_DENIED (5) for at least one Weixin.exe process. "
            "WeChat is likely running as Administrator (common right after an update) or blocked by security software. "
            "Quit and relaunch WeChat normally (non-Admin), or run `python scripts/windows_setup_keys.py` as Administrator once."
        )
    if not acct:
        legacy_dir = Path.home() / "Documents" / "WeChat Files"
        if legacy_dir.is_dir():
            notes.append(
                "No WeChat 4.x `xwechat_files` directory found (only legacy `WeChat Files` for 3.x was seen). "
                "Upgrade to WeChat 4.x or pass `--account-dir` / `WECHAT_ACCOUNT_DIR` if stored elsewhere."
            )
        else:
            notes.append(
                "No WeChat 4.x `xwechat_files/<wxid>/db_storage` folder discovered. "
                "If you moved WeChat's storage folder, pass `--account-dir <path>` or set `WECHAT_ACCOUNT_DIR`."
            )
    elif db_count > 0 and cached_keys_valid == 0:
        notes.append("No verified cached keys yet. Run `python scripts/windows_setup_keys.py` to unlock and pre-warm keys.")

    return {
        "platform": sys.platform,
        "arch": platform.machine(),
        "is_admin": _windows_is_admin(),
        "wechat_running": bool(weixin_pids),
        "wechat_pids": pid_details,
        "legacy_wechat3_running": bool(legacy_pids),
        "discovered_xwechat_roots": [str(r) for r in candidate_roots if r.is_dir()],
        "account_dir": str(acct) if acct else "",
        "available_accounts": accounts,
        "db_count": db_count,
        "state_dir": str(effective_state) if effective_state is not None else "",
        "all_keys_cached": all_keys_cached,
        "cached_keys_total": cached_keys_total,
        "cached_keys_valid": cached_keys_valid,
        "notes": notes,
    }


def _scan_windows_salt_anchored_chunk(
    chunk: bytes,
    remaining: set[str],
    salt_bytes_map: dict[str, bytes],
    salt_to_page1: dict[str, bytes],
    seen_cands: set[tuple[str, str | None]],
    key_map: dict[str, str],
) -> int:
    """Scan a memory chunk for WeChat 4.0.x raw `x'<hex>'` literals and salt-anchored 32-byte keys."""
    matched = 0
    for m in WINDOWS_CONFIG_LITERAL_RE.finditer(chunk):
        run = m.group(1).decode("ascii").lower()
        if len(run) < 64:
            continue
        khex = run[:64]
        esalt = run[64:96] if len(run) >= 96 else None
        cand = (khex, esalt)
        if cand in seen_cands:
            continue
        seen_cands.add(cand)
        kbytes = bytes.fromhex(khex)
        if not _probable_key(kbytes):
            continue
        targets = [esalt] if (esalt and esalt in remaining) else list(remaining)
        for sh in targets:
            if verify_enc_key(kbytes, salt_to_page1[sh], allow_v3_fallback=False):
                key_map[sh] = khex
                remaining.discard(sh)
                matched += 1
                break

    if not remaining:
        return matched

    for sh in list(remaining):
        sb = salt_bytes_map[sh]
        pos = chunk.find(sb)
        while pos >= 0 and sh in remaining:
            w_start = max(0, (pos - 128) & ~7)
            w_end = min(len(chunk) - KEY_SZ, pos + 128)
            cand_offsets = list(range(w_start, w_end + 1, 8))
            for rel_off in (-32, -48, -64, 16, 24, 32):
                off = pos + rel_off
                if 0 <= off <= len(chunk) - KEY_SZ and off not in cand_offsets:
                    cand_offsets.append(off)
            for off in cand_offsets:
                kbytes = chunk[off : off + KEY_SZ]
                if not _probable_key(kbytes):
                    continue
                khex = kbytes.hex()
                cand = (khex, sh)
                if cand in seen_cands:
                    continue
                seen_cands.add(cand)
                if verify_enc_key(kbytes, salt_to_page1[sh], allow_v3_fallback=False):
                    key_map[sh] = khex
                    remaining.discard(sh)
                    matched += 1
                    break
            pos = chunk.find(sb, pos + 16)
    return matched


def extract_windows_db_keys(
    db_dir: str,
    output_path: Path,
    *,
    target_pid: int | None = None,
    merge_existing: bool = True,
) -> dict[str, Any]:
    """Fast, resilient 3-phase read-only Windows DB key scanner for WeChat 4.0+/4.1+/4.2+."""
    t0 = time.time()
    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"No WeChat 4.x SQLCipher .db files found under: {db_dir}")

    pids = _get_weixin_pids(target_pid=target_pid)
    if not pids:
        legacy = _get_legacy_wechat3_pids()
        if legacy:
            raise RuntimeError(
                "Weixin.exe (WeChat 4.x) is not running, while legacy WeChat.exe (WeChat 3.x) was detected. "
                "WeChat Readonly MCP requires WeChat 4.x."
            )
        raise RuntimeError("Weixin.exe is not running; open and log in to WeChat 4.x first to extract keys.")

    salt_to_page1: dict[str, bytes] = {}
    for _rel, _fp, _sz, sh, p1 in db_files:
        salt_to_page1.setdefault(sh, p1)

    key_map: dict[str, str] = {}
    remaining = set(salt_to_dbs.keys())
    seen_cands: set[tuple[str, str | None]] = set()
    access_denied_pids: list[int] = []
    opened_pids: list[int] = []
    cfg_ptrs_by_pid: dict[int, list[int]] = {}
    total_needles = 0
    source = "windows_config_cipher"

    def _verify_decoded_blob(blob: bytes, *, try_plain: bool = False) -> int:
        matched_now = 0
        candidates_bufs = [_xor_repeat(blob, WINDOWS_CONFIG_XOR_MASK)]
        if try_plain:
            candidates_bufs.append(blob)
        for buf in candidates_bufs:
            for m in WINDOWS_CONFIG_LITERAL_RE.finditer(buf):
                run = m.group(1).decode("ascii").lower()
                if len(run) < 64:
                    continue
                khex = run[:64]
                esalt = run[64:96] if len(run) >= 96 else None
                cand = (khex, esalt)
                if cand in seen_cands:
                    continue
                seen_cands.add(cand)
                kbytes = bytes.fromhex(khex)
                if not _probable_key(kbytes):
                    continue
                targets = [esalt] if (esalt and esalt in remaining) else list(remaining)
                for sh in targets:
                    if verify_enc_key(kbytes, salt_to_page1[sh], allow_v3_fallback=False):
                        key_map[sh] = khex
                        remaining.discard(sh)
                        matched_now += 1
                        break
        return matched_now

    def _scan_config_cipher_in_regions(
        h: Any,
        needle_regions: list[tuple[int, int]],
        node_regions: list[tuple[int, int]],
        pid_cfg_ptrs: list[int],
        pid_cfg_seen: set[int],
    ) -> int:
        needle_addrs: set[int] = set()
        for base, size in needle_regions:
            for c_base, data in _iter_win_region_chunks(h, base, size, overlap=64):
                pos = data.find(WINDOWS_CONFIG_CIPHER_NAME)
                while pos >= 0:
                    needle_addrs.add(c_base + pos)
                    pos = data.find(WINDOWS_CONFIG_CIPHER_NAME, pos + 1)
        if not needle_addrs:
            return 0
        patterns = [
            struct.pack("<Q", a) + struct.pack("<Q", len(WINDOWS_CONFIG_CIPHER_NAME))
            for a in needle_addrs
        ]
        for base, size in node_regions:
            if not remaining:
                break
            for c_base, data in _iter_win_region_chunks(h, base, size, overlap=64):
                if not remaining:
                    break
                for pat in patterns:
                    pos = data.find(pat)
                    while pos >= 0:
                        node_addr = c_base + pos - 0x10
                        if node_addr >= 0x10000:
                            node = _read_proc_mem(h, node_addr, 0x50)
                            if node and len(node) >= 0x40:
                                if (
                                    _u64(node, 0x10) in needle_addrs
                                    and _u64(node, 0x18) == len(WINDOWS_CONFIG_CIPHER_NAME)
                                ):
                                    cfg_ptr = _u64(node, 0x28)
                                    if 0x10000 <= cfg_ptr < WINDOWS_MAX_USER_ADDRESS:
                                        if cfg_ptr not in pid_cfg_seen:
                                            pid_cfg_seen.add(cfg_ptr)
                                            pid_cfg_ptrs.append(cfg_ptr)
                                        obj = _read_proc_mem(h, cfg_ptr + 0x88, 0x28)
                                        if obj and len(obj) >= 0x18:
                                            dptr = _u64(obj, 0x8)
                                            dlen = _u64(obj, 0x10)
                                            if (
                                                0 < dlen <= WINDOWS_CONFIG_BLOB_MAX
                                                and 0x10000 <= dptr < WINDOWS_MAX_USER_ADDRESS
                                            ):
                                                blob = _read_proc_mem(h, dptr, int(dlen))
                                                if blob and len(blob) == dlen:
                                                    _verify_decoded_blob(blob, try_plain=False)
                        pos = data.find(pat, pos + 1)
        return len(needle_addrs)

    # Phase 1 (Fast Path — ~1.2-1.5s): MEM_IMAGE+PAGE_READONLY needles -> MEM_PRIVATE+writable nodes (+0x88)
    for pid, _mem_kb in pids:
        if not remaining:
            break
        _win_set_last_error(0)
        h = _kernel32.OpenProcess(0x0410, False, pid)
        if not h:
            if _win_get_last_error() == _WIN_ERROR_ACCESS_DENIED:
                access_denied_pids.append(pid)
            continue
        opened_pids.append(pid)
        pid_cfg_ptrs: list[int] = []
        pid_cfg_seen: set[int] = set()
        try:
            regs = _enum_proc_regions_detailed(h)
            img_ro = [(b, s) for b, s, p, t in regs if t == _WIN_MEM_IMAGE and p == 0x02]
            priv_rw = [(b, s) for b, s, p, t in regs if t == _WIN_MEM_PRIVATE and p in _WIN_WRITABLE_PROTECTS]
            total_needles += _scan_config_cipher_in_regions(h, img_ro, priv_rw, pid_cfg_ptrs, pid_cfg_seen)
        finally:
            _kernel32.CloseHandle(h)
        if pid_cfg_ptrs:
            cfg_ptrs_by_pid[pid] = pid_cfg_ptrs

    # Phase 2a (Struct Offset Drift Probe — runs ONLY if Phase 1 found cfg_ptrs but matched 0 keys)
    if not key_map and cfg_ptrs_by_pid:
        for pid, cfg_ptrs in cfg_ptrs_by_pid.items():
            if not remaining:
                break
            h = _kernel32.OpenProcess(0x0410, False, pid)
            if not h:
                continue
            try:
                for cfg_ptr in cfg_ptrs:
                    if not remaining:
                        break
                    block = _read_proc_mem(h, cfg_ptr + 0x40, 0xE0)
                    if not block or len(block) < 0x20:
                        continue
                    for rel_off in range(0, len(block) - 0x18 + 1, 8):
                        abs_off = 0x40 + rel_off
                        if abs_off == 0x88:
                            continue
                        dptr = _u64(block, rel_off + 0x8)
                        dlen = _u64(block, rel_off + 0x10)
                        if 0 < dlen <= WINDOWS_CONFIG_BLOB_MAX and 0x10000 <= dptr < WINDOWS_MAX_USER_ADDRESS:
                            blob = _read_proc_mem(h, dptr, int(dlen))
                            if blob and len(blob) == dlen:
                                if _verify_decoded_blob(blob, try_plain=True) > 0:
                                    source = "windows_config_cipher_offset_probe"
            finally:
                _kernel32.CloseHandle(h)

    # Phase 2b (Broader Region Fallback — runs ONLY if Phase 1+2a matched 0 keys and needles were missed in img_ro)
    if not key_map and opened_pids and total_needles == 0:
        for pid in opened_pids[:2]:
            if not remaining:
                break
            h = _kernel32.OpenProcess(0x0410, False, pid)
            if not h:
                continue
            pid_cfg_ptrs = []
            pid_cfg_seen = set()
            try:
                regs = _enum_proc_regions_detailed(h)
                broad_needle_regs = [(b, s) for b, s, p, t in regs if not (t == _WIN_MEM_IMAGE and p == 0x02)]
                all_node_regs = [(b, s) for b, s, _p, _t in regs]
                n_found = _scan_config_cipher_in_regions(
                    h, broad_needle_regs, all_node_regs, pid_cfg_ptrs, pid_cfg_seen
                )
                total_needles += n_found
                if key_map:
                    source = "windows_config_cipher_broad"
                elif pid_cfg_ptrs:
                    for cfg_ptr in pid_cfg_ptrs:
                        block = _read_proc_mem(h, cfg_ptr + 0x40, 0xE0)
                        if not block or len(block) < 0x20:
                            continue
                        for rel_off in range(0, len(block) - 0x18 + 1, 8):
                            dptr = _u64(block, rel_off + 0x8)
                            dlen = _u64(block, rel_off + 0x10)
                            if 0 < dlen <= WINDOWS_CONFIG_BLOB_MAX and 0x10000 <= dptr < WINDOWS_MAX_USER_ADDRESS:
                                blob = _read_proc_mem(h, dptr, int(dlen))
                                if blob and len(blob) == dlen and _verify_decoded_blob(blob, try_plain=True) > 0:
                                    source = "windows_config_cipher_broad"
            finally:
                _kernel32.CloseHandle(h)

    # Phase 3 (WeChat 4.0.x Raw Literal & Salt-Anchored Fallback — runs ONLY if Phases 1 & 2 matched 0 keys)
    if not key_map and opened_pids:
        salt_bytes_map = {sh: bytes.fromhex(sh) for sh in remaining}
        for pid in opened_pids[:2]:
            if not remaining:
                break
            h = _kernel32.OpenProcess(0x0410, False, pid)
            if not h:
                continue
            try:
                regs = _enum_proc_regions_detailed(h)
                priv_rw = [(b, s) for b, s, p, t in regs if t == _WIN_MEM_PRIVATE and p in _WIN_WRITABLE_PROTECTS]
                for base, size in priv_rw:
                    if not remaining:
                        break
                    for _c_base, chunk in _iter_win_region_chunks(h, base, size, chunk_size=8 * 1024 * 1024, overlap=256):
                        if not remaining:
                            break
                        if _scan_windows_salt_anchored_chunk(
                            chunk, remaining, salt_bytes_map, salt_to_page1, seen_cands, key_map
                        ) > 0:
                            source = "windows_raw_memory_fallback"
            finally:
                _kernel32.CloseHandle(h)

    # Preserve verified keys for dormant/unopened DBs from existing all_keys.json
    if merge_existing:
        need_merge = [
            row
            for row in db_files
            if not (
                (cand := str(key_map.get(row[0]) or key_map.get(row[3]) or "").strip().lower())
                and re.fullmatch(r"[0-9a-f]{64}", cand)
                and verify_enc_key(bytes.fromhex(cand), row[4], allow_v3_fallback=False)
            )
        ]
        if need_merge:
            existing = _load_existing_keys_strict_io(output_path)
            for rel, _fp, _sz, sh, p1 in need_merge:
                info = normalize_key_lookup(existing, rel)
                if not info:
                    continue
                khex = str(info.get("enc_key", "")).strip().lower()
                if re.fullmatch(r"[0-9a-f]{64}", khex) and verify_enc_key(
                    bytes.fromhex(khex), p1, allow_v3_fallback=False
                ):
                    key_map[rel] = khex
                    remaining.discard(sh)

    if not key_map:
        if not opened_pids and access_denied_pids:
            raise PermissionError(
                f"OpenProcess(0x0410) was denied (ERROR_ACCESS_DENIED) for Weixin.exe PID(s) {access_denied_pids}. "
                "This usually happens when WeChat was started as Administrator (e.g. right after an update) "
                "or when security software blocks read-only process memory reads. "
                "Quit and relaunch WeChat normally (non-Admin), or run `python scripts/windows_setup_keys.py` "
                "from an Administrator terminal once."
            )
        total_cfg = sum(len(v) for v in cfg_ptrs_by_pid.values())
        raise RuntimeError(
            f"No WeChat 4.x database keys matched across {len(opened_pids)} Weixin.exe process(es) "
            f"(needles={total_needles}, config_nodes={total_cfg}, dbs={len(db_files)}). "
            "Confirm that: (1) WeChat 4.x is fully logged in past the QR screen, "
            "(2) the discovered account directory matches the logged-in account "
            "(run `python scripts/windows_setup_keys.py --check` or pass `--account-dir`), and "
            "(3) no security tool is blocking read-only memory reads."
        )

    verified_rels: list[str] = []
    result = _write_keys_file(db_files, key_map, output_path, db_dir=db_dir, verified_rels_out=verified_rels)
    verified_set = set(verified_rels)
    unmatched_dbs = [rel for rel, _fp, _sz, _sh, _p1 in db_files if rel not in verified_set]
    return {
        "matched": len(verified_rels),
        "total": len(db_files),
        "unmatched_dbs": unmatched_dbs,
        "elapsed_sec": round(time.time() - t0, 2),
        "source": source,
        "access_denied_pids": access_denied_pids,
        "keys": result,
    }


def extract_all_db_keys(
    db_dir: str,
    output_path: Path,
    *,
    target_pid: int | None = None,
) -> dict[str, Any]:
    """Cross-platform read-only DB key extraction: Windows Config.Cipher, macOS PBKDF2/Mach VM, or Linux /proc + PBKDF2."""
    if sys.platform == "darwin":
        return extract_macos_db_keys(db_dir, output_path, allow_interactive_lldb=False)
    if sys.platform.startswith("linux"):
        return extract_linux_db_keys(db_dir, output_path, allow_interactive_debugger=False, target_pid=target_pid)
    if os.name != "nt":
        raise RuntimeError(f"Unsupported platform for automatic key extraction: {sys.platform}")
    return extract_windows_db_keys(db_dir, output_path, target_pid=target_pid)


# ============================================================
# WeChat .dat Image Decoder (Legacy XOR, V1 AES+XOR, V2 AES+XOR)
# ============================================================

def _detect_image_ext(data: bytes) -> str | None:
    for magic, ext in IMAGE_MAGICS:
        if data.startswith(magic):
            if ext == ".webp" and (len(data) < 12 or data[8:12] != b"WEBP"):
                continue
            return ext
    return None


def _unpad_pkcs7(data: bytes) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= 16 and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def _decode_wxgf_to_jpeg(data: bytes) -> bytes | None:
    """Decode WeChat WXGF (HEVC Annex-B container) into standard JPEG bytes."""
    import io

    idx = data.find(b"\x00\x00\x00\x01\x40\x01")
    if idx < 0:
        idx = data.find(b"\x00\x00\x00\x01\x42\x01")
    if idx < 0:
        idx = data.find(b"\x00\x00\x00\x01")
    if idx < 0:
        return None
    hevc = data[idx:]
    try:
        import av

        container = av.open(io.BytesIO(hevc), format="hevc")
        try:
            for frame in container.decode(video=0):
                img = frame.to_image()
                if img.mode not in ("RGB", "L"):
                    img = img.convert("RGB")
                buf = io.BytesIO()
                img.save(buf, format="JPEG", quality=95)
                return buf.getvalue()
        finally:
            container.close()
    except Exception:
        pass
    # Fallback to system ffmpeg if available
    ffmpeg_bin = shutil.which("ffmpeg")
    if ffmpeg_bin:
        try:
            proc = subprocess.run(
                [ffmpeg_bin, "-hide_banner", "-loglevel", "error", "-f", "hevc", "-i", "pipe:0", "-frames:v", "1", "-f", "image2pipe", "-vcodec", "mjpeg", "pipe:1"],
                input=hevc,
                capture_output=True,
                timeout=15,
            )
            if proc.returncode == 0 and proc.stdout.startswith(b"\xff\xd8\xff"):
                return proc.stdout
        except Exception:
            pass
    return None


def _finalize_image_bytes(img: bytes, ext: str) -> tuple[bytes, str] | None:
    """Convert WXGF -> JPEG and validate standard image integrity via Pillow when available."""
    import io

    if ext == ".wxgf":
        jpg = _decode_wxgf_to_jpeg(img)
        if not jpg:
            return None
        img, ext = jpg, ".jpg"
    try:
        from PIL import Image

        with Image.open(io.BytesIO(img)) as im:
            im.verify()
    except ImportError:
        pass
    except Exception:
        return None
    return img, ext


def _decrypt_v4_dat(raw: bytes, aes_key: bytes, xor_key: int) -> tuple[bytes, str] | None:
    if len(raw) < 15:
        return None
    aes_size, xor_size = struct.unpack("<II", raw[6:14])
    # Header is 15 bytes (6 magic + 4 aes_size + 4 xor_size + 1 byte)
    aes_padded = ((aes_size // 16) + 1) * 16 if aes_size > 0 else 0
    off = 15
    if off + aes_padded > len(raw):
        return None

    out = bytearray()
    if aes_padded > 0:
        dec = AES.new(aes_key, AES.MODE_ECB).decrypt(raw[off: off + aes_padded])
        out.extend(_unpad_pkcs7(dec))
        off += aes_padded

    mid_end = len(raw) - xor_size
    if mid_end > off:
        out.extend(raw[off:mid_end])
        off = mid_end

    if xor_size > 0 and off < len(raw):
        tail = raw[off:]
        out.extend(bytes(b ^ xor_key for b in tail))

    img = bytes(out)
    ext = _detect_image_ext(img)
    if ext:
        return img, ext
    return None


def _guess_xor_key_from_dat(raw: bytes) -> int:
    if len(raw) >= 2:
        k1 = raw[-2] ^ 0xFF
        k2 = raw[-1] ^ 0xD9
        if k1 == k2:
            return k1
    return 0x1C


def _kvcomm_search_roots(account_dir: Path | None = None) -> list[Path]:
    """Return platform-appropriate directories containing WeChat 4.x kvcomm `key_*_*.statistic` files."""
    roots: list[Path] = []
    if account_dir is not None:
        roots.extend([account_dir, account_dir.parent])
    home = _effective_user_home()
    if sys.platform == "darwin":
        container = home / "Library" / "Containers" / "com.tencent.xinWeChat" / "Data"
        roots.extend(
            [
                container / "Documents" / "xwechat_files",
                container / "Library" / "Application Support" / "com.tencent.xinWeChat",
                container / "Library" / "Caches" / "com.tencent.xinWeChat",
            ]
        )
    elif sys.platform.startswith("linux"):
        roots.extend(
            [
                home / ".xwechat",
                home / ".local" / "share" / "xwechat",
                home / ".config" / "xwechat",
                home / ".var" / "app" / "com.tencent.WeChat" / ".xwechat",
                home / ".var" / "app" / "com.tencent.WeChat" / "config" / "xwechat",
                home / ".var" / "app" / "com.tencent.WeChat" / "data" / "xwechat",
                home / "snap" / "wechat" / "current" / ".xwechat",
            ]
        )
    else:
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            roots.append(Path(appdata) / "Tencent" / "xwechat")
        roots.append(Path.home() / "AppData" / "Roaming" / "Tencent" / "xwechat")

    deduped: list[Path] = []
    seen: set[Path] = set()
    for r in roots:
        if r not in seen:
            seen.add(r)
            deduped.append(r)
    return deduped


def derive_v2_image_keys_from_kvcomm(
    self_wxid: str,
    sample_dat_bytes: bytes,
    *,
    account_dir: Path | None = None,
    extra_roots: list[Path] | None = None,
) -> tuple[str, int] | None:
    """Offline read-only V2 image key derivation from WeChat 4.x kvcomm statistic filenames (Windows & macOS)."""
    if not self_wxid or not sample_dat_bytes.startswith(V2_MAGIC) or len(sample_dat_bytes) < 31:
        return None
    roots = list(extra_roots) if extra_roots is not None else _kvcomm_search_roots(account_dir)
    codes: list[int] = []
    seen_codes: set[int] = set()
    for root in roots:
        if not root or not root.is_dir():
            continue
        try:
            for p in root.rglob("key_*_*.statistic"):
                m = re.match(r"key_(\d+)_", p.name)
                if m:
                    c = int(m.group(1))
                    if c > 0 and c not in seen_codes:
                        seen_codes.add(c)
                        codes.append(c)
        except OSError:
            continue
    if not codes:
        return None

    wxid_clean = re.sub(r"_[0-9a-fA-F]{4,}$", "", self_wxid)
    wxid_cands = list(dict.fromkeys([wxid_clean, self_wxid]))
    blk0 = sample_dat_bytes[15:31]
    for code in codes:
        xk = code & 0xFF
        for w in wxid_cands:
            k_str = hashlib.md5(f"{code}{w}".encode("utf-8")).hexdigest()[:16]
            k16 = k_str.encode("ascii")
            dec0 = AES.new(k16, AES.MODE_ECB).decrypt(blk0)
            if _detect_image_ext(dec0):
                res = _decrypt_v4_dat(sample_dat_bytes, k16, xk)
                if res and _finalize_image_bytes(res[0], res[1]):
                    return k_str, xk
    return None


def scan_v2_image_key_from_weixin(
    sample_dat_bytes: bytes,
    *,
    target_pid: int | None = None,
) -> tuple[str, int] | None:
    """Best-effort read-only scan of Weixin.exe for 16-byte V2 image AES key."""
    if os.name != "nt" or not sample_dat_bytes.startswith(V2_MAGIC) or len(sample_dat_bytes) < 31:
        return None
    blk0 = sample_dat_bytes[15:31]
    xor_k = _guess_xor_key_from_dat(sample_dat_bytes)
    pat = re.compile(rb"(?<![0-9a-zA-Z])[0-9a-f]{16,32}(?![0-9a-zA-Z])")
    seen: set[bytes] = set()
    for pid, _ in _get_weixin_pids(target_pid=target_pid)[:2]:
        h = _kernel32.OpenProcess(0x0410, False, pid)
        if not h:
            continue
        try:
            detailed = _enum_proc_regions_detailed(h)
            ordered = [
                (b, s) for b, s, p, t in detailed if t == _WIN_MEM_PRIVATE and p in _WIN_WRITABLE_PROTECTS
            ] + [
                (b, s) for b, s, p, t in detailed if not (t == _WIN_MEM_PRIVATE and p in _WIN_WRITABLE_PROTECTS)
            ]
            for base, size in ordered:
                if size > 150 * 1024 * 1024:
                    continue
                data = _read_proc_mem(h, base, size)
                if not data:
                    continue
                for m in pat.finditer(data):
                    k16 = m.group(0)[:16]
                    if k16 in seen:
                        continue
                    seen.add(k16)
                    dec = AES.new(k16, AES.MODE_ECB).decrypt(blk0)
                    if _detect_image_ext(dec):
                        res = _decrypt_v4_dat(sample_dat_bytes, k16, xor_k)
                        if res and _finalize_image_bytes(res[0], res[1]):
                            return k16.decode("ascii"), xor_k
        finally:
            _kernel32.CloseHandle(h)
    return None


def scan_v2_image_key_from_linux(
    sample_dat_bytes: bytes,
    *,
    target_pid: int | None = None,
    pids_override: list[int] | None = None,
) -> tuple[str, int] | None:
    """Best-effort read-only Linux `/proc` scan for 16-byte V2 image AES key (fallback when kvcomm is unavailable)."""
    if not sys.platform.startswith("linux") or not sample_dat_bytes.startswith(V2_MAGIC) or len(sample_dat_bytes) < 31:
        return None
    blk0 = sample_dat_bytes[15:31]
    xor_k = _guess_xor_key_from_dat(sample_dat_bytes)
    pat = re.compile(rb"(?<![0-9a-zA-Z])[0-9a-f]{16,32}(?![0-9a-zA-Z])")
    seen: set[bytes] = set()
    pids = (
        [int(p) for p in pids_override]
        if pids_override is not None
        else [pid for pid, _ in _linux_find_wechat_pids(target_pid=target_pid)[:2]]
    )
    for pid in pids:
        try:
            maps_text = Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        regions = _parse_proc_maps(maps_text, max_region_size=150 * 1024 * 1024)
        try:
            for _addr, data in _linux_iter_mem_chunks(pid, regions):
                for m in pat.finditer(data):
                    k16 = m.group(0)[:16]
                    if k16 in seen:
                        continue
                    seen.add(k16)
                    dec = AES.new(k16, AES.MODE_ECB).decrypt(blk0)
                    if _detect_image_ext(dec):
                        res = _decrypt_v4_dat(sample_dat_bytes, k16, xor_k)
                        if res and _finalize_image_bytes(res[0], res[1]):
                            return k16.decode("ascii"), xor_k
        except PermissionError:
            continue
    return None


def _image_resolution_tier(dat_path: Path) -> str:
    stem = dat_path.stem.lower()
    if stem.endswith("_h"):
        return "original_hd"
    if stem.endswith("_t"):
        return "thumbnail"
    return "standard"


def _probe_image_dimensions(path: Path) -> tuple[int, int] | None:
    try:
        from PIL import Image

        with Image.open(path) as im:
            return int(im.width), int(im.height)
    except Exception:
        return None


def _attach_decoded_image_meta(res: dict[str, Any], dat_path: Path, out_path: Path) -> dict[str, Any]:
    tier = _image_resolution_tier(dat_path)
    res["resolution_tier"] = tier
    try:
        res["size_bytes"] = out_path.stat().st_size
    except OSError:
        pass
    dims = _probe_image_dimensions(out_path)
    if dims:
        res["width"], res["height"] = dims
    if tier == "thumbnail":
        res["note"] = (
            "Decoded from WeChat local thumbnail (_t.dat). WeChat PC only downloads standard/HD "
            "images after you click to preview or click 'View Original' in WeChat."
        )
    return res


def decode_wechat_dat_image(
    dat_path: Path,
    cache_dir: Path,
    media_keys_path: Path,
    self_wxid: str = "",
    account_dir: Path | None = None,
    target_pid: int | None = None,
) -> dict[str, Any]:
    """Decode a WeChat .dat image (Legacy XOR, V1, V2, including WXGF/HEVC) into a cached readable image."""
    raw = dat_path.read_bytes()
    h = hashlib.md5(str(dat_path).encode("utf-8")).hexdigest()[:16]
    img_cache_dir = cache_dir / "decoded_images"
    img_cache_dir.mkdir(parents=True, exist_ok=True)
    tier = _image_resolution_tier(dat_path)

    # Check if already decoded
    for ext in (".jpg", ".png", ".gif", ".webp"):
        cached = img_cache_dir / f"{h}{ext}"
        if cached.exists() and cached.stat().st_size > 0:
            return _attach_decoded_image_meta(
                {"ok": True, "path": str(cached), "format": ext, "cached": True},
                dat_path,
                cached,
            )

    wxgf_failed = False

    def _save_final(img_bytes: bytes, raw_ext: str, mode: str) -> dict[str, Any] | None:
        nonlocal wxgf_failed
        fin = _finalize_image_bytes(img_bytes, raw_ext)
        if not fin:
            if raw_ext == ".wxgf":
                wxgf_failed = True
            return None
        final_bytes, final_ext = fin
        out = img_cache_dir / f"{h}{final_ext}"
        out.write_bytes(final_bytes)
        res: dict[str, Any] = {"ok": True, "path": str(out), "format": final_ext, "mode": mode}
        if raw_ext == ".wxgf":
            res["original_container"] = "wxgf"
        return _attach_decoded_image_meta(res, dat_path, out)

    # Already a plaintext image (or plaintext WXGF)?
    plain_ext = _detect_image_ext(raw)
    if plain_ext:
        saved = _save_final(raw, plain_ext, "plaintext")
        if saved:
            return saved

    # V1 format (fixed key)
    if raw.startswith(V1_MAGIC):
        xk = _guess_xor_key_from_dat(raw)
        for try_xk in (xk, 0x37, 0x1C):
            res = _decrypt_v4_dat(raw, V1_AES_KEY, try_xk)
            if res:
                saved = _save_final(res[0], res[1], "v1_aes")
                if saved:
                    return saved

    # V2 format (per-account AES key + XOR)
    if raw.startswith(V2_MAGIC):
        saved_key = ""
        saved_xor = _guess_xor_key_from_dat(raw)
        if media_keys_path.exists():
            try:
                mk = json.loads(media_keys_path.read_text(encoding="utf-8"))
                saved_key = mk.get("v2_aes_key", "")
                saved_xor = int(mk.get("v2_xor_key", saved_xor))
            except Exception:
                pass
        if saved_key:
            res = _decrypt_v4_dat(raw, saved_key.encode("ascii"), saved_xor)
            if res:
                saved = _save_final(res[0], res[1], "v2_aes")
                if saved:
                    return saved
        # Step 1: Offline kvcomm derivation (fast, zero memory scan — Windows, macOS & Linux)
        derived = derive_v2_image_keys_from_kvcomm(self_wxid, raw, account_dir=account_dir)
        if derived:
            aes_k, xk = derived
            media_keys_path.parent.mkdir(parents=True, exist_ok=True)
            media_keys_path.write_text(
                json.dumps({"v2_aes_key": aes_k, "v2_xor_key": xk, "source": "kvcomm"}, indent=2),
                encoding="utf-8",
            )
            res = _decrypt_v4_dat(raw, aes_k.encode("ascii"), xk)
            if res:
                saved = _save_final(res[0], res[1], "v2_aes_kvcomm")
                if saved:
                    return saved
        # Step 2: Fallback live read-only memory scan (Windows Weixin.exe or Linux WeChat)
        scanned = (
            scan_v2_image_key_from_weixin(raw, target_pid=target_pid)
            if os.name == "nt"
            else (scan_v2_image_key_from_linux(raw, target_pid=target_pid) if sys.platform.startswith("linux") else None)
        )
        if scanned:
            aes_k, xk = scanned
            media_keys_path.parent.mkdir(parents=True, exist_ok=True)
            media_keys_path.write_text(
                json.dumps({"v2_aes_key": aes_k, "v2_xor_key": xk, "source": "memory"}, indent=2),
                encoding="utf-8",
            )
            res = _decrypt_v4_dat(raw, aes_k.encode("ascii"), xk)
            if res:
                saved = _save_final(res[0], res[1], "v2_aes_live")
                if saved:
                    return saved
        if wxgf_failed:
            return {
                "ok": False,
                "mode": "wxgf_decoder_missing",
                "original_container": "wxgf",
                "resolution_tier": tier,
                "source_dat": str(dat_path),
                "hint": (
                    "WeChat 4.x HD images use Tencent's WXGF (HEVC) container. "
                    "Install PyAV (`pip install av pillow`) or ensure `ffmpeg` is on PATH to decode HD images."
                ),
            }
        return {
            "ok": False,
            "mode": "v2_aes_key_missing",
            "resolution_tier": tier,
            "source_dat": str(dat_path),
            "hint": "Could not derive WeChat 4.2 V2 image AES key from kvcomm or running WeChat process memory.",
        }

    # Legacy single-byte XOR format
    if len(raw) >= 4:
        for magic, ext in IMAGE_MAGICS:
            k = raw[0] ^ magic[0]
            if all((raw[i] ^ k) == magic[i] for i in range(len(magic))):
                img = bytes(b ^ k for b in raw)
                saved = _save_final(img, ext, "legacy_xor")
                if saved:
                    return saved

    if wxgf_failed:
        return {
            "ok": False,
            "mode": "wxgf_decoder_missing",
            "original_container": "wxgf",
            "resolution_tier": tier,
            "source_dat": str(dat_path),
            "hint": (
                "WeChat 4.x HD images use Tencent's WXGF (HEVC) container. "
                "Install PyAV (`pip install av pillow`) or ensure `ffmpeg` is on PATH to decode HD images."
            ),
        }

    return {"ok": False, "mode": "unknown", "resolution_tier": tier, "source_dat": str(dat_path)}

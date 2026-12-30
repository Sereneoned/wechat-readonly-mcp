"""Synthetic unit tests for WeChat Readonly MCP (zero real user data)."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent / "server"
if str(SERVER_DIR) not in sys.path:
    sys.path.insert(0, str(SERVER_DIR))

from Crypto.Cipher import AES  # noqa: E402
import crypto_engine as ce  # noqa: E402
import file_reader as fr  # noqa: E402
import mcp_server as ms  # noqa: E402
import voice_engine as ve  # noqa: E402
import wechat_store as ws  # noqa: E402


def _make_encrypted_sqlcipher4_page1(enc_key: bytes, salt: bytes, plain_body: bytes) -> bytes:
    """Build a valid SQLCipher 4 encrypted page 1 with HMAC-SHA512."""
    assert len(enc_key) == ce.KEY_SZ
    assert len(salt) == ce.SALT_SZ
    iv = b"\x11" * 16
    body_len = ce.PAGE_SZ - ce.SALT_SZ - ce.RESERVE_SZ
    plain_padded = plain_body.ljust(body_len, b"\x00")[:body_len]
    encrypted_body = AES.new(enc_key, AES.MODE_CBC, iv).encrypt(plain_padded)
    mac_salt = bytes(b ^ 0x3A for b in salt)
    mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=ce.KEY_SZ)
    hmac_data = encrypted_body + iv
    hm = hmac.new(mac_key, hmac_data, hashlib.sha512)
    hm.update(struct.pack("<I", 1))
    return salt + encrypted_body + iv + hm.digest()


class CryptoEngineTests(unittest.TestCase):
    def test_sqlcipher4_verify_and_decrypt_page1(self) -> None:
        key = bytes(range(32))
        salt = b"0123456789abcdef"
        marker = b"synthetic-sqlite-header-payload"
        page1 = _make_encrypted_sqlcipher4_page1(key, salt, marker)
        self.assertEqual(len(page1), ce.PAGE_SZ)
        self.assertTrue(ce.verify_enc_key(key, page1))
        self.assertFalse(ce.verify_enc_key(bytes(reversed(key)), page1))

        decrypted = ce.decrypt_page(key, page1, 1)
        self.assertEqual(len(decrypted), ce.PAGE_SZ)
        self.assertTrue(decrypted.startswith(ce.SQLITE_HDR + marker))

    def test_legacy_xor_and_v1_dat_image_decoding(self) -> None:
        # Minimal valid 1x1 PNG generated via Pillow if available, else valid header + test skip
        try:
            from PIL import Image

            buf = io.BytesIO()
            Image.new("RGB", (2, 2), (10, 200, 100)).save(buf, format="PNG")
            png_bytes = buf.getvalue()
        except ImportError:
            self.skipTest("Pillow not installed")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cache_dir = root / "cache"
            media_keys = root / "media_keys.json"

            # Legacy XOR .dat
            xor_k = 0x5A
            dat_xor = root / "legacy.dat"
            dat_xor.write_bytes(bytes(b ^ xor_k for b in png_bytes))
            res_xor = ce.decode_wechat_dat_image(dat_xor, cache_dir, media_keys)
            self.assertTrue(res_xor["ok"])
            self.assertEqual(res_xor["format"], ".png")
            self.assertTrue(Path(res_xor["path"]).is_file())

            # V1 AES+XOR .dat
            pad_len = 16 - (len(png_bytes) % 16)
            padded = png_bytes + bytes([pad_len]) * pad_len
            enc_aes = AES.new(ce.V1_AES_KEY, AES.MODE_ECB).encrypt(padded)
            hdr = ce.V1_MAGIC + struct.pack("<II", len(png_bytes), 0) + b"\x00"
            dat_v1 = root / "v1_img.dat"
            dat_v1.write_bytes(hdr + enc_aes)
            res_v1 = ce.decode_wechat_dat_image(dat_v1, cache_dir, media_keys)
            self.assertTrue(res_v1["ok"])
            self.assertEqual(res_v1["format"], ".png")
            self.assertEqual(res_v1["width"], 2)
            self.assertEqual(res_v1["height"], 2)
            self.assertEqual(res_v1["resolution_tier"], "standard")

            # Missing WXGF decoder should return explicit diagnostic mode/hint
            fake_wxgf = root / "bad_hd.dat"
            fake_wxgf.write_bytes(ce.WXGF_MAGIC + b"\x00\x00\x00\x00not_hevc")
            res_wxgf = ce.decode_wechat_dat_image(fake_wxgf, cache_dir, media_keys)
            self.assertFalse(res_wxgf["ok"])
            self.assertEqual(res_wxgf["mode"], "wxgf_decoder_missing")
            self.assertIn("PyAV", res_wxgf["hint"])

    def test_hd_image_variant_priority_and_chat_grouping(self) -> None:
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("Pillow not installed")

        def _make_png(w: int, h: int) -> bytes:
            b = io.BytesIO()
            Image.new("RGB", (w, h), (40, 120, 220)).save(b, format="PNG")
            return b.getvalue()

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            acct = root / "wxid_demo_abcd"
            chat_id = "wxid_friend"
            chash = hashlib.md5(chat_id.encode("utf-8")).hexdigest()
            img_dir = acct / "msg" / "attach" / chash / "2026-11" / "Img"
            img_dir.mkdir(parents=True)
            (acct / "db_storage").mkdir(parents=True)

            # Group 1: has _t (120x80), plain (640x480), and _h (1920x1080) -> MUST pick _h!
            (img_dir / "img1_t.dat").write_bytes(_make_png(120, 80))
            (img_dir / "img1.dat").write_bytes(_make_png(640, 480))
            (img_dir / "img1_h.dat").write_bytes(_make_png(1920, 1080))
            # Group 2: has ONLY _h (2000x1200) and _t (100x60) -> MUST pick _h!
            (img_dir / "img2_t.dat").write_bytes(_make_png(100, 60))
            (img_dir / "img2_h.dat").write_bytes(_make_png(2000, 1200))
            # Group 3: has ONLY _t (160x90) -> falls back to _t with thumbnail note!
            (img_dir / "img3_t.dat").write_bytes(_make_png(160, 90))

            # Explicit staggered mtimes: img3 newest, img2 middle, img1 oldest
            os.utime(img_dir / "img1_h.dat", (1700000100, 1700000100))
            os.utime(img_dir / "img1.dat", (1700000100, 1700000100))
            os.utime(img_dir / "img1_t.dat", (1700000100, 1700000100))
            os.utime(img_dir / "img2_h.dat", (1700000200, 1700000200))
            os.utime(img_dir / "img2_t.dat", (1700000200, 1700000200))
            os.utime(img_dir / "img3_t.dat", (1700000300, 1700000300))

            store = ws.WeChatReadonlyStore(data_dir=root / "state", account_dir=str(acct))
            # 1) Passing _t.dat path directly auto-upgrades to _h.dat!
            res_single = store.get_image(dat_path=str(img_dir / "img1_t.dat"))
            self.assertEqual(res_single["count"], 1)
            img_info = res_single["images"][0]
            self.assertTrue(img_info["ok"])
            self.assertEqual(img_info["resolution_tier"], "original_hd")
            self.assertEqual((img_info["width"], img_info["height"]), (1920, 1080))
            self.assertEqual(img_info["available_tiers"], ["original_hd", "standard", "thumbnail"])

            # 2) Querying by chat groups duplicates & includes _h.dat and _t-only fallback in mtime order
            res_chat = store.get_image(chat=chat_id, limit=5)
            self.assertEqual(res_chat["count"], 3)
            imgs = res_chat["images"]
            self.assertEqual((imgs[0]["resolution_tier"], imgs[0]["width"]), ("thumbnail", 160))
            self.assertIn("thumbnail", imgs[0]["note"])
            self.assertEqual((imgs[1]["resolution_tier"], imgs[1]["width"]), ("original_hd", 2000))
            self.assertEqual((imgs[2]["resolution_tier"], imgs[2]["width"]), ("original_hd", 1920))


class FileReaderTests(unittest.TestCase):
    def test_text_html_zip_and_path_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            allowed = root / "wechat_acct"
            outside = root / "outside"
            allowed.mkdir()
            outside.mkdir()

            # Allowed UTF-8 text file
            txt = allowed / "notes.md"
            txt.write_text("# Hello\n测试中文内容", encoding="utf-8")
            checked = fr.validate_allowed_path(txt, [allowed])
            out = fr.read_local_file(checked)
            self.assertTrue(out["ok"])
            self.assertIn("测试中文内容", out["text"])

            # Path traversal outside allowed roots MUST fail
            secret = outside / "secret.txt"
            secret.write_text("nope", encoding="utf-8")
            with self.assertRaises(ValueError):
                fr.validate_allowed_path(secret, [allowed])

            # HTML script stripping
            html_file = allowed / "page.html"
            html_file.write_text("<html><script>bad()</script><body><p>Clean Text</p></body></html>", encoding="utf-8")
            html_out = fr.read_local_file(html_file)
            self.assertEqual(html_out["text"], "Clean Text")

            # ZIP listing and member extraction
            zp = allowed / "bundle.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("sub/readme.txt", "Inside zip content")
            zip_list = fr.read_local_file(zp)
            self.assertIn("sub/readme.txt", zip_list["text"])
            zip_member = fr.read_local_file(zp, zip_member="sub/readme.txt")
            self.assertEqual(zip_member["text"], "Inside zip content")


class VoiceAndStoreTests(unittest.TestCase):
    def test_voice_cache_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tr = ve.LocalVoiceTranscriber(Path(td))
            self.assertEqual(tr.cached_entry_count(), 0)
            tr._save_chat_cache("wxid_demo", {"101": {"text": "你好测试", "duration_sec": 2.5}})
            tr._mem_cache.clear()
            entry = tr.get_cached_entry("wxid_demo", 101)
            self.assertIsNotNone(entry)
            self.assertEqual(entry["text"], "你好测试")
            self.assertEqual(tr.cached_entry_count(), 1)

    def test_store_helpers_and_xxe_guard(self) -> None:
        self.assertEqual(ws._split_type(1), (1, 0))
        self.assertEqual(ws._split_type((6 << 32) | 49), (49, 6))
        self.assertIsNone(ws._parse_xml("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><a/>"))
        start_ts, end_ts = ws.parse_period_or_range(period="2026-11-25")
        self.assertIsNotNone(start_ts)
        self.assertIsNotNone(end_ts)
        self.assertGreater(end_ts, start_ts)


class MCPProtocolTests(unittest.TestCase):
    def test_initialize_and_16_readonly_tools(self) -> None:
        srv = ms.WeChatMCPServer()
        init_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "wechat-readonly")
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], "1.3.1")

        tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = tools_resp["result"]["tools"]
        self.assertEqual(len(tools), 16)
        names = {t["name"] for t in tools}
        self.assertIn("wechat_list_accounts", names)
        self.assertIn("wechat_get_image", names)
        self.assertIn("wechat_get_voice", names)
        self.assertIn("wechat_read_file", names)
        for t in tools:
            self.assertTrue(t["annotations"]["readOnlyHint"])
            self.assertFalse(t["annotations"]["destructiveHint"])

    def test_stdio_framing_lsp_and_newline(self) -> None:
        payload = {"jsonrpc": "2.0", "id": 9, "method": "ping"}
        buf = io.BytesIO()
        ms._write_stdio_message(buf, payload, "lsp")
        buf.seek(0)
        msg, framing = ms._read_stdio_message(buf)
        self.assertEqual(framing, "lsp")
        self.assertEqual(msg, payload)

        buf2 = io.BytesIO()
        ms._write_stdio_message(buf2, payload, "newline")
        buf2.seek(0)
        msg2, framing2 = ms._read_stdio_message(buf2)
        self.assertEqual(framing2, "newline")
        self.assertEqual(msg2, payload)


class MacOSSupportTests(unittest.TestCase):
    def test_macos_sandbox_account_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            xroot = (
                fake_home
                / "Library"
                / "Containers"
                / "com.tencent.xinWeChat"
                / "Data"
                / "Documents"
                / "xwechat_files"
            )
            older = xroot / "wxid_old_1111" / "db_storage" / "session"
            newer = xroot / "wxid_new_2222" / "db_storage" / "session"
            older.mkdir(parents=True)
            newer.mkdir(parents=True)
            (older / "session.db").write_bytes(b"\x00" * 64)
            (newer / "session.db").write_bytes(b"\x00" * 64)
            os.utime(older / "session.db", (1700000100, 1700000100))
            os.utime(newer / "session.db", (1700000500, 1700000500))

            with (
                mock.patch.object(ce.sys, "platform", "darwin"),
                mock.patch.object(ce, "_effective_user_home", return_value=fake_home),
            ):
                found = ce.discover_wechat_account_dir()
                self.assertEqual(found, xroot / "wxid_new_2222")

    def test_macos_lldb_passphrase_parser(self) -> None:
        sample = (
            "Process 1234 stopped\n"
            "0x00010a200: 0x01 0x02 0x03 0x04 0x05 0x06 0x07 0x08 0x09 0x0a 0x0b 0x0c 0x0d 0x0e 0x0f 0x10\n"
            "0x00010a210: 0x11 0x12 0x13 0x14 0x15 0x16 0x17 0x18 0x19 0x1a 0x1b 0x1c 0x1d 0x1e 0x1f 0x20\n"
        )
        parsed = ce.parse_lldb_passphrase(sample)
        self.assertEqual(
            parsed,
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
        )
        self.assertIsNone(ce.parse_lldb_passphrase("Process detached\n0x000100: 0xaa 0xbb\n"))

    def test_macos_pbkdf2_passphrase_derivation_and_metadata_strip(self) -> None:
        passphrase_bytes = bytes(range(10, 42))
        passphrase_hex = passphrase_bytes.hex()
        salt = b"mac-salt-0123456"
        derived_enc_key = hashlib.pbkdf2_hmac("sha512", passphrase_bytes, salt, 256000, dklen=ce.KEY_SZ)
        page1 = _make_encrypted_sqlcipher4_page1(derived_enc_key, salt, b"mac-sqlite-payload")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_dir = root / "db_storage"
            (db_dir / "session").mkdir(parents=True)
            (db_dir / "session" / "session.db").write_bytes(page1)
            state_dir = root / "state"
            keys_out = state_dir / "all_keys.json"

            # Step 1: Derive from passphrase & persist both passphrase and all_keys.json
            res1 = ce.extract_macos_db_keys(str(db_dir), keys_out, passphrase_hex=passphrase_hex)
            self.assertEqual(res1["source"], "pbkdf2_passphrase")
            self.assertEqual(res1["matched"], 1)
            self.assertEqual(res1["keys"]["session/session.db"]["enc_key"], derived_enc_key.hex())

            # Step 2: Second call hits cached_keys without needing root or PBKDF2
            res2 = ce.extract_macos_db_keys(str(db_dir), keys_out)
            self.assertEqual(res2["source"], "cached_keys")
            self.assertEqual(res2["matched"], 1)

            # Step 3: Add a new message shard -> automatically unlocks via saved passphrase (no sudo!)
            salt2 = b"mac-salt-7890abc"
            key2 = hashlib.pbkdf2_hmac("sha512", passphrase_bytes, salt2, 256000, dklen=ce.KEY_SZ)
            (db_dir / "message").mkdir(parents=True)
            (db_dir / "message" / "message_0.db").write_bytes(
                _make_encrypted_sqlcipher4_page1(key2, salt2, b"shard-0")
            )
            res3 = ce.extract_macos_db_keys(str(db_dir), keys_out)
            self.assertEqual(res3["source"], "pbkdf2_passphrase")
            self.assertEqual(res3["matched"], 2)

            # Metadata keys like `_db_dir` from wcdb-key-tool are cleanly stripped
            stripped = ce.strip_key_metadata({"_db_dir": "/tmp/foo", "session/session.db": {"enc_key": derived_enc_key.hex()}})
            self.assertNotIn("_db_dir", stripped)
            self.assertIn("session/session.db", stripped)

    def test_macos_kvcomm_v2_image_key_derivation(self) -> None:
        try:
            from PIL import Image

            buf = io.BytesIO()
            Image.new("RGB", (4, 4), (20, 180, 90)).save(buf, format="PNG")
            png_bytes = buf.getvalue()
        except ImportError:
            self.skipTest("Pillow not installed")

        code = 20261205
        wxid = "wxid_macdemo"
        aes_key = hashlib.md5(f"{code}{wxid}".encode("utf-8")).hexdigest()[:16].encode("ascii")
        xor_k = code & 0xFF
        pad_len = 16 - (len(png_bytes) % 16)
        enc_aes = AES.new(aes_key, AES.MODE_ECB).encrypt(png_bytes + bytes([pad_len]) * pad_len)
        v2_bytes = ce.V2_MAGIC + struct.pack("<II", len(png_bytes), 0) + b"\x00" + enc_aes

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            acct = root / f"{wxid}_abcd"
            kv_dir = root / "kvcomm"
            acct.mkdir(parents=True)
            kv_dir.mkdir(parents=True)
            (kv_dir / f"key_{code}_net.statistic").write_bytes(b"")

            derived = ce.derive_v2_image_keys_from_kvcomm(wxid, v2_bytes, account_dir=acct)
            self.assertIsNotNone(derived)
            self.assertEqual(derived[0], aes_key.decode("ascii"))
            self.assertEqual(derived[1], xor_k)


class LinuxAndMultiAccountTests(unittest.TestCase):
    def test_linux_xdg_flatpak_and_multi_account_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            # Localized Chinese XDG_DOCUMENTS_DIR + Flatpak WeChat account
            cfg_dir = fake_home / ".config"
            cfg_dir.mkdir(parents=True)
            (cfg_dir / "user-dirs.dirs").write_text('XDG_DOCUMENTS_DIR="$HOME/文档"\n', encoding="utf-8")

            acct_work = fake_home / "文档" / "xwechat_files" / "wxid_work_1111"
            acct_personal = (
                fake_home / ".var" / "app" / "com.tencent.WeChat" / "xwechat_files" / "wxid_personal_2222"
            )
            (acct_work / "db_storage" / "session").mkdir(parents=True)
            (acct_personal / "db_storage" / "session").mkdir(parents=True)
            (acct_work / "db_storage" / "session" / "session.db").write_bytes(b"\x00" * 64)
            (acct_personal / "db_storage" / "session" / "session.db").write_bytes(b"\x00" * 64)
            os.utime(acct_work / "db_storage" / "session" / "session.db", (1700000100, 1700000100))
            os.utime(acct_personal / "db_storage" / "session" / "session.db", (1700000500, 1700000500))

            with (
                mock.patch.object(ce.sys, "platform", "linux"),
                mock.patch.object(ce, "_effective_user_home", return_value=fake_home),
                mock.patch.dict(os.environ, {"XDG_DOCUMENTS_DIR": ""}, clear=False),
            ):
                all_accts = ce.discover_all_wechat_account_dirs()
                self.assertEqual(len(all_accts), 2)
                self.assertEqual(all_accts[0]["account_id"], "wxid_personal_2222")
                self.assertEqual(all_accts[1]["account_id"], "wxid_work_1111")

                # Default picks newest
                self.assertEqual(ce.discover_wechat_account_dir(), acct_personal)
                # Explicit account pinning picks ONLY the requested account
                self.assertEqual(ce.discover_wechat_account_dir(account="wxid_work"), acct_work)
                self.assertEqual(ce.discover_wechat_account_dir(account="wxid_work_1111"), acct_work)
                self.assertIsNone(ce.discover_wechat_account_dir(account="wxid_nonexistent"))

    def test_multi_account_store_state_isolation_and_mcp_list_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_home = Path(td)
            xroot = fake_home / "Documents" / "xwechat_files"
            acct1 = xroot / "wxid_alpha_aaaa"
            acct2 = xroot / "wxid_beta_bbbb"
            (acct1 / "db_storage" / "session").mkdir(parents=True)
            (acct2 / "db_storage" / "session").mkdir(parents=True)
            (acct1 / "db_storage" / "session" / "session.db").write_bytes(b"\x00" * 64)
            (acct2 / "db_storage" / "session" / "session.db").write_bytes(b"\x00" * 64)
            os.utime(acct1 / "db_storage" / "session" / "session.db", (1700000100, 1700000100))
            os.utime(acct2 / "db_storage" / "session" / "session.db", (1700000500, 1700000500))
            state_root = fake_home / "state"

            with (
                mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot]),
                mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("offline")),
            ):
                store_alpha = ws.WeChatReadonlyStore(data_dir=state_root, account="wxid_alpha")
                store_beta = ws.WeChatReadonlyStore(data_dir=state_root, account="wxid_beta")
                self.assertEqual(store_alpha.account_dir, acct1)
                self.assertEqual(store_beta.account_dir, acct2)
                self.assertNotEqual(store_alpha.state_dir, store_beta.state_dir)
                self.assertTrue(str(store_alpha.state_dir).endswith("wxid_alpha_aaaa"))

                # Path confinement prevents reading files from account B when pinned to account A
                b_secret = acct2 / "secret.txt"
                b_secret.write_text("beta only", encoding="utf-8")
                with self.assertRaises(ValueError):
                    fr.validate_allowed_path(b_secret, store_alpha.allowed_file_roots())

                # MCP wechat_list_accounts works cleanly and marks active account
                srv = ms.WeChatMCPServer(data_dir=state_root, account="wxid_alpha")
                resp = srv.handle_request(
                    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "wechat_list_accounts", "arguments": {}}}
                )
                body = json.loads(resp["result"]["content"][0]["text"])
                data = body["data"]
                self.assertEqual(data["active_account"], "wxid_alpha_aaaa")
                self.assertEqual(data["count"], 2)
                active_flags = {a["account_id"]: a["is_active"] for a in data["accounts"]}
                self.assertTrue(active_flags["wxid_alpha_aaaa"])
                self.assertFalse(active_flags["wxid_beta_bbbb"])

    def test_linux_proc_maps_and_gdb_passphrase_parser(self) -> None:
        sample_maps = "\n".join(
            [
                "55f000000000-55f000004000 r--p 00000000 08:01 123 /opt/wechat/wechat",
                "55f000004000-55f000100000 rw-p 00004000 08:01 123 [heap]",
                "7f0000000000-7f0000200000 r--p 00000000 08:01 456 /usr/share/fonts/noto.ttf",
                "7f0000200000-7f0000300000 rw-p 00000000 00:00 0",
                "7f0000300000-7f0000301000 rw-s 00000000 00:05 789 /dev/shm/foo",
                "7fff00000000-7fff00002000 r-xp 00000000 00:00 0 [vdso]",
            ]
        )
        regions = ce._parse_proc_maps(sample_maps)
        paths = [r[3] for r in regions]
        self.assertEqual(len(regions), 3)
        self.assertIn("/opt/wechat/wechat", paths)
        self.assertIn("[heap]", paths)
        self.assertIn("", paths)
        self.assertNotIn("/usr/share/fonts/noto.ttf", paths)
        self.assertNotIn("[vdso]", paths)

        gdb_out = (
            "0x7f1234560000:\t0x0a\t0x0b\t0x0c\t0x0d\t0x0e\t0x0f\t0x10\t0x11\n"
            "0x7f1234560008:\t0x12\t0x13\t0x14\t0x15\t0x16\t0x17\t0x18\t0x19\n"
            "0x7f1234560010:\t0x1a\t0x1b\t0x1c\t0x1d\t0x1e\t0x1f\t0x20\t0x21\n"
            "0x7f1234560018:\t0x22\t0x23\t0x24\t0x25\t0x26\t0x27\t0x28\t0x29\n"
        )
        parsed = ce.parse_gdb_passphrase(gdb_out)
        self.assertEqual(
            parsed,
            "0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829",
        )

    def test_linux_pbkdf2_passphrase_derivation_and_new_shard_unlock(self) -> None:
        passphrase_bytes = bytes(range(20, 52))
        passphrase_hex = passphrase_bytes.hex()
        salt1 = b"lin-salt-0123456"
        key1 = hashlib.pbkdf2_hmac("sha512", passphrase_bytes, salt1, 256000, dklen=ce.KEY_SZ)
        page1 = _make_encrypted_sqlcipher4_page1(key1, salt1, b"linux-sqlite-payload")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db_dir = root / "db_storage"
            (db_dir / "session").mkdir(parents=True)
            (db_dir / "session" / "session.db").write_bytes(page1)
            keys_out = root / "state" / "all_keys.json"

            res1 = ce.extract_linux_db_keys(str(db_dir), keys_out, passphrase_hex=passphrase_hex)
            self.assertEqual(res1["source"], "pbkdf2_passphrase")
            self.assertEqual(res1["matched"], 1)
            self.assertEqual(res1["keys"]["session/session.db"]["enc_key"], key1.hex())

            res2 = ce.extract_linux_db_keys(str(db_dir), keys_out)
            self.assertEqual(res2["source"], "cached_keys")

            # Add new message shard -> unlocks offline automatically via saved linux_passphrase.json!
            salt2 = b"lin-salt-7890abc"
            key2 = hashlib.pbkdf2_hmac("sha512", passphrase_bytes, salt2, 256000, dklen=ce.KEY_SZ)
            (db_dir / "message").mkdir(parents=True)
            (db_dir / "message" / "message_0.db").write_bytes(
                _make_encrypted_sqlcipher4_page1(key2, salt2, b"linux-shard-0")
            )
            res3 = ce.extract_linux_db_keys(str(db_dir), keys_out)
            self.assertEqual(res3["source"], "pbkdf2_passphrase")
            self.assertEqual(res3["matched"], 2)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Live /proc + process_vm_readv scan runs on Linux")
    def test_linux_live_proc_memory_scan_both_strategies(self) -> None:
        # Strategy 1: x'<64hex><32salt>' literal in live Linux child process memory
        key_lit = bytes(range(30, 62))
        salt_lit = b"live-lit-salt-01"
        page_lit = _make_encrypted_sqlcipher4_page1(key_lit, salt_lit, b"live-lit-db")

        # Strategy 2: raw 32-byte key adjacent to 16-byte salt in child heap
        key_raw = bytes(range(70, 102))
        salt_raw = b"live-raw-salt-02"
        page_raw = _make_encrypted_sqlcipher4_page1(key_raw, salt_raw, b"live-raw-db")

        child_code = (
            "import sys, time\n"
            f"lit = b\"PRAGMA key = \\\"x'{key_lit.hex()}{salt_lit.hex()}'\\\";\"\n"
            f"raw_struct = bytes.fromhex('{key_raw.hex()}') + b'\\x00'*16 + bytes.fromhex('{salt_raw.hex()}')\n"
            "print('READY', flush=True)\n"
            "time.sleep(15)\n"
            "print(len(lit), len(raw_struct))\n"
        )

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "db_storage"
            (db_dir / "session").mkdir(parents=True)
            (db_dir / "contact").mkdir(parents=True)
            (db_dir / "session" / "session.db").write_bytes(page_lit)
            (db_dir / "contact" / "contact.db").write_bytes(page_raw)
            db_files, salt_to_dbs = ce.collect_db_files(str(db_dir))

            proc = subprocess.Popen(
                [sys.executable, "-c", child_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert proc.stdout is not None
                ready = proc.stdout.readline().strip()
                self.assertEqual(ready, "READY")
                found = ce.scan_linux_memory_keys(db_files, salt_to_dbs, pids_override=[proc.pid])
                self.assertEqual(found.get(salt_lit.hex()), key_lit.hex())
                self.assertEqual(found.get(salt_raw.hex()), key_raw.hex())
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

    @unittest.skipUnless(sys.platform.startswith("linux"), "POSIX 0600 & Linux setup CLI test runs on Linux")
    def test_linux_setup_keys_cli_import_and_0600_permissions(self) -> None:
        passphrase_bytes = bytes(range(40, 72))
        salt = b"cli-lin-salt-001"
        enc_key = hashlib.pbkdf2_hmac("sha512", passphrase_bytes, salt, 256000, dklen=ce.KEY_SZ)
        page1 = _make_encrypted_sqlcipher4_page1(enc_key, salt, b"cli-linux-db")

        script = Path(__file__).resolve().parent.parent / "scripts" / "linux_setup_keys.py"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            acct = root / "xwechat_files" / "wxid_cli_abcd"
            (acct / "db_storage" / "session").mkdir(parents=True)
            (acct / "db_storage" / "session" / "session.db").write_bytes(page1)
            ph_file = root / "in_passphrase.json"
            ph_file.write_text(json.dumps({"passphrase": passphrase_bytes.hex()}), encoding="utf-8")
            state_dir = root / "state"

            r = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--account-dir",
                    str(acct),
                    "--state-dir",
                    str(state_dir),
                    "--import-passphrase-file",
                    str(ph_file),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, msg=r.stderr + r.stdout)
            # Never print raw keys or passphrase!
            self.assertNotIn(passphrase_bytes.hex(), r.stdout + r.stderr)
            self.assertNotIn(enc_key.hex(), r.stdout + r.stderr)

            acct_state = ce.resolve_account_state_dir(
                state_dir, acct.name, configured_dir=str(acct), account_dir=acct
            )
            keys_file = acct_state / "all_keys.json"
            saved_ph = acct_state / "linux_passphrase.json"
            self.assertTrue(keys_file.is_file())
            self.assertTrue(saved_ph.is_file())
            self.assertEqual(keys_file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(saved_ph.stat().st_mode & 0o777, 0o600)


class WindowsReliabilityAndSpeedTests(unittest.TestCase):
    def test_verify_enc_key_allow_v3_fallback_false_fast_path(self) -> None:
        key = bytes(range(1, 33))
        salt = b"win-salt-0123456"
        page1 = _make_encrypted_sqlcipher4_page1(key, salt, b"win-sqlite-page")
        self.assertTrue(ce.verify_enc_key(key, page1, allow_v3_fallback=False))
        self.assertFalse(ce.verify_enc_key(bytes(reversed(key)), page1, allow_v3_fallback=False))

    def test_windows_config_ini_parsing_and_custom_storage_discovery(self) -> None:
        # MyDocument: sentinel must be ignored
        self.assertEqual(ce._parse_windows_config_ini_bytes(b"MyDocument:"), "")
        # Standard ASCII / UTF-8 path
        self.assertEqual(
            ce._parse_windows_config_ini_bytes(b"D:\\WeChatData\\"),
            "D:\\WeChatData\\",
        )
        # GB18030 encoded Chinese custom path
        gb_path = "E:\\微信数据\\xwechat_files"
        self.assertEqual(ce._parse_windows_config_ini_bytes(gb_path.encode("gb18030")), gb_path)
        # UTF-16LE encoded custom path with BOM
        u16_path = "F:\\Custom\\WeChat"
        self.assertEqual(ce._parse_windows_config_ini_bytes(u16_path.encode("utf-16")), u16_path)

        # End-to-end custom Windows root discovery via mocked %APPDATA%\Tencent\xwechat\config\*.ini
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            appdata = root / "AppData"
            cfg = appdata / "Tencent" / "xwechat" / "config"
            cfg.mkdir(parents=True)
            custom_base = root / "CustomDrive"
            acct = custom_base / "xwechat_files" / "wxid_custom_9999"
            (acct / "db_storage" / "session").mkdir(parents=True)
            (acct / "db_storage" / "session" / "session.db").write_bytes(b"\x00" * 64)
            (cfg / "51a1fffea11325a1e4104c6b3de47af7.ini").write_bytes(b"MyDocument:")
            (cfg / "98ae43cd6a1870deb10154bfed5f9eb6.ini").write_bytes(str(custom_base).encode("utf-8"))

            roots = ce._windows_xwechat_roots_from_config(appdata_dir=appdata, read_registry=False)
            self.assertIn(custom_base / "xwechat_files", roots)

    def test_tasklist_csv_parser_across_windows_locales(self) -> None:
        sample = "\n".join(
            [
                'INFO: No tasks are running which match the specified criteria.',
                '"Weixin.exe","1001","Console","1","123,456 K"',
                '"Weixin.exe","1002","Console","1","1.234.567 K"',
                '"Weixin.exe","1003","Console","1","543\xa0210 Ko"',
                '"Other.exe","9999","Console","1","9,999,999 K"',
            ]
        )
        parsed = ce._parse_tasklist_csv(sample, image_name="Weixin.exe")
        self.assertEqual(parsed, [(1002, 1234567), (1003, 543210), (1001, 123456)])

    def test_windows_openprocess_access_denied_raises_actionable_permission_error(self) -> None:
        key = bytes(range(10, 42))
        salt = b"perm-salt-123456"
        page1 = _make_encrypted_sqlcipher4_page1(key, salt, b"perm-db")

        class _DeniedKernel32:
            def OpenProcess(self, *_args: object) -> int:
                return 0

            def CloseHandle(self, *_args: object) -> int:
                return 1

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "db_storage"
            (db_dir / "session").mkdir(parents=True)
            (db_dir / "session" / "session.db").write_bytes(page1)
            out_keys = Path(td) / "all_keys.json"

            with (
                mock.patch.object(ce, "_kernel32", _DeniedKernel32()),
                mock.patch.object(ce, "_get_weixin_pids", return_value=[(4242, 500000)]),
                mock.patch.object(ce, "_win_get_last_error", return_value=ce._WIN_ERROR_ACCESS_DENIED),
            ):
                with self.assertRaises(PermissionError) as ctx:
                    ce.extract_windows_db_keys(str(db_dir), out_keys)
                self.assertIn("ERROR_ACCESS_DENIED", str(ctx.exception))
                self.assertIn("4242", str(ctx.exception))

    def test_windows_3phase_scanner_fast_offset_drift_and_raw_fallback(self) -> None:
        key = bytes(range(50, 82))
        salt = b"win3p-salt-00001"
        page1 = _make_encrypted_sqlcipher4_page1(key, salt, b"win3p-db")
        literal = f"PRAGMA key = \"x'{key.hex()}{salt.hex()}'\";".encode("ascii")
        xored = ce._xor_repeat(literal, ce.WINDOWS_CONFIG_XOR_MASK)

        class _FakeKernel32:
            def OpenProcess(self, *_args: object) -> int:
                return 777

            def CloseHandle(self, *_args: object) -> int:
                return 1

        def _build_mem(cfg_offset: int) -> tuple[list[tuple[int, int, int, int]], dict[int, bytes]]:
            needle_addr = 0x1000_0020
            node_addr = 0x2000_0100
            cfg_ptr = 0x3000_0000
            blob_ptr = 0x4000_0000

            img_buf = b"\x00" * 0x20 + ce.WINDOWS_CONFIG_CIPHER_NAME + b"\x00" * 0x20
            node_payload = (
                b"\x00" * 0x10
                + struct.pack("<Q", needle_addr)
                + struct.pack("<Q", len(ce.WINDOWS_CONFIG_CIPHER_NAME))
                + b"\x00" * 0x8
                + struct.pack("<Q", cfg_ptr)
                + b"\x00" * 0x20
            )
            heap_buf = b"\x00" * 0x100 + node_payload + b"\x00" * 0x40
            cfg_buf = bytearray(0x140)
            struct.pack_into("<QQ", cfg_buf, cfg_offset + 0x8, blob_ptr, len(xored))

            regs = [
                (0x1000_0000, len(img_buf), 0x02, ce._WIN_MEM_IMAGE),
                (0x2000_0000, len(heap_buf), 0x04, ce._WIN_MEM_PRIVATE),
            ]
            mem_map = {
                0x1000_0000: img_buf,
                0x2000_0000: heap_buf,
                cfg_ptr: bytes(cfg_buf),
                blob_ptr: xored,
            }
            return regs, mem_map

        def _make_reader(mem_map: dict[int, bytes]):
            def _reader(_h: object, addr: int, sz: int) -> bytes | None:
                for base, buf in mem_map.items():
                    if base <= addr and addr + sz <= base + len(buf):
                        off = addr - base
                        return buf[off : off + sz]
                return None

            return _reader

        with tempfile.TemporaryDirectory() as td:
            db_dir = Path(td) / "db_storage"
            (db_dir / "session").mkdir(parents=True)
            (db_dir / "session" / "session.db").write_bytes(page1)

            # Strategy 1: Standard +0x88 fast path
            regs1, mem1 = _build_mem(0x88)
            out1 = Path(td) / "keys1.json"
            with (
                mock.patch.object(ce, "_kernel32", _FakeKernel32()),
                mock.patch.object(ce, "_get_weixin_pids", return_value=[(100, 900000)]),
                mock.patch.object(ce, "_enum_proc_regions_detailed", return_value=regs1),
                mock.patch.object(ce, "_read_proc_mem", side_effect=_make_reader(mem1)),
            ):
                res1 = ce.extract_windows_db_keys(str(db_dir), out1)
                self.assertEqual(res1["source"], "windows_config_cipher")
                self.assertEqual(res1["matched"], 1)
                self.assertEqual(res1["keys"]["session/session.db"]["enc_key"], key.hex())

            # Strategy 2: Shifted struct offset (+0x98) caught by Phase 2a offset probe
            regs2, mem2 = _build_mem(0x98)
            out2 = Path(td) / "keys2.json"
            with (
                mock.patch.object(ce, "_kernel32", _FakeKernel32()),
                mock.patch.object(ce, "_get_weixin_pids", return_value=[(100, 900000)]),
                mock.patch.object(ce, "_enum_proc_regions_detailed", return_value=regs2),
                mock.patch.object(ce, "_read_proc_mem", side_effect=_make_reader(mem2)),
            ):
                res2 = ce.extract_windows_db_keys(str(db_dir), out2)
                self.assertEqual(res2["source"], "windows_config_cipher_offset_probe")
                self.assertEqual(res2["matched"], 1)

            # Strategy 3: WeChat 4.0.x raw key adjacent to salt caught by Phase 3 fallback
            raw_heap = b"\x00" * 64 + key + b"\x00" * 16 + salt + b"\x00" * 64
            regs3 = [(0x5000_0000, len(raw_heap), 0x04, ce._WIN_MEM_PRIVATE)]
            mem3 = {0x5000_0000: raw_heap}
            out3 = Path(td) / "keys3.json"
            with (
                mock.patch.object(ce, "_kernel32", _FakeKernel32()),
                mock.patch.object(ce, "_get_weixin_pids", return_value=[(100, 900000)]),
                mock.patch.object(ce, "_enum_proc_regions_detailed", return_value=regs3),
                mock.patch.object(ce, "_read_proc_mem", side_effect=_make_reader(mem3)),
            ):
                res3 = ce.extract_windows_db_keys(str(db_dir), out3)
                self.assertEqual(res3["source"], "windows_raw_memory_fallback")
                self.assertEqual(res3["matched"], 1)

    def test_store_surfaces_last_key_error_and_detects_stale_cached_keys(self) -> None:
        good_key = bytes(range(60, 92))
        bad_key = bytes(range(92, 124))
        salt = b"stale-salt-12345"
        page1 = _make_encrypted_sqlcipher4_page1(good_key, salt, b"stale-test-db")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            acct = root / "xwechat_files" / "wxid_stale_abcd"
            (acct / "db_storage" / "session").mkdir(parents=True)
            (acct / "db_storage" / "session" / "session.db").write_bytes(page1)
            state_dir = root / "state"
            acct_state = ce.resolve_account_state_dir(
                state_dir, acct.name, configured_dir=str(acct), account_dir=acct
            )
            acct_state.mkdir(parents=True)
            # Pre-populate stale all_keys.json with wrong enc_key
            (acct_state / "all_keys.json").write_text(
                json.dumps({"session/session.db": {"enc_key": bad_key.hex(), "salt": salt.hex()}}),
                encoding="utf-8",
            )

            # Stale key MUST trigger extract_all_db_keys and preserve error in status() + list_sessions()
            with mock.patch.object(ws, "extract_all_db_keys", side_effect=PermissionError("OpenProcess denied (5)")) as m_ext:
                store = ws.WeChatReadonlyStore(data_dir=state_dir, account_dir=str(acct))
                self.assertEqual(m_ext.call_count, 1)
                self.assertEqual(store.all_keys, {})
                st = store.status()
                self.assertFalse(st["ok"])
                self.assertIn("OpenProcess denied (5)", st["last_key_error"])
                with self.assertRaises(RuntimeError) as ctx:
                    store.list_sessions()
                self.assertIn("OpenProcess denied (5)", str(ctx.exception))

    def test_windows_setup_keys_cli_import_never_prints_raw_key(self) -> None:
        key = bytes(range(80, 112))
        salt = b"wcli-salt-000001"
        page1 = _make_encrypted_sqlcipher4_page1(key, salt, b"wcli-db")
        script = Path(__file__).resolve().parent.parent / "scripts" / "windows_setup_keys.py"

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            acct = root / "xwechat_files" / "wxid_wcli_abcd"
            (acct / "db_storage" / "session").mkdir(parents=True)
            (acct / "db_storage" / "session" / "session.db").write_bytes(page1)
            in_keys = root / "in_keys.json"
            in_keys.write_text(
                json.dumps({"session/session.db": {"enc_key": key.hex(), "salt": salt.hex()}}),
                encoding="utf-8",
            )
            state_dir = root / "state"
            r = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--account-dir",
                    str(acct),
                    "--state-dir",
                    str(state_dir),
                    "--import-keys",
                    str(in_keys),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 0, msg=r.stderr + r.stdout)
            self.assertNotIn(key.hex(), r.stdout + r.stderr)
            acct_state = ce.resolve_account_state_dir(
                state_dir, acct.name, configured_dir=str(acct), account_dir=acct
            )
            out_file = acct_state / "all_keys.json"
            self.assertTrue(out_file.is_file())
            loaded = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(loaded["session/session.db"]["enc_key"], key.hex())

    def test_security_boundary_rejects_key_files_and_overlapping_state_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vhome = root / "virtual_home"
            xroot1 = vhome / "xwechat_files"
            xroot2 = root / "drive_d" / "xwechat_files"
            acct1 = xroot1 / "wxid_sec_1234"
            acct2 = xroot2 / "wxid_other_5678"
            (acct1 / "db_storage" / "session").mkdir(parents=True)
            (acct2 / "db_storage" / "session").mkdir(parents=True)
            # Even if a bogus db_storage exists inside xroot1, xroot1 and equivalent parent paths MUST be rejected
            (xroot1 / "db_storage").mkdir(parents=True)
            (xroot1 / "sub").mkdir(parents=True)

            # P0-01: file_reader MUST reject key/passphrase/temp files even inside an allowed directory
            for fname in (
                "all_keys.json",
                "ALL_KEYS.JSON",
                "all_keys.json.tmp.9999",
                "media_keys.json",
                "macos_passphrase.json",
                "linux_passphrase.json",
                "wechat-passphrase.json",
                "_mtimes.json",
            ):
                secret_file = acct1 / fname
                secret_file.write_text('{"enc_key":"' + "a" * 64 + '"}', encoding="utf-8")
                with self.assertRaises(ValueError):
                    fr.validate_allowed_path(secret_file, [acct1])

            # P0-01 & P1-08: xwechat_files roots protected, while broad parent search root (vhome) stays allowed
            with mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot1, vhome, xroot2]):
                for bad_state in (
                    acct1,
                    acct1 / "nested_state",
                    xroot1,
                    xroot1 / "shared_state",
                    xroot2,
                    acct2,
                    acct2 / "nested_other",
                ):
                    with self.assertRaises(ValueError):
                        ce.validate_state_dir_outside_wechat(bad_state, acct1)
                # Legitimate default state dir under virtual_home MUST NOT be falsely rejected (P1-08)
                ok_state = vhome / ".wechat-readonly-mcp"
                self.assertEqual(
                    ce.validate_state_dir_outside_wechat(ok_state, acct1),
                    ok_state.resolve(strict=False),
                )

            # P0-01: Default auto-discovery & --account xwechat_files MUST NEVER pick container root `xwechat_files`
            with mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot1, vhome, xroot2]):
                discovered = ce.discover_all_wechat_account_dirs()
                disc_names = {d["account_id"].lower() for d in discovered}
                self.assertNotIn("xwechat_files", disc_names)
                self.assertIn("wxid_sec_1234", disc_names)
                self.assertIsNone(ce.discover_wechat_account_dir(account="xwechat_files"))
                picked = ce.discover_wechat_account_dir()
                self.assertIsNotNone(picked)
                self.assertNotEqual(picked.name.lower(), "xwechat_files")

            # P0-01: Redirected `db_cache` resolving to state_dir itself, another account's state dir, or outside MUST fail
            real_canon = ce._canonical_path_for_compare
            safe_state = root / "safe_state_redir"
            acct1_state = ce.resolve_account_state_dir(safe_state, acct1.name, configured_dir=str(acct1), account_dir=acct1)
            acct2_state = ce.resolve_account_state_dir(safe_state, acct2.name, configured_dir=str(acct2), account_dir=acct2)
            for target_dir in (acct2, acct1_state, acct2_state):
                def _redir_cache(p: Path, _t: Path = target_dir) -> Path:
                    if p.name == "db_cache":
                        return real_canon(_t)
                    return real_canon(p)

                with mock.patch.object(ce, "_canonical_path_for_compare", side_effect=_redir_cache):
                    with self.assertRaises(ValueError):
                        ws.WeChatReadonlyStore(data_dir=safe_state, account_dir=str(acct1))

            # P0-01: Real Windows junction test (db_cache -> state_dir itself, db_cache -> acct2 state, acct1 -> acct2)
            if os.name == "nt":
                j_base = root / "junction_state"
                j_base.mkdir(parents=True)
                j_acct2_state = ce.resolve_account_state_dir(j_base, acct2.name, configured_dir=str(acct2), account_dir=acct2)
                (j_acct2_state / "voice_cache").mkdir(parents=True)
                (j_acct2_state / "voice_cache" / "secret_b.json").write_text('{"text":"SECRET_B"}', encoding="utf-8")

                # 1) Default state_dir/db_cache junction -> j_base itself -> MUST reject before MCP file read!
                j_cache_self = j_base / "db_cache"
                r_mk1 = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(j_cache_self), str(j_base)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r_mk1.returncode, 0, msg=f"mklink /J failed: {r_mk1.stderr}{r_mk1.stdout}")
                try:
                    with (
                        mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot1]),
                        mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("offline")),
                    ):
                        with self.assertRaises(ValueError):
                            ws.WeChatReadonlyStore(data_dir=j_base)
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(j_cache_self)], capture_output=True, check=False)

                # 2) Default state_dir/db_cache junction -> acct2 private state -> MUST reject!
                r_mk2 = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(j_cache_self), str(j_acct2_state)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r_mk2.returncode, 0, msg=f"mklink /J failed: {r_mk2.stderr}{r_mk2.stdout}")
                try:
                    with (
                        mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot1]),
                        mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("offline")),
                    ):
                        with self.assertRaises(ValueError):
                            ws.WeChatReadonlyStore(data_dir=j_base)
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(j_cache_self)], capture_output=True, check=False)

                # 3) Account A isolated dir junction -> Account B isolated dir -> MUST reject (P1-03)!
                j_acct1_state = ce.resolve_account_state_dir(j_base, acct1.name, configured_dir=str(acct1), account_dir=acct1)
                j_acct1_state.parent.mkdir(parents=True, exist_ok=True)
                r_mk3 = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(j_acct1_state), str(j_acct2_state)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r_mk3.returncode, 0, msg=f"mklink /J failed: {r_mk3.stderr}{r_mk3.stdout}")
                try:
                    with self.assertRaises(ValueError):
                        ce.resolve_account_state_dir(j_base, acct1.name, configured_dir=str(acct1), account_dir=acct1)
                finally:
                    subprocess.run(["cmd", "/c", "rmdir", str(j_acct1_state)], capture_output=True, check=False)

            # P0-01: Post-init runtime db_cache redirection AND lstat failure MUST block read_file_content!
            rt_base = root / "rt_state"
            rt_other = ce.resolve_account_state_dir(rt_base, acct2.name, configured_dir=str(acct2), account_dir=acct2)
            (rt_other / "voice_cache").mkdir(parents=True)
            other_voice = rt_other / "voice_cache" / "other.json"
            other_voice.write_text('{"text":"OTHER_ACCT_VOICE"}', encoding="utf-8")
            with mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("offline")):
                rt_store = ws.WeChatReadonlyStore(data_dir=rt_base, account_dir=str(acct1))
                # Simulate post-init redirection of db_cache -> rt_other
                def _post_init_redir(p: Path) -> Path:
                    if p.name == "db_cache":
                        return real_canon(rt_other)
                    return real_canon(p)

                with mock.patch.object(ce, "_canonical_path_for_compare", side_effect=_post_init_redir):
                    with self.assertRaises(ValueError):
                        rt_store.read_file_content(str(other_voice))

                # Fail-closed when os.lstat raises PermissionError on db_cache
                real_lstat = os.lstat

                def _fail_lstat(p: object, *a: object, **kw: object) -> object:
                    if str(p).endswith("db_cache"):
                        raise PermissionError("stat denied")
                    return real_lstat(p, *a, **kw)  # type: ignore[arg-type]

                with mock.patch.object(os, "lstat", side_effect=_fail_lstat):
                    with self.assertRaises(ValueError):
                        rt_store.allowed_file_roots()

                # P0-01 Defect A: Even if realpath flips AFTER allowed_file_roots() returns, precanonicalized anchors stay pinned!
                approved = rt_store.allowed_file_roots()
                real_realpath = os.path.realpath

                def _late_flip_realpath(p: object, *a: object, **kw: object) -> str:
                    if str(p) == str(approved[1]):
                        return str(rt_other)
                    return real_realpath(str(p), *a, **kw)  # type: ignore[arg-type]

                with mock.patch.object(os.path, "realpath", side_effect=_late_flip_realpath):
                    with self.assertRaises(ValueError):
                        fr.validate_allowed_path(other_voice, approved, roots_precanonicalized=True)

                # P0-01 Defect B: get_image(md5=...) and get_image(chat=...) also enforce runtime allowed_file_roots()
                with (
                    mock.patch.object(ce, "_canonical_path_for_compare", side_effect=_post_init_redir),
                    mock.patch.object(ws, "decode_wechat_dat_image") as m_dec,
                ):
                    with self.assertRaises(ValueError):
                        rt_store.get_image(md5="deadbeef")
                    with self.assertRaises(ValueError):
                        rt_store.get_image(chat="wxid_someone")
                    self.assertEqual(m_dec.call_count, 0)

            # P0-01 Defect B: xwechat_files root, equivalent `..` path, or non-account directory MUST be rejected
            for bad_acct_dir in (xroot1, xroot1 / "sub" / "..", root / "does_not_exist", vhome):
                with self.assertRaises(ValueError):
                    ce.discover_wechat_account_dir(str(bad_acct_dir))
                with self.assertRaises(ValueError):
                    ws.WeChatReadonlyStore(data_dir=root / "safe_state", account_dir=str(bad_acct_dir))

            # P0-01 Defect A: literal `~/...` data_dir expands consistently with validation and never writes into CWD/acct
            fake_home_tilde = root / "tilde_home"
            fake_home_tilde.mkdir(parents=True)
            old_cwd = os.getcwd()
            try:
                os.chdir(acct1)
                with (
                    mock.patch.dict(os.environ, {"HOME": str(fake_home_tilde), "USERPROFILE": str(fake_home_tilde)}, clear=False),
                    mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("offline")),
                    mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot1]),
                ):
                    store_tilde = ws.WeChatReadonlyStore(
                        data_dir=Path("~/wxro_tilde_test_state"),
                        account_dir=str(acct1),
                    )
                    self.assertFalse((acct1 / "~").exists())
                    self.assertFalse(store_tilde.state_dir.is_relative_to(acct1))
                    self.assertTrue(store_tilde.state_dir.is_relative_to(fake_home_tilde.resolve()))
            finally:
                os.chdir(old_cwd)

            # WeChatReadonlyStore rejects overlapping data_dir before writing anything
            with self.assertRaises(ValueError):
                ws.WeChatReadonlyStore(data_dir=acct1 / "bad_state", account_dir=str(acct1))
            self.assertFalse((acct1 / "bad_state").exists())

            # windows_setup_keys.py CLI rejects overlapping --state-dir cleanly with non-zero exit
            script = Path(__file__).resolve().parent.parent / "scripts" / "windows_setup_keys.py"
            r = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--account-dir",
                    str(acct1),
                    "--state-dir",
                    str(acct1 / "bad_cli_state"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertFalse((acct1 / "bad_cli_state").exists())

    def test_error_sanitization_redacts_secrets_across_store_mcp_and_cli(self) -> None:
        fake_secret = "abcdef0123456789" * 4
        short_s1 = "tok_dquote_11"
        short_s2 = "tok_squote_22"
        short_s3 = "tok_mix'quote_33"
        short_s4 = 'tok_mix"quote_44'
        hex32_a = "0123456789abcdef0123456789abcdef"
        hex32_b = "fedcba9876543210fedcba9876543210"
        raw_err = (
            f'Decode failed for "enc_key": "{fake_secret}" '
            f'escaped="enc_key": "part1\\"part2{short_s1}" '
            f'passphrase="{short_s1}" '
            f"enc_key: '{short_s2}' "
            f"""mix1="passphrase": "{short_s3}" """
            f"mix2={{'enc_key': '{short_s4}'}} "
            f"enc_key=x'{hex32_a}' v2_aes_key=x'{hex32_b}' "
            f"esc_lit1=enc_key=x\\'{hex32_a}\\' esc_lit2=v2_aes_key=x\\'{hex32_b}\\' "
            f"kv v2_aes_key={short_s2} "
            f"literal x'{fake_secret}' raw={fake_secret}"
        )
        sanitized = ce.sanitize_error_message(raw_err)
        for tok in (fake_secret, short_s1, short_s2, short_s3, short_s4, hex32_a, hex32_b):
            self.assertNotIn(tok, sanitized)
        self.assertIn("[REDACTED]", sanitized)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            acct = root / "xwechat_files" / "wxid_red_1111"
            (acct / "db_storage").mkdir(parents=True)
            state_dir = root / "state"

            with mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError(raw_err)):
                store = ws.WeChatReadonlyStore(data_dir=state_dir, account_dir=str(acct))
                st = store.status()
                for tok in (fake_secret, short_s1, short_s2, short_s3, short_s4):
                    self.assertNotIn(tok, json.dumps(st))

                srv = ms.WeChatMCPServer(data_dir=state_dir, account_dir=str(acct))
                srv._store = store
                resp = srv.handle_request(
                    {"jsonrpc": "2.0", "id": 55, "method": "tools/call", "params": {"name": "wechat_list_sessions", "arguments": {}}}
                )
                serialized = json.dumps(resp)
                self.assertTrue(resp["result"]["isError"])
                for tok in (fake_secret, short_s1, short_s2, short_s3, short_s4):
                    self.assertNotIn(tok, serialized)

                # Unknown MCP method & multi-layer escaped FileNotFoundError/JSON error also sanitized
                unk = srv.handle_request({"jsonrpc": "2.0", "id": 56, "method": f"bad/{fake_secret}/enc_key='{short_s2}'", "params": {}})
                self.assertNotIn(fake_secret, json.dumps(unk))
                self.assertNotIn(short_s2, json.dumps(unk))

                fnf_err = FileNotFoundError(2, "No such file", f"enc_key=x\\'{hex32_a}\\'")
                json_err_msg = json.dumps({"detail": f"v2_aes_key=x\\'{hex32_b}\\'"})
                for exc_obj, secret_tok in ((fnf_err, hex32_a), (RuntimeError(json_err_msg), hex32_b)):
                    with mock.patch.object(store, "list_sessions", side_effect=exc_obj):
                        resp_esc = srv.handle_request(
                            {"jsonrpc": "2.0", "id": 57, "method": "tools/call", "params": {"name": "wechat_list_sessions", "arguments": {}}}
                        )
                        self.assertNotIn(secret_tok, json.dumps(resp_esc))

            # refresh_keys() with JSONDecodeError preserves clean sanitized RuntimeError (no TypeError crash!)
            with mock.patch.object(
                ws,
                "extract_all_db_keys",
                side_effect=json.JSONDecodeError(f'bad "enc_key": "{fake_secret}"', "{}", 0),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    store.refresh_keys()
                self.assertNotIn(fake_secret, str(ctx.exception))

            # Windows, Linux, macOS helpers + MCP entrypoint argparse errors NEVER echo sensitive values or pseudo-flags
            bad_json = root / "broken.json"
            bad_json.write_text('{bad json "enc_key": "' + fake_secret + '"', encoding="utf-8")
            unrec_secret = "UNREC_SECRET_999"
            pseudo_flag_marker = "DummyMarker_254"
            pseudo_flag_arg = f"argument --{pseudo_flag_marker}: ignored explicit argument"
            mixed_arg = f"enc_key='a\"{short_s4}'"
            for script_name in ("windows_setup_keys.py", "linux_setup_keys.py", "macos_setup_keys.py"):
                script = Path(__file__).resolve().parent.parent / "scripts" / script_name
                cases = [
                    ["--account-dir", str(acct), "--state-dir", str(state_dir), "--import-keys", str(root / f"missing_{fake_secret}.json")],
                    ["--account-dir", str(acct), "--state-dir", str(state_dir), "--import-keys", str(bad_json)],
                    ["--account-dir", str(acct), "--account", f"wxid_other_{fake_secret}", "--check"],
                    ["--unknown-flag", unrec_secret],
                    [f"--help={unrec_secret}"],
                    [f"--acc={unrec_secret}"],
                    [pseudo_flag_arg],
                ]
                if script_name != "macos_setup_keys.py":
                    cases.extend([["--pid", fake_secret], ["--pid", mixed_arg]])
                else:
                    cases.extend([["--timeout", fake_secret], ["--timeout", mixed_arg]])
                for extra_args in cases:
                    r_cli = subprocess.run(
                        [sys.executable, str(script), *extra_args],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    combined = r_cli.stdout + r_cli.stderr
                    self.assertNotEqual(r_cli.returncode, 0, msg=f"{script_name} {extra_args}")
                    for tok in (fake_secret, short_s4, unrec_secret, pseudo_flag_marker):
                        self.assertNotIn(tok, combined, msg=f"{script_name} {extra_args} leaked secret")
                    self.assertNotIn("Traceback", combined, msg=f"{script_name} {extra_args} leaked traceback")

            mcp_script = Path(__file__).resolve().parent.parent / "server" / "mcp_server.py"
            for mcp_args in (
                ["--pid", fake_secret],
                ["--pid", mixed_arg],
                ["--unknown-flag", unrec_secret],
                [f"--help={unrec_secret}"],
                [f"--acc={unrec_secret}"],
                [pseudo_flag_arg],
            ):
                r_mcp = subprocess.run(
                    [sys.executable, str(mcp_script), *mcp_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                combined = r_mcp.stdout + r_mcp.stderr
                self.assertEqual(r_mcp.returncode, 2)
                for tok in (fake_secret, short_s4, unrec_secret, pseudo_flag_marker):
                    self.assertNotIn(tok, combined)

    def test_account_dir_only_isolation_and_exact_conflict_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xroot1 = root / "r1" / "xwechat_files"
            xroot2 = root / "r2" / "xwechat_files"
            acct_a = xroot1 / "wxid_demo_1111"
            acct_b = xroot1 / "wxid_demo_extra_2222"
            acct_same_name = xroot2 / "wxid_demo_1111"
            acct_slug1 = xroot1 / "wxid_a+1"
            acct_slug2 = xroot1 / "wxid_a_1"
            for d in (acct_a, acct_b, acct_same_name, acct_slug1, acct_slug2):
                (d / "db_storage").mkdir(parents=True)
            base_state = root / "shared_state"

            # Prefix substring account MUST NOT match a different account_dir!
            with self.assertRaises(ValueError):
                ce.discover_wechat_account_dir(str(acct_b), account="wxid_demo")
            self.assertEqual(ce.discover_wechat_account_dir(str(acct_a), account="wxid_demo"), acct_a.resolve())

            # Explicit account_dir-only stores MUST isolate across different names, same folder name in another root,
            # slug-colliding folder names, AND relative paths `.` / `db_storage`!
            with mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("offline")):
                store_a = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=str(acct_a))
                store_b = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=str(acct_b))
                store_same = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=str(acct_same_name))
                store_s1 = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=str(acct_slug1))
                store_s2 = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=str(acct_slug2))

                state_dirs = {
                    store_a.state_dir,
                    store_b.state_dir,
                    store_same.state_dir,
                    store_s1.state_dir,
                    store_s2.state_dir,
                }
                self.assertEqual(len(state_dirs), 5)

                # Relative `.` and `db_storage` paths from two accounts must resolve cleanly & isolate!
                old_cwd = os.getcwd()
                try:
                    os.chdir(acct_a)
                    st_rel_a = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=".")
                    st_rel_a_db = ws.WeChatReadonlyStore(data_dir=base_state, account_dir="db_storage")
                    os.chdir(acct_same_name)
                    st_rel_b = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=".")
                finally:
                    os.chdir(old_cwd)
                self.assertEqual(st_rel_a.state_dir, store_a.state_dir)
                self.assertEqual(st_rel_a_db.state_dir, store_a.state_dir)
                self.assertEqual(st_rel_b.state_dir, store_same.state_dir)
                self.assertNotEqual(st_rel_a.state_dir, st_rel_b.state_dir)

                store_a.voice_engine._save_chat_cache("wxid_chat1", {"7": {"text": "account-a-only", "duration_sec": 3.0}})
                self.assertIsNotNone(store_a.voice_engine.get_cached_entry("wxid_chat1", 7))
                self.assertIsNone(store_b.voice_engine.get_cached_entry("wxid_chat1", 7))
                self.assertIsNone(store_same.voice_engine.get_cached_entry("wxid_chat1", 7))

            # Isolated Linux passphrase lookup must NOT fall back to shared global home passphrase
            fake_home = root / "fake_home"
            global_dir = fake_home / ".wechat-readonly-mcp"
            global_dir.mkdir(parents=True)
            (global_dir / "linux_passphrase.json").write_text(
                json.dumps({"passphrase": "1" * 64}), encoding="utf-8"
            )
            with mock.patch.object(ce, "_effective_user_home", return_value=fake_home):
                self.assertIsNotNone(ce.load_linux_passphrase(global_dir))
                self.assertIsNone(ce.load_linux_passphrase(store_a.state_dir))

            # P1-03: macOS setup helper aligns isolated state directories with Store
            mac_script = Path(__file__).resolve().parent.parent / "scripts" / "macos_setup_keys.py"
            k_a, s_a = bytes(range(11, 43)), b"maca-salt-000001"
            k_b, s_b = bytes(range(22, 54)), b"macb-salt-000002"
            (acct_a / "db_storage" / "session").mkdir(parents=True, exist_ok=True)
            (acct_b / "db_storage" / "session").mkdir(parents=True, exist_ok=True)
            (acct_a / "db_storage" / "session" / "session.db").write_bytes(_make_encrypted_sqlcipher4_page1(k_a, s_a, b"ma"))
            (acct_b / "db_storage" / "session" / "session.db").write_bytes(_make_encrypted_sqlcipher4_page1(k_b, s_b, b"mb"))
            in_a = root / "in_mac_a.json"
            in_b = root / "in_mac_b.json"
            in_a.write_text(json.dumps({"session/session.db": {"enc_key": k_a.hex(), "salt": s_a.hex()}}), encoding="utf-8")
            in_b.write_text(json.dumps({"session/session.db": {"enc_key": k_b.hex(), "salt": s_b.hex()}}), encoding="utf-8")
            mac_base = root / "mac_state_base"
            r_ma = subprocess.run(
                [sys.executable, str(mac_script), "--account-dir", str(acct_a), "--state-dir", str(mac_base), "--import-keys", str(in_a)],
                capture_output=True, text=True, check=False,
            )
            r_mb = subprocess.run(
                [sys.executable, str(mac_script), "--account-dir", str(acct_b), "--state-dir", str(mac_base), "--import-keys", str(in_b)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r_ma.returncode, 0, msg=r_ma.stderr + r_ma.stdout)
            self.assertEqual(r_mb.returncode, 0, msg=r_mb.stderr + r_mb.stdout)
            exp_a = ce.resolve_account_state_dir(mac_base, acct_a.name, configured_dir=str(acct_a), account_dir=acct_a) / "all_keys.json"
            exp_b = ce.resolve_account_state_dir(mac_base, acct_b.name, configured_dir=str(acct_b), account_dir=acct_b) / "all_keys.json"
            self.assertNotEqual(exp_a, exp_b)
            self.assertEqual(json.loads(exp_a.read_text(encoding="utf-8"))["session/session.db"]["enc_key"], k_a.hex())
            self.assertEqual(json.loads(exp_b.read_text(encoding="utf-8"))["session/session.db"]["enc_key"], k_b.hex())

            # P1-03: --check enforces same state-dir boundary & missing pinned account never falls back to global cache
            r_mac_bad = subprocess.run(
                [sys.executable, str(mac_script), "--account-dir", str(acct_a), "--state-dir", str(acct_a / "bad"), "--check"],
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(r_mac_bad.returncode, 0)
            with mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot1]):
                miss_win = ce.check_windows_environment(state_dir=global_dir, account="wxid_nonexistent_999")
                self.assertEqual(miss_win["state_dir"], "")
                self.assertFalse(miss_win["all_keys_cached"])
                miss_lin = ce.check_linux_environment(state_dir=global_dir, account="wxid_nonexistent_999")
                self.assertEqual(miss_lin["state_dir"], "")
                self.assertFalse(miss_lin["passphrase_cached"])

    def test_runtime_cache_health_invalidates_when_dbs_removed_or_partial_invalid(self) -> None:
        key1 = bytes(range(1, 33))
        key2 = bytes(range(2, 34))
        bad_key = bytes(range(99, 131))
        salt1, salt2, salt3 = b"hlth-salt-000001", b"hlth-salt-000002", b"hlth-salt-000003"
        p1 = _make_encrypted_sqlcipher4_page1(key1, salt1, b"db1")
        p2 = _make_encrypted_sqlcipher4_page1(key2, salt2, b"db2")
        p3 = _make_encrypted_sqlcipher4_page1(key2, salt3, b"db3")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xroot = root / "xwechat_files"
            acct = xroot / "wxid_hlth_3333"
            db_root = acct / "db_storage"
            (db_root / "session").mkdir(parents=True)
            (db_root / "message").mkdir(parents=True)
            f1 = db_root / "session" / "session.db"
            f2 = db_root / "message" / "media_0.db"
            f3 = db_root / "message" / "message_0.db"
            f1.write_bytes(p1)
            f2.write_bytes(p2)
            f3.write_bytes(p3)

            base_state = root / "state"
            acct_state = ce.resolve_account_state_dir(
                base_state, acct.name, configured_dir=str(acct), account_dir=acct
            )
            acct_state.mkdir(parents=True)
            (acct_state / "all_keys.json").write_text(
                json.dumps(
                    {
                        "session/session.db": {"enc_key": key1.hex(), "salt": salt1.hex()},
                        "message/media_0.db": {"enc_key": key2.hex(), "salt": salt2.hex()},
                        "message/message_0.db": {"enc_key": key2.hex(), "salt": salt3.hex()},
                    }
                ),
                encoding="utf-8",
            )

            with mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("offline")):
                store = ws.WeChatReadonlyStore(data_dir=base_state, account_dir=str(acct))
                st0 = store.status()
                self.assertTrue(st0["ok"])
                self.assertEqual(st0["databases_unlocked"], 3)
                self.assertEqual(st0["disk_db_count"], 3)
                self.assertEqual(st0["message_shards"], 1)
                self.assertTrue(st0["voice_db_unlocked"])
                self.assertEqual(st0["cached_keys_missing_on_disk"], 0)

                # P1-04: Transient OSError on an existing DB MUST NOT destructively prune its valid cached key!
                real_open = open

                def _block_f2(file: object, *args: object, **kwargs: object) -> object:
                    if str(file).endswith("media_0.db"):
                        raise PermissionError("temporary lock")
                    return real_open(file, *args, **kwargs)  # type: ignore[call-overload]

                with mock.patch("builtins.open", side_effect=_block_f2):
                    res_tr_lin = ce.extract_linux_db_keys(str(db_root), acct_state / "all_keys.json")
                    self.assertTrue(res_tr_lin["unreadable_cached"])
                    self.assertEqual(len(res_tr_lin["keys"]), 3)
                    res_tr_mac = ce.extract_macos_db_keys(str(db_root), acct_state / "all_keys.json")
                    self.assertTrue(res_tr_mac["unreadable_cached"])
                    self.assertEqual(len(res_tr_mac["keys"]), 3)
                    # Unreadable existing DB is reported truthfully in status()
                    st_unr = store.status()
                    self.assertFalse(st_unr["ok"])
                    self.assertEqual(st_unr["unreadable_db_count"], 1)
                # Once transient PermissionError clears, all 3/3 cached keys still exist and verify!
                self.assertEqual(len(json.loads((acct_state / "all_keys.json").read_text(encoding="utf-8"))), 3)
                self.assertTrue(store.status()["ok"])

                # P1-04 Defect A: Transient unreadable old DB + newly added 4th DB MUST preserve old unreadable key!
                passphrase_b = bytes(range(30, 62))
                k_d1 = hashlib.pbkdf2_hmac("sha512", passphrase_b, salt1, 256000, dklen=ce.KEY_SZ)
                k_d2 = hashlib.pbkdf2_hmac("sha512", passphrase_b, salt2, 256000, dklen=ce.KEY_SZ)
                k_d3 = hashlib.pbkdf2_hmac("sha512", passphrase_b, salt3, 256000, dklen=ce.KEY_SZ)
                salt4 = b"hlth-salt-000004"
                k_d4 = hashlib.pbkdf2_hmac("sha512", passphrase_b, salt4, 256000, dklen=ce.KEY_SZ)
                p4_dir = root / "p104_combo"
                (p4_dir / "session").mkdir(parents=True)
                (p4_dir / "message").mkdir(parents=True)
                (p4_dir / "session" / "session.db").write_bytes(_make_encrypted_sqlcipher4_page1(k_d1, salt1, b"d1"))
                (p4_dir / "message" / "media_0.db").write_bytes(_make_encrypted_sqlcipher4_page1(k_d2, salt2, b"d2"))
                (p4_dir / "message" / "message_0.db").write_bytes(_make_encrypted_sqlcipher4_page1(k_d3, salt3, b"d3"))
                p4_keys = root / "p104_state" / "all_keys.json"
                ce.extract_linux_db_keys(str(p4_dir), p4_keys, passphrase_hex=passphrase_b.hex())
                # Now add 4th DB while media_0.db is temporarily unreadable -> rewrite MUST keep all 4 keys!
                (p4_dir / "message" / "message_1.db").write_bytes(_make_encrypted_sqlcipher4_page1(k_d4, salt4, b"d4"))
                with mock.patch("builtins.open", side_effect=_block_f2):
                    res_combo_lin = ce.extract_linux_db_keys(str(p4_dir), p4_keys, passphrase_hex=passphrase_b.hex())
                    self.assertIn("message/media_0.db", res_combo_lin["keys"])
                    self.assertIn("message/message_1.db", res_combo_lin["keys"])
                    self.assertEqual(len(res_combo_lin["keys"]), 4)
                    res_combo_mac = ce.extract_macos_db_keys(str(p4_dir), p4_keys, passphrase_hex=passphrase_b.hex())
                    self.assertIn("message/media_0.db", res_combo_mac["keys"])
                    self.assertIn("message/message_1.db", res_combo_mac["keys"])
                    self.assertEqual(len(res_combo_mac["keys"]), 4)

                # P1-04 Defect B: Direct os.stat errors (e.g. WinError 21 / 1921) classify as 'unreadable', NEVER 'confirmed_missing'
                for win_err in (21, 1921):
                    os_err = OSError(22, "device not ready")
                    os_err.winerror = win_err  # type: ignore[attr-defined]
                    with mock.patch.object(os, "stat", side_effect=os_err):
                        self.assertEqual(ce.classify_db_path_status(f2), "unreadable")

                # P1-04 Defect A: Old DB unreadable ONLY during scan (recovered before write) is STILL preserved,
                # and PermissionError reading existing all_keys.json propagates instead of overwriting!
                p4_db_files_no_media, p4_salts_no_media = ce.collect_db_files(str(p4_dir))
                p4_db_files_scan_skip = [row for row in p4_db_files_no_media if row[0] != "message/media_0.db"]
                p4_kmap_skip = {salt1.hex(): k_d1.hex(), salt3.hex(): k_d3.hex(), salt4.hex(): k_d4.hex()}
                written_rec = ce._write_keys_file(p4_db_files_scan_skip, p4_kmap_skip, p4_keys, db_dir=str(p4_dir))
                self.assertIn("message/media_0.db", written_rec)
                self.assertEqual(len(written_rec), 4)

                # Reading existing all_keys.json fails with PermissionError OR WinError 21/1921 on os.stat -> MUST raise (never clobber!)
                def _block_keys_read(self_path: Path, *a: object, **kw: object) -> str:
                    if self_path == p4_keys:
                        raise PermissionError("cannot read existing all_keys.json")
                    return Path.read_text(self_path, *a, **kw)  # type: ignore[misc]

                with mock.patch.object(Path, "read_text", autospec=True, side_effect=_block_keys_read):
                    with self.assertRaises(PermissionError):
                        ce._write_keys_file(p4_db_files_scan_skip, p4_kmap_skip, p4_keys, db_dir=str(p4_dir))

                real_os_stat = os.stat
                for win_err in (21, 1921):
                    def _stat_err_primary(p: object, *a: object, _code: int = win_err, **kw: object) -> object:
                        if Path(str(p)) == p4_keys:
                            err = OSError(22, "device not ready")
                            err.winerror = _code  # type: ignore[attr-defined]
                            raise err
                        return real_os_stat(p, *a, **kw)  # type: ignore[arg-type]

                    before_primary = p4_keys.read_text(encoding="utf-8")
                    with mock.patch.object(os, "stat", side_effect=_stat_err_primary):
                        with self.assertRaises(OSError):
                            ce._write_keys_file(p4_db_files_scan_skip, p4_kmap_skip, p4_keys, db_dir=str(p4_dir))
                    self.assertEqual(p4_keys.read_text(encoding="utf-8"), before_primary)

                # P1-04 Defect C: 0 newly verified entries MUST raise even when an unreadable old entry exists!
                with mock.patch("builtins.open", side_effect=_block_f2):
                    with self.assertRaises(RuntimeError):
                        ce._write_keys_file(p4_db_files_scan_skip, {}, p4_keys, db_dir=str(p4_dir))

                # P1-04 Defect C (same-salt partial verification): 2 DBs share 16-byte salt, only 1 verifies -> write & report 1/2!
                ss_acct = xroot / "wxid_samesalt_4444"
                ss_db_dir = ss_acct / "db_storage"
                (ss_db_dir / "session").mkdir(parents=True)
                (ss_db_dir / "message").mkdir(parents=True)
                ss_salt = b"same-salt-000001"
                ss_k_good = bytes(range(41, 73))
                ss_k_other = bytes(range(73, 105))
                (ss_db_dir / "session" / "session.db").write_bytes(_make_encrypted_sqlcipher4_page1(ss_k_good, ss_salt, b"good"))
                (ss_db_dir / "message" / "message_0.db").write_bytes(_make_encrypted_sqlcipher4_page1(ss_k_other, ss_salt, b"bad"))
                ss_db_files, _ = ce.collect_db_files(str(ss_db_dir))
                ss_out = root / "ss_direct" / "all_keys.json"
                ss_rels: list[str] = []
                ss_written = ce._write_keys_file(
                    ss_db_files,
                    {ss_salt.hex(): ss_k_good.hex()},
                    ss_out,
                    db_dir=str(ss_db_dir),
                    verified_rels_out=ss_rels,
                )
                self.assertEqual(ss_rels, ["session/session.db"])
                self.assertEqual(list(ss_written.keys()), ["session/session.db"])
                self.assertNotIn("message/message_0.db", ss_written)
                # All 3 platform CLIs (--import-keys) MUST write only verified DB and report 1/2 (never 2/2)!
                ss_import = root / "ss_import.json"
                ss_import.write_text(
                    json.dumps(
                        {
                            "session/session.db": {"enc_key": ss_k_good.hex(), "salt": ss_salt.hex()},
                            "message/message_0.db": {"enc_key": ss_k_good.hex(), "salt": ss_salt.hex()},
                        }
                    ),
                    encoding="utf-8",
                )
                scripts_root = Path(__file__).resolve().parent.parent / "scripts"
                for cli_name in ("windows_setup_keys.py", "linux_setup_keys.py", "macos_setup_keys.py"):
                    cli_state = root / f"ss_cli_{cli_name.split('_')[0]}"
                    r_ss = subprocess.run(
                        [
                            sys.executable,
                            str(scripts_root / cli_name),
                            "--account-dir",
                            str(ss_acct),
                            "--state-dir",
                            str(cli_state),
                            "--import-keys",
                            str(ss_import),
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(r_ss.returncode, 0, msg=f"{cli_name}: {r_ss.stderr}{r_ss.stdout}")
                    self.assertIn("1/2", r_ss.stdout, msg=f"{cli_name} miscounted same-salt partial verify: {r_ss.stdout}")
                    self.assertNotIn("2/2", r_ss.stdout)
                    cli_acct_state = ce.resolve_account_state_dir(
                        cli_state, ss_acct.name, configured_dir=str(ss_acct), account_dir=ss_acct
                    )
                    cli_saved = json.loads((cli_acct_state / "all_keys.json").read_text(encoding="utf-8"))
                    self.assertEqual(list(cli_saved.keys()), ["session/session.db"])

                # Same-salt partial verification across all 3 platform extractors (macOS, Linux, Windows unmatched_dbs)
                ss_pass = bytes(range(60, 92))
                ss_salt_ext = b"same-salt-ext001"
                ss_k_pb = hashlib.pbkdf2_hmac("sha512", ss_pass, ss_salt_ext, 256000, dklen=ce.KEY_SZ)
                ss_ext_dir = root / "ss_ext_db"
                (ss_ext_dir / "session").mkdir(parents=True)
                (ss_ext_dir / "message").mkdir(parents=True)
                (ss_ext_dir / "session" / "session.db").write_bytes(
                    _make_encrypted_sqlcipher4_page1(ss_k_pb, ss_salt_ext, b"ext-good")
                )
                (ss_ext_dir / "message" / "message_0.db").write_bytes(
                    _make_encrypted_sqlcipher4_page1(ss_k_other, ss_salt_ext, b"ext-bad")
                )
                res_ss_mac = ce.extract_macos_db_keys(
                    str(ss_ext_dir), root / "ss_ext_mac" / "all_keys.json", passphrase_hex=ss_pass.hex()
                )
                self.assertEqual((res_ss_mac["matched"], res_ss_mac["total"]), (1, 2))
                self.assertEqual(list(res_ss_mac["keys"].keys()), ["session/session.db"])
                res_ss_lin = ce.extract_linux_db_keys(
                    str(ss_ext_dir), root / "ss_ext_lin" / "all_keys.json", passphrase_hex=ss_pass.hex()
                )
                self.assertEqual((res_ss_lin["matched"], res_ss_lin["total"]), (1, 2))
                self.assertEqual(list(res_ss_lin["keys"].keys()), ["session/session.db"])
                ss_win_keys = root / "ss_ext_win" / "all_keys.json"
                ss_win_keys.parent.mkdir(parents=True)
                ss_win_keys.write_text(
                    json.dumps({"session/session.db": {"enc_key": ss_k_pb.hex(), "salt": ss_salt_ext.hex()}}),
                    encoding="utf-8",
                )
                fake_k32 = mock.MagicMock()
                fake_k32.OpenProcess.return_value = 1234
                fake_k32.CloseHandle.return_value = 1
                with (
                    mock.patch.object(ce, "_get_weixin_pids", return_value=[(100, 1024)]),
                    mock.patch.object(ce, "_kernel32", fake_k32),
                    mock.patch.object(ce, "_enum_proc_regions_detailed", return_value=[]),
                ):
                    res_ss_win = ce.extract_windows_db_keys(str(ss_ext_dir), ss_win_keys, merge_existing=True)
                self.assertEqual((res_ss_win["matched"], res_ss_win["total"]), (1, 2))
                self.assertEqual(res_ss_win["unmatched_dbs"], ["message/message_0.db"])
                self.assertEqual(list(res_ss_win["keys"].keys()), ["session/session.db"])

                # P1-04 Defect B (sync): Secondary target's unique unreadable-DB entry is preserved across sync,
                # WinError 21/1921 on secondary all_keys.json aborts without clobbering, AND missing/corrupt/empty/malformed source fails!
                sync_src = root / "sync_primary"
                sync_dst = root / "sync_secondary"
                sync_dst_new = root / "sync_secondary_nonexistent"
                sync_src.mkdir()
                sync_dst.mkdir()
                (sync_src / "all_keys.json").write_text(
                    json.dumps({"session/session.db": {"enc_key": k_d1.hex(), "salt": salt1.hex()}}),
                    encoding="utf-8",
                )
                (sync_dst / "all_keys.json").write_text(
                    json.dumps({"message/media_0.db": {"enc_key": k_d2.hex(), "salt": salt2.hex()}}),
                    encoding="utf-8",
                )
                for win_err in (21, 1921):
                    dst_keys_path = sync_dst / "all_keys.json"
                    before_dst = dst_keys_path.read_text(encoding="utf-8")

                    def _stat_err_dst(p: object, *a: object, _code: int = win_err, _target: Path = dst_keys_path, **kw: object) -> object:
                        if Path(str(p)) == _target:
                            err = OSError(22, "device not ready")
                            err.winerror = _code  # type: ignore[attr-defined]
                            raise err
                        return real_os_stat(p, *a, **kw)  # type: ignore[arg-type]

                    with mock.patch.object(os, "stat", side_effect=_stat_err_dst):
                        with self.assertRaises(OSError):
                            ce.sync_keys_file_to_targets(sync_src / "all_keys.json", [sync_dst], db_dir=str(p4_dir))
                    self.assertEqual(dst_keys_path.read_text(encoding="utf-8"), before_dst)

                # Missing, unreadable, corrupt JSON, non-dict, empty, _meta-only, mixed-malformed, and non-string enc_key
                # sync sources MUST fail loudly WITHOUT modifying existing secondary cache OR creating a new one!
                before_dst_strict = (sync_dst / "all_keys.json").read_text(encoding="utf-8")
                with self.assertRaises(FileNotFoundError):
                    ce.sync_keys_file_to_targets(root / "does_not_exist.json", [sync_dst, sync_dst_new], db_dir=str(p4_dir))
                bad_sync_src = root / "bad_sync_src.json"
                bad_sync_src.write_text("{corrupt json", encoding="utf-8")
                with self.assertRaises(json.JSONDecodeError):
                    ce.sync_keys_file_to_targets(bad_sync_src, [sync_dst, sync_dst_new], db_dir=str(p4_dir))

                def _block_src_read(self_path: Path, *a: object, **kw: object) -> str:
                    if self_path == (sync_src / "all_keys.json"):
                        raise PermissionError("sync source unreadable")
                    return Path.read_text(self_path, *a, **kw)  # type: ignore[misc]

                with mock.patch.object(Path, "read_text", autospec=True, side_effect=_block_src_read):
                    with self.assertRaises(PermissionError):
                        ce.sync_keys_file_to_targets(sync_src / "all_keys.json", [sync_dst, sync_dst_new], db_dir=str(p4_dir))

                valid_entry = {"enc_key": k_d1.hex(), "salt": salt1.hex()}
                malformed_payloads: list[object] = [
                    [],
                    {},
                    {"_meta": {"version": 1}},
                    {"a.db": valid_entry, "b.db": {"enc_key": ""}},
                    {"a.db": valid_entry, "b.db": {"enc_key": None}},
                    {"a.db": valid_entry, "b.db": {}},
                    {"a.db": valid_entry, "b.db": "not_a_dict"},
                    {"a.db": valid_entry, "b.db": {"enc_key": False}},
                    {"a.db": valid_entry, "b.db": {"enc_key": "1" * 63}},
                    {"a.db": valid_entry, "b.db": {"enc_key": "g" * 64}},
                    {"a.db": {"enc_key": int("1" * 64)}},
                    {"a.db": {"enc_key": k_d1.hex(), "salt": 12345}},
                    {"a.db": {"enc_key": k_d1.hex(), "salt": None}},
                    {"a.db": valid_entry, "b.db": {"enc_key": k_d1.hex(), "salt": None}},
                    {"a.db": {"enc_key": k_d1.hex(), "salt": None}, "b.db": valid_entry},
                    {"a.db": valid_entry, "b.db": {"enc_key": k_d1.hex(), "salt": ""}},
                    {"a.db": valid_entry, "b.db": {"enc_key": k_d1.hex(), "salt": "1" * 31}},
                    {"a.db": valid_entry, "b.db": {"enc_key": k_d1.hex(), "salt": "1" * 33}},
                    {"a.db": valid_entry, "b.db": {"enc_key": k_d1.hex(), "salt": "g" * 32}},
                    {"a.db": valid_entry, "": valid_entry},
                    {"a.db": valid_entry, "   ": valid_entry},
                ]
                malformed_file = root / "malformed_sync_src.json"
                for idx, payload in enumerate(malformed_payloads):
                    malformed_file.write_text(json.dumps(payload), encoding="utf-8")
                    with self.assertRaises(ValueError, msg=f"malformed payload #{idx} did not raise ValueError"):
                        ce.sync_keys_file_to_targets(malformed_file, [sync_dst, sync_dst_new], db_dir=str(p4_dir))
                    self.assertEqual((sync_dst / "all_keys.json").read_text(encoding="utf-8"), before_dst_strict)
                    self.assertFalse((sync_dst_new / "all_keys.json").exists())

                # All 3 CLI wrappers fail with non-zero exit code for BOTH empty enc_key AND explicit null salt!
                if str(scripts_root) not in sys.path:
                    sys.path.insert(0, str(scripts_root))
                import linux_setup_keys as lsk_mod  # noqa: E402
                import macos_setup_keys as msk_mod  # noqa: E402
                import windows_setup_keys as wsk_mod  # noqa: E402

                for cli_bad_payload in (
                    {"a.db": valid_entry, "b.db": {"enc_key": ""}},
                    {"a.db": valid_entry, "b.db": {"enc_key": k_d1.hex(), "salt": None}},
                ):
                    malformed_file.write_text(json.dumps(cli_bad_payload), encoding="utf-8")
                    for cli_mod, extra_kw in (
                        (wsk_mod, {"account_dir": ss_acct}),
                        (lsk_mod, {"account_dir": ss_acct}),
                        (msk_mod, {"account_dir": ss_acct}),
                    ):
                        with mock.patch.object(cli_mod, "_run_cli", side_effect=lambda _a, _m=cli_mod, _kw=extra_kw: (
                            _m._sync_keys_to_targets(malformed_file, [sync_dst, sync_dst_new], db_dir=str(p4_dir), **_kw) or 0
                        )):
                            with mock.patch.object(sys, "argv", ["cli.py"]):
                                self.assertNotEqual(cli_mod.main(), 0)
                        self.assertEqual((sync_dst / "all_keys.json").read_text(encoding="utf-8"), before_dst_strict)
                        self.assertFalse((sync_dst_new / "all_keys.json").exists())

                with mock.patch("builtins.open", side_effect=_block_f2):
                    ce.sync_keys_file_to_targets(sync_src / "all_keys.json", [sync_dst], db_dir=str(p4_dir))
                synced_dst = json.loads((sync_dst / "all_keys.json").read_text(encoding="utf-8"))
                self.assertIn("session/session.db", synced_dst)
                self.assertIn("message/media_0.db", synced_dst)

                # P1-04 Defect D: 1 readable unmatched new DB + 1 unwalked unreadable cached DB -> unmatched_disk_db_count == 1
                with mock.patch.object(ws, "classify_db_path_status", return_value="unreadable"):
                    audit_unm = store._audit_keys_against_disk(
                        {"ghost/unwalked_locked.db": {"enc_key": key1.hex(), "salt": salt1.hex()}}
                    )
                    self.assertEqual(audit_unm["disk_db_count"], 3)
                    self.assertEqual(audit_unm["unreadable_db_count"], 1)
                    self.assertEqual(audit_unm["unmatched_disk_db_count"], 3)

                # Corrupt media_0.db cached key -> voice_db_unlocked MUST flip False and ok MUST flip False
                store.all_keys["message/media_0.db"] = {"enc_key": bad_key.hex(), "salt": salt2.hex()}
                st_inv = store.status()
                self.assertFalse(st_inv["ok"])
                self.assertFalse(st_inv["voice_db_unlocked"])
                self.assertEqual(st_inv["databases_unlocked"], 2)
                self.assertEqual(st_inv["cached_keys_invalid"], 1)

                # Remove media_0.db & message_0.db from disk -> missing_on_disk=2, ok=False, voice=False, shards=0
                store.all_keys["message/media_0.db"] = {"enc_key": key2.hex(), "salt": salt2.hex()}
                f2.unlink()
                f3.unlink()
                st_part = store.status()
                self.assertFalse(st_part["ok"])
                self.assertFalse(st_part["voice_db_unlocked"])
                self.assertEqual(st_part["message_shards"], 0)
                self.assertEqual(st_part["cached_keys_missing_on_disk"], 2)
                self.assertEqual(st_part["databases_unlocked"], 1)

                # P1-04: Cached refresh after partial DB deletion prunes ghost keys so refresh_result.ok == status.ok
                lin_res = ce.extract_linux_db_keys(str(db_root), acct_state / "all_keys.json")
                self.assertEqual(lin_res["source"], "cached_keys")
                self.assertEqual(lin_res["matched"], 1)
                self.assertEqual(len(lin_res["keys"]), 1)
                # Re-seed ghost entries for macOS cached refresh check
                (acct_state / "all_keys.json").write_text(
                    json.dumps(
                        {
                            "session/session.db": {"enc_key": key1.hex(), "salt": salt1.hex()},
                            "message/media_0.db": {"enc_key": key2.hex(), "salt": salt2.hex()},
                        }
                    ),
                    encoding="utf-8",
                )
                mac_res = ce.extract_macos_db_keys(str(db_root), acct_state / "all_keys.json")
                self.assertEqual(mac_res["source"], "cached_keys")
                self.assertEqual(mac_res["matched"], 1)
                self.assertEqual(len(mac_res["keys"]), 1)
                with mock.patch.object(ws, "extract_all_db_keys", return_value=mac_res):
                    st_ref = store.status(refresh_keys=True)
                    self.assertEqual(st_ref["ok"], st_ref["refresh_result"]["ok"])
                    self.assertTrue(st_ref["ok"])
                    self.assertEqual(st_ref["cached_keys_missing_on_disk"], 0)
                    self.assertEqual(st_ref["databases_unlocked"], 1)

                # P1-04: Single audit snapshot guarantees status(refresh_keys=True) NEVER contradicts refresh_result
                # even if a DB vanishes right after refresh_keys extracts keys!
                def _extract_then_delete(*_args: object, **_kwargs: object) -> dict[str, object]:
                    f1.unlink()
                    return mac_res

                with mock.patch.object(ws, "extract_all_db_keys", side_effect=_extract_then_delete):
                    st_race = store.status(refresh_keys=True)
                    self.assertEqual(st_race["ok"], st_race["refresh_result"]["ok"])
                    self.assertFalse(st_race["ok"])
                    self.assertEqual(st_race["cached_keys_missing_on_disk"], st_race["refresh_result"]["missing_on_disk_dbs"])
                    self.assertEqual(st_race["cached_keys_missing_on_disk"], 1)
                # Restore f1 for the final unlink + failed refresh assertion below
                f1.write_bytes(p1)

                # Remove final DB & fail refresh -> ok=False, disk_db_count=0, cached_keys_total=0
                f1.unlink()
                with self.assertRaises(RuntimeError):
                    store.refresh_keys()
                st_after = store.status()
                self.assertFalse(st_after["ok"])
                self.assertEqual(st_after["disk_db_count"], 0)
                self.assertEqual(st_after["databases_unlocked"], 0)
                self.assertEqual(st_after["cached_keys_verified_on_disk"], 0)
                self.assertFalse(st_after["voice_db_unlocked"])
                self.assertIn("offline", st_after["last_key_error"])

    def test_unverified_cache_with_empty_db_dir_never_reports_ok_and_env_account_consistency(self) -> None:
        fake_key = bytes(range(1, 33))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            xroot = root / "xwechat_files"
            acct = xroot / "wxid_env_2222"
            (acct / "db_storage").mkdir(parents=True)
            base_state = root / "state"
            acct_state = ce.resolve_account_state_dir(base_state, acct.name, "wxid_env", account_dir=acct)
            acct_state.mkdir(parents=True)
            (acct_state / "all_keys.json").write_text(
                json.dumps({"session/session.db": {"enc_key": fake_key.hex(), "salt": "00" * 16}}),
                encoding="utf-8",
            )

            # P1-03: conflicting account + account_dir rejected
            with self.assertRaises(ValueError):
                ce.discover_wechat_account_dir(str(acct), account="wxid_other")

            # P1-03 & P1-04: WECHAT_ACCOUNT env aligns state dir & empty DB dir refuses unverified cache
            with (
                mock.patch.object(ce, "_candidate_xwechat_roots", return_value=[xroot]),
                mock.patch.dict(os.environ, {"WECHAT_ACCOUNT": "wxid_env"}, clear=False),
                mock.patch.object(ws, "extract_all_db_keys", side_effect=RuntimeError("no dbs")),
            ):
                env_info = ce.check_windows_environment(state_dir=base_state)
                self.assertEqual(Path(env_info["state_dir"]), acct_state)
                self.assertEqual(env_info["cached_keys_total"], 1)
                self.assertEqual(env_info["cached_keys_valid"], 0)

                store = ws.WeChatReadonlyStore(data_dir=base_state)
                self.assertEqual(store.state_dir, acct_state)
                st = store.status()
                self.assertFalse(st["ok"])
                self.assertEqual(st["cached_keys_verified_on_disk"], 0)

    def test_atomic_key_write_and_linux_sync_clean_temp_files_and_ps_cmd_quotes(self) -> None:
        key = bytes(range(2, 34))
        salt = b"tmpclean-salt-01"
        page1 = _make_encrypted_sqlcipher4_page1(key, salt, b"tmpclean-db")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_keys = root / "all_keys.json"
            db_files = [("session/session.db", str(root / "session.db"), ce.PAGE_SZ, salt.hex(), page1)]
            with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    ce._write_keys_file(db_files, {salt.hex(): key.hex()}, out_keys)
            self.assertEqual(list(root.glob("all_keys.json.tmp.*")), [])

            # Linux helper sync cleanup on BOTH 1st (all_keys) and 2nd (linux_passphrase) replace failure (P1-07)
            scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
            if str(scripts_dir) not in sys.path:
                sys.path.insert(0, str(scripts_dir))
            import install as install_mod  # noqa: E402
            import linux_setup_keys as lsk  # noqa: E402

            src_dir = root / "src_sync"
            dst_dir = root / "dst_sync"
            src_dir.mkdir()
            (src_dir / "all_keys.json").write_text(
                json.dumps({"session/session.db": {"enc_key": key.hex(), "salt": salt.hex()}}),
                encoding="utf-8",
            )
            (src_dir / "linux_passphrase.json").write_text('{"passphrase":"' + "a" * 64 + '"}', encoding="utf-8")
            with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    lsk._sync_keys_to_targets(
                        src_dir / "all_keys.json",
                        [dst_dir],
                        passphrase_src=src_dir / "linux_passphrase.json",
                    )
            self.assertEqual(list(dst_dir.glob("*.tmp.*")), [])

            # Fail ONLY on the 2nd os.replace (passphrase file)
            real_replace = os.replace
            calls = {"n": 0}

            def _fail_second(src: object, dst: object) -> None:
                calls["n"] += 1
                if calls["n"] == 2:
                    raise OSError("disk full on passphrase")
                real_replace(src, dst)

            dst_dir2 = root / "dst_sync_2"
            with mock.patch.object(os, "replace", side_effect=_fail_second):
                with self.assertRaises(OSError):
                    lsk._sync_keys_to_targets(
                        src_dir / "all_keys.json",
                        [dst_dir2],
                        passphrase_src=src_dir / "linux_passphrase.json",
                    )
            self.assertEqual(list(dst_dir2.glob("*.tmp.*")), [])

            # P2-02: PowerShell command formatter handles spaces, commas, and Unicode curly quotes
            ps_cmd = install_mod._format_powershell_cmd(
                [
                    r"C:\Program Files\Python,313\python.exe",
                    "C:\\My\u2019s Plugins\\scripts\\windows_setup_keys.py",
                    "--check",
                    "--account",
                    "wxid_a",
                ]
            )
            self.assertTrue(ps_cmd.startswith("& 'C:\\Program Files\\Python,313\\python.exe'"))
            self.assertIn("\u2019\u2019", ps_cmd)
            self.assertIn("--account wxid_a", ps_cmd)


if __name__ == "__main__":
    unittest.main()

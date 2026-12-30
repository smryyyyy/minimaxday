#!/usr/bin/env python3
"""多账户管理 + 网页 logo 的单元测试(标准库 unittest,不依赖 pytest)。

约束:
- 所有数据放 tempfile.mkdtemp() 临时目录,不碰仓库里的真实数据文件
- 所有会发真实网络请求的 signin 函数(fetch_user_info / fetch_signin_status /
  run_checkin)一律用 unittest.mock 替换,测试期间绝不发真实请求
"""

import importlib.util
import itertools
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_SCRIPT = os.path.join(REPO_DIR, "keepalive-web.py")
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

import signin  # noqa: E402

UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
DEVICE_ID_RE = re.compile(r"^\d{8}$")

_LOAD_COUNTER = itertools.count(1)
_ENV_KEYS = (
    "MINIMAX_DATA_DIR",
    "MINIMAX_PASS_FILE",
    "MINIMAX_SECRET_FILE",
    "MINIMAX_TOKEN_FILE",
    "MINIMAX_CONFIG_FILE",
    "MINIMAX_SIGNIN_STATE_FILE",
    "MINIMAX_LOG_FILE",
)


def load_web_module(data_dir, legacy_env=None):
    """在隔离的数据目录里加载一份全新的 keepalive-web.py 模块。"""
    backup = {k: os.environ.get(k) for k in _ENV_KEYS}
    try:
        for key in _ENV_KEYS:
            os.environ.pop(key, None)
        os.environ["MINIMAX_DATA_DIR"] = data_dir
        os.environ["MINIMAX_PASS_FILE"] = os.path.join(data_dir, ".web-pass")
        os.environ["MINIMAX_SECRET_FILE"] = os.path.join(data_dir, ".web-secret")
        for key, value in (legacy_env or {}).items():
            os.environ[key] = value
        name = f"_keepalive_web_test_{next(_LOAD_COUNTER)}"
        spec = importlib.util.spec_from_file_location(name, WEB_SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for key, value in backup.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def file_mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def write_text(path, content):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def read_text(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def read_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path, data, mode=0o600):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.chmod(path, mode)


class MultiAccountBase(unittest.TestCase):
    PASSWORD = "test-pass-123"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="minimax-acct-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._saved_signin = {
            "fetch_user_info": signin.fetch_user_info,
            "fetch_signin_status": signin.fetch_signin_status,
            "run_checkin": signin.run_checkin,
        }
        # 兜底: 任何没被测试显式覆盖的网络入口都直接返回失败, 绝不真发请求
        signin.fetch_user_info = mock.Mock(return_value={
            "ok": False, "real_user_id": None, "message": "mock: 测试不发网络请求",
        })
        signin.fetch_signin_status = mock.Mock(return_value={
            "ok": False, "message": "mock: 测试不发网络请求",
        })
        signin.run_checkin = mock.Mock(return_value={
            "ok": False, "result": "error", "message": "mock: 测试不发网络请求",
            "points": 0, "day_no": 0, "streak": 0,
        })
        self.addCleanup(self._restore_signin)

    def _restore_signin(self):
        for key, value in self._saved_signin.items():
            setattr(signin, key, value)

    def assert_device_identity(self, cfg):
        """uuid 必须是 uuid4 字符串, device_id 必须是 8 位纯数字串(均非空)。"""
        self.assertIsInstance(cfg.get("uuid"), str)
        self.assertRegex(cfg["uuid"], UUID4_RE)
        self.assertIsInstance(cfg.get("device_id"), str)
        self.assertRegex(cfg["device_id"], DEVICE_ID_RE)

    def make_module(self, subdir="data", legacy_env=None):
        data_dir = os.path.join(self.tmp, subdir)
        os.makedirs(data_dir, exist_ok=True)
        return load_web_module(data_dir, legacy_env=legacy_env), data_dir

    def login_client(self, mod):
        mod.set_password(self.PASSWORD)
        client = mod.app.test_client()
        resp = client.post("/login", data={"password": self.PASSWORD})
        self.assertEqual(resp.status_code, 302)
        return client

    def mock_user_info(self, real_user_id, ok=True, message="ok"):
        signin.fetch_user_info = mock.Mock(return_value={
            "ok": ok,
            "real_user_id": real_user_id if ok else None,
            "message": message,
            "name": "mock-user",
        })

    def create_account(self, client, token, real_user_id, name=None):
        self.mock_user_info(real_user_id)
        payload = {"token": token}
        if name is not None:
            payload["name"] = name
        resp = client.post("/api/accounts", json=payload)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        return resp.get_json()

    def account_dir(self, data_dir, aid):
        return os.path.join(data_dir, "accounts", aid)

    def scheduler_state_due(self, mod, aid):
        """把账户的 state 调成"今天窗口内已到点且未签"→ next_run_at 返回 now, 必然到期。"""
        paths = mod._resolve_paths(aid)
        cfg = signin.load_config(path=paths["config"])
        cfg["sign_window_start"] = "00:00"
        cfg["sign_window_end"] = "23:59"
        cfg["auto_signin"] = True
        signin.save_config(cfg, path=paths["config"])
        now = mod._now_in_tz(cfg)
        state = signin.load_state(path=paths["state"]) or {}
        state.update({
            "last_signin_date": "2000-01-01",
            "target_date": now.strftime("%Y-%m-%d"),
            "target_at": (now - timedelta(minutes=5)).isoformat(),
        })
        signin.save_state(state, path=paths["state"])
        return paths

    def scheduler_set_auto(self, mod, aid, auto):
        paths = mod._resolve_paths(aid)
        cfg = signin.load_config(path=paths["config"])
        cfg["auto_signin"] = auto
        signin.save_config(cfg, path=paths["config"])

    def scheduler_mark_signed_today(self, mod, aid):
        """把账户标成今天已签 → next_run_at 指向明天, 必然不到期。"""
        paths = mod._resolve_paths(aid)
        cfg = signin.load_config(path=paths["config"])
        now = mod._now_in_tz(cfg)
        state = signin.load_state(path=paths["state"]) or {}
        state.update({
            "last_signin_date": now.strftime("%Y-%m-%d"),
            "target_date": now.strftime("%Y-%m-%d"),
            "target_at": (now - timedelta(minutes=5)).isoformat(),
        })
        signin.save_state(state, path=paths["state"])


class LegacyMigrationTests(MultiAccountBase):
    def test_migrates_old_single_account_files_and_keeps_originals(self):
        data_dir = os.path.join(self.tmp, "legacy")
        os.makedirs(data_dir)
        write_text(os.path.join(data_dir, "token.txt"), "old-token-abc")
        write_json(os.path.join(data_dir, "config.json"), {
            "host": "agent.minimax.cn", "uuid": "u-1", "device_id": "d-1",
            "user_id": "1234567", "sign_window_start": "03:00",
            "sign_window_end": "04:00", "timezone": "Asia/Shanghai",
            "auto_signin": False,
        }, mode=0o644)
        write_json(os.path.join(data_dir, ".signin-state.json"), {
            "real_user_id": "1234567", "last_signin_date": "2026-12-29",
            "last_result": "claimed",
        }, mode=0o644)
        write_text(os.path.join(data_dir, "signin.log"), "[old] line\n")

        mod = load_web_module(data_dir)
        aid = "1234567"
        acct_dir = os.path.join(data_dir, "accounts", aid)

        registry = read_json(os.path.join(data_dir, "accounts.json"))
        self.assertEqual(registry["current"], aid)
        self.assertEqual(len(registry["accounts"]), 1)
        self.assertEqual(registry["accounts"][0]["id"], aid)
        self.assertEqual(registry["accounts"][0]["name"], aid)
        self.assertIsInstance(registry["accounts"][0]["created_at"], int)
        self.assertEqual(file_mode(os.path.join(data_dir, "accounts.json")), 0o600)

        self.assertEqual(read_text(os.path.join(acct_dir, "token.txt")), "old-token-abc")
        cfg = read_json(os.path.join(acct_dir, "config.json"))
        self.assertEqual(cfg["user_id"], "1234567")
        self.assertEqual(cfg["sign_window_start"], "03:00")
        self.assertEqual(cfg["sign_window_end"], "04:00")
        self.assertFalse(cfg["auto_signin"])
        self.assertEqual(cfg["uuid"], "u-1")
        self.assertEqual(cfg["device_id"], "d-1")
        state = read_json(os.path.join(acct_dir, "state.json"))
        self.assertEqual(state["last_result"], "claimed")
        self.assertEqual(read_text(os.path.join(acct_dir, "signin.log")), "[old] line\n")
        for name in ("token.txt", "config.json", "state.json", "signin.log"):
            self.assertEqual(file_mode(os.path.join(acct_dir, name)), 0o600, name)
        self.assertEqual(file_mode(acct_dir), 0o700)

        # 旧文件保留原位不删
        for name in ("token.txt", "config.json", ".signin-state.json", "signin.log"):
            self.assertTrue(os.path.exists(os.path.join(data_dir, name)), name)
        self.assertEqual(read_text(os.path.join(data_dir, "token.txt")), "old-token-abc")
        self.assertEqual(read_json(os.path.join(data_dir, "config.json"))["user_id"], "1234567")

        # 迁移结果在当前账户上下文里可见
        client = self.login_client(mod)
        accounts = client.get("/api/accounts").get_json()
        self.assertEqual(accounts["current"], aid)
        self.assertEqual([a["id"] for a in accounts["accounts"]], [aid])

    def test_migration_id_fallback_state_then_default(self):
        # 1) config 没 user_id, state 有 real_user_id → 用 state 的
        d1 = os.path.join(self.tmp, "s1")
        os.makedirs(d1)
        write_text(os.path.join(d1, "token.txt"), "t1")
        write_json(os.path.join(d1, "config.json"), {"host": "agent.minimax.cn"}, mode=0o600)
        write_json(os.path.join(d1, ".signin-state.json"), {"real_user_id": "888"}, mode=0o600)
        load_web_module(d1)
        reg = read_json(os.path.join(d1, "accounts.json"))
        self.assertEqual(reg["current"], "888")
        self.assertTrue(os.path.exists(os.path.join(d1, "accounts", "888", "state.json")))
        self.assertEqual(read_json(os.path.join(d1, "accounts", "888", "config.json"))["user_id"], "888")

        # 2) 只有 token.txt → id 用 default
        d2 = os.path.join(self.tmp, "s2")
        os.makedirs(d2)
        write_text(os.path.join(d2, "token.txt"), "t2")
        load_web_module(d2)
        reg2 = read_json(os.path.join(d2, "accounts.json"))
        self.assertEqual(reg2["current"], "default")
        self.assertEqual(read_text(os.path.join(d2, "accounts", "default", "token.txt")), "t2")

        # 3) 什么都没有 → 空账户, 不生成 accounts.json
        d3 = os.path.join(self.tmp, "s3")
        os.makedirs(d3)
        mod3 = load_web_module(d3)
        self.assertFalse(os.path.exists(os.path.join(d3, "accounts.json")))
        self.assertEqual(mod3._accounts_overview(), {"current": "", "accounts": []})

    def test_migration_is_idempotent_on_reload(self):
        data_dir = os.path.join(self.tmp, "reload")
        os.makedirs(data_dir)
        write_text(os.path.join(data_dir, "token.txt"), "old-token")
        write_json(os.path.join(data_dir, "config.json"), {"user_id": "555", "host": "agent.minimax.cn"}, mode=0o600)
        load_web_module(data_dir)
        acct_dir = os.path.join(data_dir, "accounts", "555")
        self.assertEqual(read_text(os.path.join(acct_dir, "token.txt")), "old-token")

        # 人工改注册表名称 + 账户内 token(模拟升级后用户使用了一段时间)
        registry = read_json(os.path.join(data_dir, "accounts.json"))
        registry["accounts"][0]["name"] = "自定义名"
        write_json(os.path.join(data_dir, "accounts.json"), registry)
        write_text(os.path.join(acct_dir, "token.txt"), "changed-token")

        # 二次加载: accounts.json 已存在 → 不再迁移, 不覆盖已有数据
        mod2 = load_web_module(data_dir)
        registry2 = read_json(os.path.join(data_dir, "accounts.json"))
        self.assertEqual(registry2["accounts"][0]["name"], "自定义名")
        self.assertEqual(len(registry2["accounts"]), 1)
        self.assertEqual(read_text(os.path.join(acct_dir, "token.txt")), "changed-token")
        self.assertEqual(read_text(os.path.join(data_dir, "token.txt")), "old-token")
        self.assertEqual(mod2._accounts_overview()["current"], "555")

    def test_permissions_hardened_for_accounts_root_and_legacy_files(self):
        data_dir = os.path.join(self.tmp, "perm")
        os.makedirs(data_dir)
        legacy_files = {
            "token.txt": "old-token",
            "config.json": json.dumps({"user_id": "123", "host": "agent.minimax.cn"}),
            ".signin-state.json": json.dumps({"real_user_id": "123"}),
            "signin.log": "[old] log\n",
        }
        for name, content in legacy_files.items():
            p = os.path.join(data_dir, name)
            write_text(p, content)
            os.chmod(p, 0o644)

        load_web_module(data_dir)
        self.assertEqual(file_mode(os.path.join(data_dir, "accounts")), 0o700)
        self.assertEqual(file_mode(os.path.join(data_dir, "accounts", "123")), 0o700)
        for name in ("token.txt", "config.json", "state.json", "signin.log"):
            self.assertEqual(file_mode(os.path.join(data_dir, "accounts", "123", name)), 0o600, name)
        # 启动时把已存在的旧单账户文件也纠正回 600
        for name in ("token.txt", "config.json", ".signin-state.json", "signin.log"):
            self.assertEqual(file_mode(os.path.join(data_dir, name)), 0o600, name)

    def test_migration_fills_empty_uuid_and_device_id_in_account_copy_only(self):
        data_dir = os.path.join(self.tmp, "fill-identity")
        os.makedirs(data_dir)
        write_text(os.path.join(data_dir, "token.txt"), "old-token")
        legacy_cfg = {
            "host": "agent.minimax.cn", "uuid": "", "device_id": "",
            "user_id": "321", "sign_window_start": "00:30", "sign_window_end": "02:00",
        }
        write_json(os.path.join(data_dir, "config.json"), legacy_cfg, mode=0o644)
        load_web_module(data_dir)

        acct_cfg_path = os.path.join(data_dir, "accounts", "321", "config.json")
        cfg = read_json(acct_cfg_path)
        self.assert_device_identity(cfg)
        self.assertEqual(file_mode(acct_cfg_path), 0o600)
        # 原 legacy config.json 不改(仍是空值)
        legacy_after = read_json(os.path.join(data_dir, "config.json"))
        self.assertEqual(legacy_after["uuid"], "")
        self.assertEqual(legacy_after["device_id"], "")
        # 再次加载不覆盖已补好的随机值
        before = (cfg["uuid"], cfg["device_id"])
        load_web_module(data_dir)
        cfg2 = read_json(acct_cfg_path)
        self.assertEqual((cfg2["uuid"], cfg2["device_id"]), before)

    def test_migration_keeps_non_empty_identity_and_fills_only_missing(self):
        # 旧 config 缺 device_id 键, uuid 已有值 → 只补 device_id, 不覆盖 uuid
        data_dir = os.path.join(self.tmp, "partial-identity")
        os.makedirs(data_dir)
        write_text(os.path.join(data_dir, "token.txt"), "old-token")
        write_json(os.path.join(data_dir, "config.json"), {
            "host": "agent.minimax.cn", "uuid": "keep-this-uuid", "user_id": "654",
        }, mode=0o600)
        load_web_module(data_dir)
        cfg = read_json(os.path.join(data_dir, "accounts", "654", "config.json"))
        self.assertEqual(cfg["uuid"], "keep-this-uuid")
        self.assertRegex(cfg["device_id"], DEVICE_ID_RE)

    def test_ensure_device_identity_fills_only_missing(self):
        mod, _ = self.make_module("helper-identity")
        # 两个都空/空白 → 都补
        cfg = {"uuid": "  ", "device_id": ""}
        cfg, changed = mod._ensure_device_identity(cfg)
        self.assertTrue(changed)
        self.assert_device_identity(cfg)
        # 已有非空值 → 不覆盖、不报变化
        fixed = {"uuid": cfg["uuid"], "device_id": cfg["device_id"]}
        again, changed2 = mod._ensure_device_identity(fixed)
        self.assertFalse(changed2)
        self.assertEqual((again["uuid"], again["device_id"]), (cfg["uuid"], cfg["device_id"]))
        # 只缺一个 → 只补缺的那个
        partial = {"uuid": "keep-uuid", "device_id": ""}
        partial, changed3 = mod._ensure_device_identity(partial)
        self.assertTrue(changed3)
        self.assertEqual(partial["uuid"], "keep-uuid")
        self.assertRegex(partial["device_id"], DEVICE_ID_RE)


class AccountManagementTests(MultiAccountBase):
    def test_empty_state_then_add_account_creates_private_files(self):
        mod, data_dir = self.make_module()
        self.assertFalse(os.path.exists(os.path.join(data_dir, "accounts.json")))
        client = self.login_client(mod)

        st = client.get("/api/status").get_json()
        self.assertEqual(st["current"], "")
        self.assertEqual(st["accounts"], [])
        self.assertEqual(st["signin"]["status"], "no_account")

        res = self.create_account(client, "tok-A", "900001", name="账户A")
        self.assertTrue(res["ok"])
        self.assertFalse(res["existed"])
        self.assertEqual(res["current"], "900001")
        self.assertEqual(res["account"]["name"], "账户A")

        acct_dir = self.account_dir(data_dir, "900001")
        self.assertEqual(read_text(os.path.join(acct_dir, "token.txt")), "tok-A")
        cfg = read_json(os.path.join(acct_dir, "config.json"))
        self.assertEqual(cfg["user_id"], "900001")
        self.assert_device_identity(cfg)
        self.assertEqual(cfg["host"], "agent.minimax.cn")
        self.assertEqual(cfg["sign_window_start"], "00:30")
        self.assertEqual(cfg["sign_window_end"], "02:00")
        self.assertEqual(cfg["timezone"], "Asia/Shanghai")
        self.assertTrue(cfg["auto_signin"])
        state = read_json(os.path.join(acct_dir, "state.json"))
        self.assertEqual(state["real_user_id"], "900001")
        self.assertTrue(os.path.exists(os.path.join(acct_dir, "signin.log")))
        for name in ("token.txt", "config.json", "state.json", "signin.log"):
            self.assertEqual(file_mode(os.path.join(acct_dir, name)), 0o600, name)
        self.assertEqual(file_mode(os.path.join(data_dir, "accounts.json")), 0o600)
        self.assertEqual(file_mode(os.path.join(data_dir, "accounts")), 0o700)

        registry = read_json(os.path.join(data_dir, "accounts.json"))
        self.assertEqual(registry["current"], "900001")
        self.assertEqual([a["id"] for a in registry["accounts"]], ["900001"])
        self.assertEqual(registry["accounts"][0]["name"], "账户A")

        overview = client.get("/api/accounts").get_json()
        self.assertTrue(overview["ok"])
        self.assertEqual(overview["current"], "900001")
        self.assertEqual(len(overview["accounts"]), 1)
        self.assertTrue(overview["accounts"][0]["current"])
        self.assertEqual(overview["accounts"][0]["name"], "账户A")

    def test_add_account_invalid_token_not_persisted(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)

        # 服务端判定 token 无效
        self.mock_user_info(None, ok=False, message="token 无效或已过期(401)")
        resp = client.post("/api/accounts", json={"token": "bad-token"})
        self.assertEqual(resp.status_code, 200)
        body = resp.get_json()
        self.assertFalse(body["ok"])
        self.assertIn("未保存", body["message"])
        self.assertFalse(os.path.exists(os.path.join(data_dir, "accounts")))
        self.assertFalse(os.path.exists(os.path.join(data_dir, "accounts.json")))

        # fetch_user_info 抛异常
        signin.fetch_user_info = mock.Mock(side_effect=RuntimeError("network down"))
        resp = client.post("/api/accounts", json={"token": "bad-token"})
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.get_json()["ok"])
        self.assertFalse(os.path.exists(os.path.join(data_dir, "accounts.json")))

        # 空 token / 超长名称
        resp = client.post("/api/accounts", json={"token": "  "})
        self.assertEqual(resp.status_code, 400)
        self.mock_user_info("900009")
        resp = client.post("/api/accounts", json={"token": "tok", "name": "x" * 31})
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(os.path.exists(os.path.join(data_dir, "accounts.json")))

    def test_add_existing_account_switches_without_overwriting_token(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "900001", name="账户A")
        self.create_account(client, "tok-B", "900002", name="账户B")
        self.assertEqual(read_json(os.path.join(data_dir, "accounts.json"))["current"], "900002")

        # 用 A 的 token 再新增一次 → 已存在, 只切换, 不覆盖 token / 不改名
        res = self.create_account(client, "tok-A-new", "900001", name="改名尝试")
        self.assertTrue(res["ok"])
        self.assertTrue(res["existed"])
        self.assertIn("已存在", res["message"])
        self.assertEqual(res["current"], "900001")
        self.assertEqual(
            read_text(os.path.join(self.account_dir(data_dir, "900001"), "token.txt")),
            "tok-A",
        )
        reg = read_json(os.path.join(data_dir, "accounts.json"))
        self.assertEqual(reg["current"], "900001")
        self.assertEqual(len(reg["accounts"]), 2)
        self.assertEqual([a["name"] for a in reg["accounts"]], ["账户A", "账户B"])

    def test_delete_then_readd_same_id_logs_to_new_file(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        mod._ensure_logger("111").info("before-delete")
        self.assertEqual(client.post("/api/accounts/delete", json={"id": "111"}).status_code, 200)
        self.assertFalse(os.path.exists(self.account_dir(data_dir, "111")))

        self.create_account(client, "tok-A2", "111", name="A-again")
        mod._ensure_logger("111").info("after-readd")
        self.assertIn("after-readd", "\n".join(mod.read_logs(50, account_id="111")))
        self.assertNotIn("before-delete", "\n".join(mod.read_logs(50, account_id="111")))

    def test_switch_rename_delete_and_invalid_ids(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "900001", name="账户A")
        self.create_account(client, "tok-B", "900002", name="账户B")
        self.create_account(client, "tok-C", "900003", name="账户C")

        # 切换
        r = client.post("/api/accounts/switch", json={"id": "900001"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(read_json(os.path.join(data_dir, "accounts.json"))["current"], "900001")

        # 无效 / 路径穿越 id 都拒绝
        for bad in ("nope", "../etc", "900001/../../x", "a b", ""):
            r = client.post("/api/accounts/switch", json={"id": bad})
            self.assertEqual(r.status_code, 404, bad)
            r = client.post("/api/accounts/delete", json={"id": bad})
            self.assertEqual(r.status_code, 404, bad)
            r = client.post("/api/accounts/rename", json={"id": bad, "name": "x"})
            self.assertEqual(r.status_code, 404, bad)

        # 改名校验
        self.assertEqual(client.post("/api/accounts/rename", json={"id": "900001", "name": ""}).status_code, 400)
        self.assertEqual(client.post("/api/accounts/rename", json={"id": "900001", "name": "x" * 31}).status_code, 400)
        r = client.post("/api/accounts/rename", json={"id": "900001", "name": "主账号"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(read_json(os.path.join(data_dir, "accounts.json"))["accounts"][0]["name"], "主账号")

        # 删除非 current
        r = client.post("/api/accounts/delete", json={"id": "900003"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["current"], "900001")
        self.assertFalse(os.path.exists(self.account_dir(data_dir, "900003")))

        # 删除 current → 回落到剩余第一个
        client.post("/api/accounts/switch", json={"id": "900002"})
        # 路径穿越哨兵: 确认删除不会误删 accounts 目录之外的东西
        victim = os.path.join(data_dir, "victim.txt")
        write_text(victim, "keep")
        r = client.post("/api/accounts/delete", json={"id": "900002"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["current"], "900001")
        self.assertFalse(os.path.exists(self.account_dir(data_dir, "900002")))
        self.assertTrue(os.path.exists(victim))
        reg = read_json(os.path.join(data_dir, "accounts.json"))
        self.assertEqual([a["id"] for a in reg["accounts"]], ["900001"])

        # 删除最后一个 → current 变空
        r = client.post("/api/accounts/delete", json={"id": "900001"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["current"], "")
        reg = read_json(os.path.join(data_dir, "accounts.json"))
        self.assertEqual(reg["accounts"], [])
        self.assertEqual(reg["current"], "")
        self.assertFalse(os.path.exists(self.account_dir(data_dir, "900001")))
        # 再删一次 → 404
        self.assertEqual(client.post("/api/accounts/delete", json={"id": "900001"}).status_code, 404)

        # 全部删完 → 状态页回到空账户
        st = client.get("/api/status").get_json()
        self.assertEqual(st["current"], "")
        self.assertEqual(st["accounts"], [])
        self.assertEqual(st["signin"]["status"], "no_account")

    def test_delete_account_clears_days_cache(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        self.create_account(client, "tok-B", "222", name="B")

        signin.fetch_signin_status = mock.Mock(return_value={
            "ok": True,
            "days": [{"day_no": 1, "points": 10, "status": 3}],
            "today": {"day_no": 1},
        })
        days = mod.refresh_days_cache(force=True, account_id="222")
        self.assertEqual(len(days), 1)
        self.assertIn("222", mod._days_cache)

        # 换回失败返回, 删除 222 → 缓存必须被清掉
        signin.fetch_signin_status = mock.Mock(return_value={"ok": False, "message": "mock"})
        r = client.post("/api/accounts/delete", json={"id": "222"})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("222", mod._days_cache)

        # 重建同 id 账户, 不能读到删除前的旧缓存(重新拉取失败 → 空列表)
        self.create_account(client, "tok-B2", "222", name="B2")
        self.assertEqual(mod.get_days_cache("222"), [])

    def test_add_account_without_accounts_does_not_inherit_legacy_config(self):
        data_dir = os.path.join(self.tmp, "empty-with-legacy")
        os.makedirs(data_dir)
        legacy_cfg = {
            "host": "legacy.example.com", "uuid": "legacy-uuid", "device_id": "legacy-dev",
            "user_id": "999", "sign_window_start": "03:00", "sign_window_end": "04:00",
            "timezone": "Asia/Tokyo", "auto_signin": False,
        }
        write_json(os.path.join(data_dir, "config.json"), legacy_cfg)
        # accounts.json 存在但列表为空 → 不会触发旧数据迁移
        write_json(os.path.join(data_dir, "accounts.json"), {"current": "", "accounts": []})

        mod = load_web_module(data_dir)
        client = self.login_client(mod)
        signin.fetch_user_info = mock.Mock(return_value={
            "ok": True, "real_user_id": "777", "message": "ok", "name": "mock",
        })
        r = client.post("/api/accounts", json={"token": "tok-new", "name": "新账户"})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(r.get_json()["ok"])

        acct_dir = self.account_dir(data_dir, "777")
        cfg = read_json(os.path.join(acct_dir, "config.json"))
        self.assertEqual(cfg["host"], "agent.minimax.cn")
        self.assertEqual(cfg["sign_window_start"], "00:30")
        self.assertEqual(cfg["sign_window_end"], "02:00")
        self.assertEqual(cfg["timezone"], "Asia/Shanghai")
        self.assertTrue(cfg["auto_signin"])
        self.assert_device_identity(cfg)
        self.assertNotEqual(cfg["uuid"], "legacy-uuid")
        self.assertNotEqual(cfg["device_id"], "legacy-dev")
        self.assertEqual(cfg["user_id"], "777")

        # 校验 token 时传的 cfg 就是将要保存的新账户 cfg(不带 legacy uuid/device_id/窗口,
        # 但已生成与保存值一致的随机 uuid/device_id)
        passed_cfg = signin.fetch_user_info.call_args.kwargs.get("cfg")
        self.assertIsInstance(passed_cfg, dict)
        self.assertEqual(passed_cfg["host"], "agent.minimax.cn")
        self.assertEqual(passed_cfg["uuid"], cfg["uuid"])
        self.assertEqual(passed_cfg["device_id"], cfg["device_id"])
        self.assertEqual(passed_cfg["sign_window_start"], "00:30")
        self.assertEqual(passed_cfg["timezone"], "Asia/Shanghai")
        self.assertTrue(passed_cfg["auto_signin"])
        # legacy config.json 原样未动
        self.assertEqual(read_json(os.path.join(data_dir, "config.json")), legacy_cfg)

    def test_two_accounts_get_independent_non_empty_device_identity(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        self.create_account(client, "tok-B", "222", name="B")
        cfg_a = read_json(os.path.join(self.account_dir(data_dir, "111"), "config.json"))
        cfg_b = read_json(os.path.join(self.account_dir(data_dir, "222"), "config.json"))
        self.assert_device_identity(cfg_a)
        self.assert_device_identity(cfg_b)
        self.assertNotEqual(cfg_a["uuid"], cfg_b["uuid"])

    def test_run_signin_once_fills_empty_uuid_device_before_checkin(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        acct_dir = self.account_dir(data_dir, "111")
        cfg_path = os.path.join(acct_dir, "config.json")

        # 模拟修复前创建的老账户: uuid / device_id 被清空
        cfg = read_json(cfg_path)
        cfg["uuid"] = ""
        cfg["device_id"] = ""
        write_json(cfg_path, cfg, mode=0o600)
        mod.refresh_days_cache = mock.Mock(return_value=[])

        seen = {}

        def fake_run_checkin(**kwargs):
            # 签到真正开始前, config 里的 uuid/device_id 必须已经被补齐并落盘
            on_disk = read_json(kwargs["config_file"])
            seen["uuid"] = on_disk.get("uuid")
            seen["device_id"] = on_disk.get("device_id")
            seen["config_file"] = kwargs["config_file"]
            return {"ok": True, "result": "claimed", "message": "mock", "points": 5,
                    "day_no": 1, "streak": 1}

        signin.run_checkin = fake_run_checkin
        result = mod.run_signin_once(reason="manual", account_id="111")
        self.assertTrue(result["ok"])
        self.assertEqual(seen["config_file"], cfg_path)
        self.assertRegex(seen["uuid"], UUID4_RE)
        self.assertRegex(seen["device_id"], DEVICE_ID_RE)
        saved = read_json(cfg_path)
        self.assertEqual(saved["uuid"], seen["uuid"])
        self.assertEqual(saved["device_id"], seen["device_id"])
        self.assertEqual(file_mode(cfg_path), 0o600)

        # 已有非空 uuid/device_id 的账户: 再次签到不被覆盖
        signin.run_checkin = mock.Mock(return_value={
            "ok": True, "result": "already", "message": "mock", "points": 5,
            "day_no": 1, "streak": 1,
        })
        mod.run_signin_once(reason="manual", account_id="111")
        after = read_json(cfg_path)
        self.assertEqual(after["uuid"], saved["uuid"])
        self.assertEqual(after["device_id"], saved["device_id"])


class SchedulerIsolationTests(MultiAccountBase):
    def test_scheduler_triggers_only_due_and_auto_enabled_accounts(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        self.create_account(client, "tok-B", "222", name="B")

        self.scheduler_state_due(mod, "111")        # A 到期 + auto 开
        self.scheduler_state_due(mod, "222")        # B 到期
        self.scheduler_set_auto(mod, "222", False)  # 但 auto 关

        fake_run = mock.Mock(return_value={"ok": True})
        mod.run_signin_once = fake_run
        mod._scheduler_poll()
        self.assertEqual(fake_run.call_count, 1)
        self.assertEqual(fake_run.call_args.kwargs.get("account_id"), "111")
        self.assertEqual(fake_run.call_args.kwargs.get("reason"), "auto")

        # B 打开 auto 但今天已签 → 不到期 → 不触发
        self.scheduler_set_auto(mod, "222", True)
        self.scheduler_mark_signed_today(mod, "222")
        fake_run.reset_mock()
        mod._scheduler_poll()
        called = [c.kwargs.get("account_id") for c in fake_run.call_args_list]
        self.assertEqual(called, ["111"])

        # B 改成到期 + auto 开 → A、B 都触发
        self.scheduler_state_due(mod, "222")
        self.scheduler_set_auto(mod, "222", True)
        fake_run.reset_mock()
        mod._scheduler_poll()
        called = sorted(c.kwargs.get("account_id") for c in fake_run.call_args_list)
        self.assertEqual(called, ["111", "222"])

    def test_run_signin_once_writes_only_target_account_state_and_log(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        self.create_account(client, "tok-B", "222", name="B")

        mod.refresh_days_cache = mock.Mock(return_value=[])
        calls = []

        def fake_run_checkin(**kwargs):
            calls.append(kwargs)
            return {
                "ok": True, "result": "claimed", "message": "mock 领取成功",
                "points": 100, "day_no": 3, "streak": 3,
            }

        signin.run_checkin = fake_run_checkin
        result = mod.run_signin_once(reason="manual", account_id="111")
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"], "claimed")

        self.assertEqual(len(calls), 1)
        a_dir = self.account_dir(data_dir, "111")
        self.assertEqual(calls[0]["token_file"], os.path.join(a_dir, "token.txt"))
        self.assertEqual(calls[0]["config_file"], os.path.join(a_dir, "config.json"))
        self.assertEqual(calls[0]["state_file"], os.path.join(a_dir, "state.json"))
        self.assertEqual(calls[0]["logger"].name, "signin-111")

        a_state = read_json(os.path.join(a_dir, "state.json"))
        self.assertEqual(a_state["last_result"], "claimed")
        self.assertEqual(a_state["today_points"], 100)
        self.assertEqual(a_state["day_no"], 3)
        self.assertEqual(a_state["last_points"], 100)
        self.assertEqual(file_mode(os.path.join(a_dir, "state.json")), 0o600)

        b_state = read_json(os.path.join(self.account_dir(data_dir, "222"), "state.json"))
        self.assertEqual(b_state.get("real_user_id"), "222")
        self.assertNotIn("last_result", b_state)
        self.assertNotIn("today_points", b_state)

        for handler in mod._ensure_logger("111").handlers:
            handler.flush()
        a_log = read_text(os.path.join(a_dir, "signin.log"))
        b_log = read_text(os.path.join(self.account_dir(data_dir, "222"), "signin.log"))
        self.assertIn("执行签到", a_log)
        self.assertNotIn("执行签到", b_log)
        self.assertIn("执行签到", "\n".join(mod.read_logs(50, account_id="111")))
        self.assertNotIn("执行签到", "\n".join(mod.read_logs(50, account_id="222")))


    def test_scheduler_exception_in_one_account_does_not_block_others(self):
        mod, _ = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        self.create_account(client, "tok-B", "222", name="B")
        self.scheduler_state_due(mod, "111")
        self.scheduler_state_due(mod, "222")
        self.scheduler_set_auto(mod, "222", True)

        called = []

        def flaky(reason="auto", account_id=None):
            called.append(account_id)
            if account_id == "111":
                raise RuntimeError("boom")
            return {"ok": True}

        mod.run_signin_once = flaky
        mod._scheduler_poll()
        self.assertEqual(called, ["111", "222"])


class ApiSmokeTests(MultiAccountBase):
    def test_api_smoke_status_config_token_logs_signin(self):
        mod, data_dir = self.make_module()
        client = self.login_client(mod)
        self.create_account(client, "tok-A", "111", name="A")
        self.create_account(client, "tok-B", "222", name="B")
        mod.refresh_days_cache = mock.Mock(return_value=[])

        # /api/status: 指定账户 + 账户摘要 + 不泄露敏感字段/Token
        resp = client.get("/api/status?account=111")
        self.assertEqual(resp.status_code, 200)
        raw = resp.get_data(as_text=True)
        self.assertNotIn("tok-A", raw)
        body = resp.get_json()
        self.assertEqual(body["account"], "111")
        self.assertEqual(body["current"], "222")
        self.assertEqual(sorted(a["id"] for a in body["accounts"]), ["111", "222"])
        self.assertEqual(set(body["config"].keys()), set(mod.PUBLIC_CONFIG_FIELDS))
        self.assertNotIn("uuid", body["config"])
        self.assertNotIn("device_id", body["config"])
        self.assertNotIn("user_id", body["config"])
        self.assertTrue(body["token"]["exists"])
        self.assertEqual(body["token"]["length"], len("tok-A"))
        self.assertNotIn("tok-A", json.dumps(body["token"]))

        # /api/config: 改 A 不影响 B
        r = client.post("/api/config", json={
            "account": "111", "sign_window_start": "01:00",
            "sign_window_end": "03:00", "auto_signin": False,
        })
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        a_cfg = read_json(os.path.join(self.account_dir(data_dir, "111"), "config.json"))
        b_cfg = read_json(os.path.join(self.account_dir(data_dir, "222"), "config.json"))
        self.assertEqual((a_cfg["sign_window_start"], a_cfg["sign_window_end"]), ("01:00", "03:00"))
        self.assertFalse(a_cfg["auto_signin"])
        self.assertEqual((b_cfg["sign_window_start"], b_cfg["sign_window_end"]), ("00:30", "02:00"))
        self.assertTrue(b_cfg["auto_signin"])
        self.assertEqual(client.get("/api/config?account=111").get_json()["config"]["sign_window_start"], "01:00")
        self.assertEqual(client.get("/api/config").get_json()["config"]["sign_window_start"], "00:30")
        # 非法/零长度区间拒收
        self.assertEqual(client.post("/api/config", json={"account": "111", "sign_window_start": "99:99"}).status_code, 400)
        self.assertEqual(client.post("/api/config", json={"account": "111", "sign_window_start": "05:00", "sign_window_end": "05:00"}).status_code, 400)

        # /api/token: 别的账号的 token → 400, 不落盘
        self.mock_user_info("222")
        r = client.post("/api/token", json={"account": "111", "token": "tok-of-B"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("新增账户", r.get_json()["message"])
        self.assertEqual(read_text(os.path.join(self.account_dir(data_dir, "111"), "token.txt")), "tok-A")

        # /api/token: 本账号 token → 200, 只写 A
        self.mock_user_info("111")
        r = client.post("/api/token", json={"account": "111", "token": "tok-A-new"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(read_text(os.path.join(self.account_dir(data_dir, "111"), "token.txt")), "tok-A-new")
        self.assertEqual(read_text(os.path.join(self.account_dir(data_dir, "222"), "token.txt")), "tok-B")

        # /api/signin/run: 只动 B 的 state
        signin.run_checkin = mock.Mock(return_value={
            "ok": True, "result": "claimed", "message": "mock", "points": 50,
            "day_no": 2, "streak": 2,
        })
        r = client.post("/api/signin/run", json={"account": "222"})
        self.assertEqual(r.status_code, 200)
        rb = r.get_json()
        self.assertTrue(rb["ok"])
        self.assertEqual(rb["result"], "claimed")
        self.assertIn("签到成功", rb["message"])
        b_state = read_json(os.path.join(self.account_dir(data_dir, "222"), "state.json"))
        self.assertEqual(b_state["last_result"], "claimed")
        self.assertEqual(b_state["today_points"], 50)
        a_state = read_json(os.path.join(self.account_dir(data_dir, "111"), "state.json"))
        self.assertNotIn("last_result", a_state)

        # /api/logs
        r = client.get("/api/logs?lines=10&account=222")
        self.assertEqual(r.status_code, 200)
        self.assertIn("lines", r.get_json())

        # 不存在的账户 → 404
        self.assertEqual(client.get("/api/status?account=nope").status_code, 404)
        self.assertEqual(client.get("/api/config?account=../x").status_code, 404)
        self.assertEqual(client.get("/api/logs?account=nope").status_code, 404)
        self.assertEqual(client.post("/api/signin/run", json={"account": "nope"}).status_code, 404)
        self.assertEqual(client.post("/api/token", json={"account": "nope", "token": "x"}).status_code, 404)

        # 未登录不能访问账户接口
        anon = mod.app.test_client()
        self.assertEqual(anon.get("/api/accounts").status_code, 401)
        self.assertEqual(anon.post("/api/accounts", json={"token": "x"}).status_code, 401)
        self.assertEqual(anon.get("/api/status").status_code, 401)

    def test_password_endpoint_stays_global(self):
        mod, _ = self.make_module()
        client = self.login_client(mod)
        r = client.post("/api/password", json={"password": "new-pass-456"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        # 改完强制重新登录; 新密码生效, 旧密码失效
        self.assertEqual(client.get("/api/status").status_code, 401)
        c2 = mod.app.test_client()
        self.assertEqual(c2.post("/login", data={"password": self.PASSWORD}).status_code, 200)
        self.assertEqual(c2.post("/login", data={"password": "new-pass-456"}).status_code, 302)


class DefaultAccountTokenTests(MultiAccountBase):
    def _make_default_account(self):
        data_dir = os.path.join(self.tmp, "default-acct")
        os.makedirs(data_dir)
        write_text(os.path.join(data_dir, "token.txt"), "old-token")
        mod = load_web_module(data_dir)
        client = self.login_client(mod)
        return mod, data_dir, client

    def test_default_account_allows_token_when_user_id_empty_then_rejects_mismatch(self):
        mod, data_dir, client = self._make_default_account()
        acct_dir = self.account_dir(data_dir, "default")
        cfg = read_json(os.path.join(acct_dir, "config.json"))
        self.assertEqual(cfg["user_id"], "")

        # config.user_id 为空(身份未识别) → 放行, 写入 token 并把识别出的 realUserID 写进 config
        self.mock_user_info("111")
        r = client.post("/api/token", json={"token": "tok-111"})
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(read_text(os.path.join(acct_dir, "token.txt")), "tok-111")
        self.assertEqual(read_json(os.path.join(acct_dir, "config.json"))["user_id"], "111")

        # config.user_id 已有值(111), 再来一个属于 222 的 token → 400 拒绝, 不落盘
        self.mock_user_info("222")
        r = client.post("/api/token", json={"token": "tok-222"})
        self.assertEqual(r.status_code, 400)
        self.assertIn("新增账户", r.get_json()["message"])
        self.assertEqual(read_text(os.path.join(acct_dir, "token.txt")), "tok-111")
        self.assertEqual(read_json(os.path.join(acct_dir, "config.json"))["user_id"], "111")

        # 属于 111 的 token 仍可正常更新
        self.mock_user_info("111")
        r = client.post("/api/token", json={"token": "tok-111-new"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(read_text(os.path.join(acct_dir, "token.txt")), "tok-111-new")


class LegacyEnvModeTests(MultiAccountBase):
    def test_env_override_keeps_single_account_mode_compat(self):
        data_dir = os.path.join(self.tmp, "legacy-env")
        os.makedirs(data_dir)
        tok = os.path.join(data_dir, "token.txt")
        cfg_path = os.path.join(data_dir, "config.json")
        state_path = os.path.join(data_dir, ".signin-state.json")
        write_text(tok, "legacy-token")
        write_json(cfg_path, {
            "user_id": "123", "host": "agent.minimax.cn",
            "sign_window_start": "00:30", "sign_window_end": "02:00",
            "timezone": "Asia/Shanghai", "auto_signin": True,
        })
        write_json(state_path, {"real_user_id": "123", "last_result": "claimed"})

        mod = load_web_module(data_dir, legacy_env={
            "MINIMAX_TOKEN_FILE": tok,
            "MINIMAX_CONFIG_FILE": cfg_path,
            "MINIMAX_SIGNIN_STATE_FILE": state_path,
        })
        self.assertTrue(mod.LEGACY_MODE)
        # 不做多账户迁移
        self.assertFalse(os.path.exists(os.path.join(data_dir, "accounts.json")))
        self.assertFalse(os.path.exists(os.path.join(data_dir, "accounts")))

        client = self.login_client(mod)
        overview = client.get("/api/accounts").get_json()
        self.assertEqual(overview["current"], "default")
        self.assertEqual([a["id"] for a in overview["accounts"]], ["default"])

        # 账户管理写操作全部拒绝
        self.assertEqual(client.post("/api/accounts", json={"token": "x"}).status_code, 400)
        self.assertEqual(client.post("/api/accounts/switch", json={"id": "default"}).status_code, 400)
        self.assertEqual(client.post("/api/accounts/delete", json={"id": "default"}).status_code, 400)
        self.assertEqual(client.post("/api/accounts/rename", json={"id": "default", "name": "x"}).status_code, 400)

        # 老接口照旧可用
        st = client.get("/api/status").get_json()
        self.assertEqual(st["account"], "default")
        self.assertEqual(st["current"], "default")
        self.assertEqual(set(st["config"].keys()), set(mod.PUBLIC_CONFIG_FIELDS))
        self.assertTrue(st["token"]["exists"])

        r = client.post("/api/config", json={"sign_window_start": "01:00", "sign_window_end": "02:30"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(read_json(cfg_path)["sign_window_start"], "01:00")

        # /api/token 沿用旧行为: 不校验归属, 允许任意账号 token
        self.mock_user_info("999999")
        r = client.post("/api/token", json={"token": "new-legacy-token"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        self.assertEqual(read_text(tok), "new-legacy-token")
        self.assertEqual(read_json(cfg_path)["user_id"], "999999")

        # 路径解析仍指向旧全局文件
        self.assertEqual(mod._resolve_paths(None)["state"], state_path)
        self.assertEqual(mod._resolve_paths("default")["state"], state_path)
        self.assertIsNone(mod._resolve_paths("other"))

        # 调度: 只跑旧全局路径那一份, account_id 为 "default"
        cfg = read_json(cfg_path)
        cfg["sign_window_start"] = "00:00"
        cfg["sign_window_end"] = "23:59"
        write_json(cfg_path, cfg)
        now_local = mod._now_in_tz(cfg)
        write_json(state_path, {
            "real_user_id": "123",
            "last_signin_date": "2000-01-01",
            "target_date": now_local.strftime("%Y-%m-%d"),
            "target_at": (now_local - timedelta(minutes=5)).isoformat(),
        })
        fake_run = mock.Mock(return_value={"ok": True})
        mod.run_signin_once = fake_run
        mod._scheduler_poll()
        self.assertEqual(fake_run.call_count, 1)
        self.assertEqual(fake_run.call_args.kwargs.get("account_id"), "default")
        self.assertEqual(fake_run.call_args.kwargs.get("reason"), "auto")


class HtmlBrandingTests(MultiAccountBase):
    def test_login_and_dashboard_include_favicon_logo_and_account_ui(self):
        mod, _ = self.make_module()
        client = mod.app.test_client()

        login_html = client.get("/login").get_data(as_text=True)
        self.assertIn('rel="icon"', login_html)
        self.assertIn('type="image/svg+xml"', login_html)
        self.assertIn("data:image/svg+xml,", login_html)
        self.assertIn('class="logo-mark"', login_html)
        self.assertIn("<svg", login_html)

        authed = self.login_client(mod)
        resp = authed.get("/")
        self.assertEqual(resp.status_code, 200)
        dash_html = resp.get_data(as_text=True)
        self.assertIn('rel="icon"', dash_html)
        self.assertIn("data:image/svg+xml,", dash_html)
        self.assertIn('class="logo-mark"', dash_html)
        for needle in (
            'id="acct-select"', 'id="acct-msg"', 'id="new-acct-token"',
            "switchAccount", "addAccount", "deleteAccount", "renameAccount",
            "/api/accounts", "acctQuery",
        ):
            self.assertIn(needle, dash_html, needle)
        # 账户列表快照: 未变化时不重建 select(避免 5s 刷新重置展开中的下拉)
        self.assertIn("accountsSig", dash_html)
        # updateToken 有 try/catch 兜底
        m = re.search(r"async function updateToken\(\)\{(.*?)\n\}", dash_html, re.S)
        self.assertIsNotNone(m)
        self.assertIn("catch", m.group(1))


if __name__ == "__main__":
    unittest.main(verbosity=2)

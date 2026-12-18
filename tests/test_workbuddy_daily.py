import base64
import importlib.util
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

MODULE_PATH = Path(__file__).resolve().parents[1] / "workbuddy_daily.py"


def load_module():
    spec = importlib.util.spec_from_file_location("workbuddy_daily", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_jwt(payload: dict) -> str:
    def seg(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{seg({'alg': 'none'})}.{seg(payload)}.sig"


wb = load_module()


class JwtAndHeadersTest(unittest.TestCase):
    def test_jwt_payload_reads_sub_and_exp(self):
        token = fake_jwt({"sub": "user-1", "name": "测试"})
        self.assertEqual(wb.jwt_payload(token)["sub"], "user-1")

    def test_is_expired(self):
        self.assertTrue(wb.is_expired({"expiresAt": int(time.time() * 1000) - 1000}))
        self.assertFalse(wb.is_expired({"expiresAt": int(time.time() * 1000) + 3600_000}))

    def test_account_headers_carry_uid_and_domain(self):
        head = wb.account_headers({"uid": "u-9", "domain": "www.codebuddy.cn"}, "t")
        self.assertEqual(head["X-User-Id"], "u-9")
        self.assertEqual(head["X-Domain"], "www.codebuddy.cn")


class StatusAndClaimTest(unittest.TestCase):
    def test_status_already_signed(self):
        body = {"code": 0, "data": {"today_checked_in": True, "streak_days": 7, "daily_credit": 100}}
        with patch.object(wb, "authed_post_any", return_value=(200, body, "{}")):
            info = wb.fetch_status({})
        self.assertEqual(info["kind"], "already")
        self.assertEqual(info["streakDays"], 7)

    def test_claim_skips_when_already(self):
        with patch.object(wb, "authed_post_any") as post:
            result = wb.do_claim({}, {"kind": "already", "streakDays": 3})
        post.assert_not_called()
        self.assertEqual(result["kind"], "already")

    def test_claim_success(self):
        body = {"code": 0, "data": {"credit": 100}}
        with patch.object(wb, "authed_post_any", return_value=(200, body, "{}")):
            result = wb.do_claim({}, {"kind": "claimable"})
        self.assertEqual(result["kind"], "checked-in")
        self.assertEqual(result["claimed"], 100)

    def test_claim_duplicate_code_10001_is_already(self):
        body = {"code": 10001, "msg": "今天已签到，请明天再来"}
        with patch.object(wb, "authed_post_any", return_value=(400, body, json.dumps(body))):
            result = wb.do_claim({}, {"kind": "claimable"})
        self.assertEqual(result["kind"], "already")


class StateTest(unittest.TestCase):
    def test_state_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            with patch.object(wb, "STATE_PATH", path):
                wb.save_state({"accessToken": "x"})
                self.assertEqual(wb.load_state()["accessToken"], "x")
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)


class ClientImportTest(unittest.TestCase):
    def test_import_parses_client_session(self):
        token = fake_jwt({"sub": "uid-2", "name": "client-user"})
        payload = {"accessToken": token, "refreshToken": "r2", "domain": "www.workbuddy.cn",
                   "uid": "uid-2", "expiresAt": 1_800_000_000_000,
                   "refreshExpiresAt": 1_800_100_000_000}
        with tempfile.TemporaryDirectory() as tmp:
            auth_file = Path(tmp) / "workbuddy-desktop.info"
            auth_file.write_text("{}", encoding="utf-8")
            state_file = Path(tmp) / "state.json"
            with patch.object(wb, "client_auth_path", return_value=auth_file), \
                    patch.object(wb, "client_binary", return_value="/bin/true"), \
                    patch.object(wb, "STATE_PATH", state_file), \
                    patch.object(wb.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")):
                state = wb.import_client_state()
            self.assertEqual(state["accessToken"], token)
            self.assertEqual(state["domain"], "www.workbuddy.cn")
            self.assertEqual(state["source"], "client")
            self.assertEqual(json.loads(state_file.read_text(encoding="utf-8"))["uid"], "uid-2")

    def test_import_rejects_logged_out_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth_file = Path(tmp) / "workbuddy-desktop.info"
            auth_file.write_text("{}", encoding="utf-8")
            with patch.object(wb, "client_auth_path", return_value=auth_file), \
                    patch.object(wb, "client_binary", return_value="/bin/true"), \
                    patch.object(wb.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=0, stdout="{}", stderr="")):
                with self.assertRaises(wb.NeedsLogin):
                    wb.import_client_state()

    def test_ensure_token_reimports_when_missing(self):
        state = {}
        fresh = {"accessToken": fake_jwt({"sub": "uid-3"}), "domain": "www.workbuddy.cn",
                 "expiresAt": int(time.time() * 1000) + 3600_000}

        def fake_reimport(target):
            target.update(fresh)
            return True

        with patch.object(wb, "reimport_from_client", side_effect=fake_reimport):
            token = wb.ensure_token(state)
        self.assertEqual(token, fresh["accessToken"])

    def test_authed_post_reimports_after_auth_failure(self):
        state = {}
        ok = (200, {"code": 0, "data": {}}, "{}")

        def fake_reimport(target):
            target.update({"accessToken": fake_jwt({"sub": "uid"}), "domain": "www.workbuddy.cn"})
            return True

        with patch.object(wb, "_authed_post_once", side_effect=[wb.NeedsLogin("expired"), ok]) as once, \
                patch.object(wb, "reimport_from_client", side_effect=fake_reimport):
            result = wb.authed_post(state, "/v2/billing/meter/checkin-activity-status")
        self.assertEqual(result, ok)
        self.assertEqual(once.call_count, 2)

    def test_refresh_falls_back_to_copilot_host(self):
        state = {"refreshToken": "r", "domain": "www.workbuddy.cn"}
        calls = []

        def fake_request(method, url, **kwargs):
            calls.append(url)
            if "copilot.tencent.com" in url:
                return 200, {"code": 0, "data": {"accessToken": "new-token", "expiresIn": 3600}}, "{}"
            return 401, {"code": 12153}, "{}"

        with patch.object(wb, "request", side_effect=fake_request), patch.object(wb, "save_state"):
            token = wb.refresh_token(state)
        self.assertEqual(token, "new-token")
        self.assertEqual(len(calls), 2)
        self.assertIn("copilot.tencent.com", calls[1])


class LoginFlowTest(unittest.TestCase):
    def test_login_saves_token(self):
        token = fake_jwt({"sub": "uid-1", "name": "tester"})

        def fake_request(method, url, **kwargs):
            if url.endswith("/v2/plugin/auth/state?platform=WorkBuddy"):
                return 200, {"code": 0, "data": {"state": "s1", "authUrl": "https://login.example/x"}}, "{}"
            if "/v2/plugin/auth/token?state=s1" in url:
                return 200, {"code": 0, "data": {"accessToken": token, "refreshToken": "r1",
                                                 "expiresIn": 3600}}, "{}"
            if "/v2/plugin/login/account?state=s1" in url:
                return 200, {"code": 0, "data": {"uid": "uid-1", "name": "tester"}}, "{}"
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            with patch.object(wb, "STATE_PATH", path), patch.object(wb, "request", side_effect=fake_request), \
                    patch("builtins.print"):
                code = wb.cmd_login(SimpleNamespace(timeout=5, interval=0, json=False, dry_run=False))
            self.assertEqual(code, 0)
            state = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(state["accessToken"], token)
            self.assertEqual(state["refreshToken"], "r1")
            self.assertEqual(state["uid"], "uid-1")
            self.assertEqual(state["domain"], "www.codebuddy.cn")
            self.assertEqual(state["source"], "web")

    def test_login_with_account_does_not_overwrite_default(self):
        token = fake_jwt({"sub": "uid-2", "name": "qq2_user"})

        def fake_request(method, url, **kwargs):
            if url.endswith("/v2/plugin/auth/state?platform=WorkBuddy"):
                return 200, {"code": 0, "data": {"state": "s2", "authUrl": "https://login.example/2"}}, "{}"
            if "/v2/plugin/auth/token?state=s2" in url:
                return 200, {"code": 0, "data": {"accessToken": token, "refreshToken": "r2",
                                                 "expiresIn": 3600}}, "{}"
            if "/v2/plugin/login/account?state=s2" in url:
                return 200, {"code": 0, "data": {"uid": "uid-2", "name": "qq2_user"}}, "{}"
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            default_path = Path(tmp) / "default.json"
            accounts_dir = Path(tmp) / "accounts"
            wb.save_state({"uid": "uid-1", "accessToken": "old-1", "source": "client"}, default_path)
            with patch.object(wb, "STATE_PATH", default_path), \
                    patch.object(wb, "ACCOUNTS_DIR", accounts_dir), \
                    patch.object(wb, "request", side_effect=fake_request), \
                    patch("builtins.print"):
                code = wb.cmd_login(SimpleNamespace(timeout=5, interval=0, json=False, dry_run=False, account="qq2"))
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(default_path.read_text(encoding="utf-8"))["uid"], "uid-1")
            qq2_path = accounts_dir / "qq2.json"
            self.assertTrue(qq2_path.is_file())
            self.assertEqual(json.loads(qq2_path.read_text(encoding="utf-8"))["uid"], "uid-2")

    def test_login_without_account_allocates_new_file_for_new_uid(self):
        token = fake_jwt({"sub": "uid-2", "name": "second"})

        def fake_request(method, url, **kwargs):
            if url.endswith("/v2/plugin/auth/state?platform=WorkBuddy"):
                return 200, {"code": 0, "data": {"state": "s3", "authUrl": "https://login.example/3"}}, "{}"
            if "/v2/plugin/auth/token?state=s3" in url:
                return 200, {"code": 0, "data": {"accessToken": token, "refreshToken": "r3",
                                                 "expiresIn": 3600}}, "{}"
            if "/v2/plugin/login/account?state=s3" in url:
                return 200, {"code": 0, "data": {"uid": "uid-2", "name": "second"}}, "{}"
            raise AssertionError(url)

        with tempfile.TemporaryDirectory() as tmp:
            default_path = Path(tmp) / "default.json"
            accounts_dir = Path(tmp) / "accounts"
            wb.save_state({"uid": "uid-1", "accessToken": "old-1", "source": "client"}, default_path)
            with patch.object(wb, "STATE_PATH", default_path), \
                    patch.object(wb, "ACCOUNTS_DIR", accounts_dir), \
                    patch.object(wb, "request", side_effect=fake_request), \
                    patch("builtins.print"):
                code = wb.cmd_login(SimpleNamespace(timeout=5, interval=0, json=False, dry_run=False, account=None))
                discovered = wb.discover_accounts()
                second_state = wb.load_state(discovered[1][1]) if len(discovered) > 1 else {}
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(default_path.read_text(encoding="utf-8"))["uid"], "uid-1")
            self.assertEqual(len(discovered), 2)
            self.assertEqual(second_state["uid"], "uid-2")


class MultiAccountTest(unittest.TestCase):
    def test_web_account_does_not_reimport_from_client(self):
        state = {"uid": "uid-web", "source": "web", "accessToken": fake_jwt({"sub": "uid-web"})}
        with patch.object(wb, "_authed_post_once", side_effect=wb.NeedsLogin("expired")), \
                patch.object(wb, "reimport_from_client") as reimport:
            with self.assertRaises(wb.NeedsLogin):
                wb.authed_post(state, "/v2/billing/meter/checkin-activity-status")
        reimport.assert_not_called()

    def test_client_reimport_rejects_mismatched_uid(self):
        token = fake_jwt({"sub": "uid-other", "name": "other"})
        payload = {"accessToken": token, "refreshToken": "r", "domain": "www.workbuddy.cn", "uid": "uid-other"}
        with tempfile.TemporaryDirectory() as tmp:
            auth_file = Path(tmp) / "workbuddy-desktop.info"
            auth_file.write_text("{}", encoding="utf-8")
            with patch.object(wb, "client_auth_path", return_value=auth_file), \
                    patch.object(wb, "client_binary", return_value="/bin/true"), \
                    patch.object(wb.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")):
                with self.assertRaises(wb.NeedsLogin):
                    wb.import_client_state(expected_uid="uid-expected")

    def test_run_claims_all_accounts_and_isolates_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            default_path = Path(tmp) / "default.json"
            accounts_dir = Path(tmp) / "accounts"
            wb.save_state({"uid": "uid-1", "name": "acc1", "accessToken": "t1", "source": "client"}, default_path)
            wb.save_state({"uid": "uid-2", "name": "acc2", "accessToken": "t2", "source": "web"}, accounts_dir / "qq2.json")

            claimed_uids = []

            def fake_fetch(state, state_path=None):
                if state["uid"] == "uid-1":
                    raise wb.NeedsLogin("acc1 expired")
                return {"kind": "claimable", "dailyCredit": 100}

            def fake_claim(state, info, state_path=None):
                claimed_uids.append(state["uid"])
                return {"kind": "checked-in", "claimed": 100}

            with patch.object(wb, "STATE_PATH", default_path), \
                    patch.object(wb, "ACCOUNTS_DIR", accounts_dir), \
                    patch.object(wb, "fetch_status", side_effect=fake_fetch), \
                    patch.object(wb, "do_claim", side_effect=fake_claim), \
                    patch("builtins.print"):
                code = wb.cmd_claim(SimpleNamespace(account=None, json=False))

            self.assertEqual(code, wb.EXIT_NEEDS_LOGIN)
            self.assertEqual(claimed_uids, ["uid-2"])

    def test_logout_requires_selector_when_multiple_accounts_exist(self):
        with tempfile.TemporaryDirectory() as tmp:
            default_path = Path(tmp) / "default.json"
            accounts_dir = Path(tmp) / "accounts"
            wb.save_state({"uid": "uid-1"}, default_path)
            wb.save_state({"uid": "uid-2"}, accounts_dir / "qq2.json")
            with patch.object(wb, "STATE_PATH", default_path), \
                    patch.object(wb, "ACCOUNTS_DIR", accounts_dir), \
                    patch("builtins.print"):
                self.assertEqual(wb.cmd_logout(SimpleNamespace(account=None, all=False)), 1)
                self.assertTrue(default_path.is_file())
                self.assertTrue((accounts_dir / "qq2.json").is_file())
                self.assertEqual(wb.cmd_logout(SimpleNamespace(account="qq2", all=False)), 0)
                self.assertFalse((accounts_dir / "qq2.json").is_file())
                self.assertTrue(default_path.is_file())

    def test_rejects_invalid_alias(self):
        with self.assertRaises(ValueError):
            wb.resolve_account_path("../escape")


if __name__ == "__main__":
    unittest.main()
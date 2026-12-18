#!/usr/bin/env python3
"""WorkBuddy 国内版每日 100 积分领取。

优先使用网页授权；如果本机安装了已登录的 WorkBuddy 客户端，也可以直接导入
客户端加密保存的登录态。令牌失效时会自动尝试从客户端重新导入，只有客户端也
退出登录时才需要人工重新授权。

  login    一次性浏览器授权，登录态写入本地状态文件（支持 --account 指定别名）
  import   从本机 WorkBuddy 客户端导入登录态（无需扫码）
  accounts 列出已配置的所有账号及登录态状态
  status   只查询今日状态，不领取（可用于验证链路）
  claim    幂等领取；今天已签会直接返回 already
  run      status + claim，供定时任务使用
  logout   删除本地登录态（多账号时需指定 --account 或 --all）
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOST = "www.codebuddy.cn"
UA = "CLI/2.108.1 CodeBuddy/2.108.1"
BEIJING = timezone(timedelta(hours=8))
EXIT_NEEDS_LOGIN = 75

DEFAULT_ALIAS = "default"
DEFAULT_STATE_PATH = Path(__file__).with_name(".workbuddy_state.json")
DEFAULT_ACCOUNTS_DIR = Path(__file__).with_name(".workbuddy_accounts")
STATE_PATH = Path(os.environ.get("AUTO_WORKBUDDY_STATE", DEFAULT_STATE_PATH))
LOCK_PATH = STATE_PATH.with_suffix(".lock")
ACCOUNTS_DIR = Path(os.environ.get("AUTO_WORKBUDDY_ACCOUNTS_DIR", DEFAULT_ACCOUNTS_DIR))
VALID_ALIAS = re.compile(r"^[A-Za-z0-9_\-\u4e00-\u9fff]{1,64}$")

CLIENT_AUTH_ENV = "AUTO_WORKBUDDY_CLIENT_AUTH"
CLIENT_BIN_ENV = "AUTO_WORKBUDDY_CLIENT_BIN"

AUTH_STATE = "/v2/plugin/auth/state?platform=WorkBuddy"
AUTH_TOKEN = "/v2/plugin/auth/token?state="
AUTH_ACCOUNT = "/v2/plugin/login/account?state="
TOKEN_REFRESH = "/v2/plugin/auth/token/refresh"
CHECKIN_STATUS = "/v2/billing/meter/checkin-activity-status"
DAILY_CHECKIN = "/v2/billing/meter/daily-checkin"

RETRY_FETCH_TOKEN = 11217
RETRY_FETCH_ACCOUNT = 12151
ALREADY_SIGNED = re.compile(r"已签到|签到过|重复签到|already|repeat", re.I)

# WorkBuddy 5.6+ 把登录态加密成 $wbEncrypted 信封。密钥由客户端 Electron 原生
# 存储绑定提供，运行时以 ELECTRON_RUN_AS_NODE 子进程取出，不落盘、不写日志。
DECRYPT_JS = r"""
const fs = require('fs');
const crypto = require('crypto');
try {
  const binding = process._linkedBinding('electron_browser_workbuddy_storage');
  const logger = JSON.parse(binding.loggerGet());
  if (!logger || typeof logger.atRestSecretKey !== 'string') process.exit(3);
  const key = crypto.createHash('sha256').update(logger.atRestSecretKey, 'utf8').digest();
  const session = JSON.parse(fs.readFileSync(process.env.WB_AUTH_FILE, 'utf8'));
  const lp = (s) => {
    const b = Buffer.from(s, 'utf8'); const l = Buffer.alloc(4);
    l.writeUInt32BE(b.length); return Buffer.concat([l, b]);
  };
  const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  const aad = (env) => Buffer.concat([
    Buffer.from('WB-AAD\0', 'ascii'), Buffer.from([1]), lp('WBEV1'), lp('sym-v1'),
    u32(env.suite || 1), lp(env.keyId || ''), Buffer.from([2]), Buffer.from([0]), Buffer.from([0]),
  ]);
  const open = (enc) => {
    const env = JSON.parse(Buffer.from(enc.envelope, 'base64').toString('utf8'));
    const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(env.nonce, 'base64'), { authTagLength: 16 });
    d.setAAD(aad(env)); d.setAuthTag(Buffer.from(env.authTag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(env.ciphertext, 'base64')), d.final()]).toString('utf8');
  };
  process.stdout.write(JSON.stringify({
    accessToken: open(session.auth.accessToken),
    refreshToken: open(session.auth.refreshToken),
    domain: session.auth.domain || '',
    uid: (session.account && session.account.uid) || '',
    expiresAt: session.auth.expiresAt || null,
    refreshExpiresAt: session.auth.refreshExpiresAt || null,
  }));
} catch (e) {
  process.stderr.write(String(e && e.message || e));
  process.exit(4);
}
"""


class NeedsLogin(RuntimeError):
    pass


def log(message: str) -> None:
    print(f"[{datetime.now(BEIJING):%Y-%m-%d %H:%M:%S}] {message}", flush=True)


def _opener() -> urllib.request.OpenerDirector:
    proxy = os.environ.get("AUTO_WORKBUDDY_PROXY", "").strip()
    handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})
    return urllib.request.build_opener(handler)


OPENER = _opener()


def _decode(raw: str):
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        return None


def request(method: str, url: str, *, token: str | None = None, headers: dict | None = None,
            body: bytes = b"{}", timeout: float = 25.0):
    head = {"Accept": "application/json", "Content-Type": "application/json", "User-Agent": UA}
    if token:
        head["Authorization"] = f"Bearer {token}"
    head.update(headers or {})
    req = urllib.request.Request(url, data=body if method != "GET" else None, headers=head, method=method)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, _decode(raw), raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        return exc.code, _decode(raw), raw


def load_state(state_path: Path | None = None) -> dict:
    path = state_path or STATE_PATH
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state: dict, state_path: Path | None = None) -> None:
    path = state_path or STATE_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent == ACCOUNTS_DIR:
        path.parent.chmod(0o700)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def accounts_dir_enabled() -> bool:
    """仅当未切换到隔离单文件模式时，才扫描多账号目录。"""
    if os.environ.get("AUTO_WORKBUDDY_ACCOUNTS_DIR") or ACCOUNTS_DIR != DEFAULT_ACCOUNTS_DIR:
        return True
    return STATE_PATH == DEFAULT_STATE_PATH


def normalize_alias(alias: str) -> str:
    alias = alias.strip()
    if alias.endswith(".json"):
        alias = alias[:-5]
    if not VALID_ALIAS.fullmatch(alias):
        raise ValueError(f"无效账号别名：{alias!r}（仅支持字母、数字、下划线、连字符和中文，最长 64 位）")
    return alias


def resolve_account_path(alias: str | None) -> tuple[str, Path]:
    if not alias or alias == DEFAULT_ALIAS:
        return DEFAULT_ALIAS, STATE_PATH
    clean = normalize_alias(alias)
    if clean == DEFAULT_ALIAS:
        return DEFAULT_ALIAS, STATE_PATH
    return clean, ACCOUNTS_DIR / f"{clean}.json"


def discover_accounts() -> list[tuple[str, Path]]:
    accounts: list[tuple[str, Path]] = []
    if STATE_PATH.is_file():
        accounts.append((DEFAULT_ALIAS, STATE_PATH))
    if accounts_dir_enabled() and ACCOUNTS_DIR.is_dir():
        for path in sorted(ACCOUNTS_DIR.glob("*.json")):
            if path.is_file() and path.stem != DEFAULT_ALIAS:
                accounts.append((path.stem, path))
    return accounts


def find_account_by_uid(uid: str | None) -> tuple[str, Path] | None:
    if not uid:
        return None
    for alias, path in discover_accounts():
        if load_state(path).get("uid") == uid:
            return alias, path
    return None


def allocate_account_alias(name: str | None, uid: str | None) -> tuple[str, Path]:
    raw_base = re.sub(r"[^A-Za-z0-9_\-\u4e00-\u9fff]+", "_", (name or "").strip()).strip("_")
    base = raw_base[:32] if raw_base else (f"acc_{uid[:8]}" if uid else "acc")
    if base == DEFAULT_ALIAS:
        base = f"acc_{uid[:8]}" if uid else "acc_2"
    candidate = base
    suffix = 2
    while (ACCOUNTS_DIR / f"{candidate}.json").exists():
        candidate = f"{base}_{suffix}"
        suffix += 1
    return candidate, ACCOUNTS_DIR / f"{candidate}.json"


def account_label(alias: str, state: dict | None = None) -> str:
    name = (state or {}).get("name")
    if name and str(name) != alias:
        return f"{alias}({name})"
    return alias


def jwt_payload(token: str) -> dict:
    try:
        segment = token.split(".")[1]
        segment += "=" * (-len(segment) % 4)
        return json.loads(base64.urlsafe_b64decode(segment))
    except (IndexError, ValueError, TypeError):
        return {}


def client_auth_path() -> Path | None:
    override = os.environ.get(CLIENT_AUTH_ENV, "").strip()
    if override:
        path = Path(override).expanduser()
        return path if path.is_file() else None
    home = Path.home()
    candidates = [
        home / ".local/share/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info",
        home / ".config/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info",
    ]
    return next((path for path in candidates if path.is_file()), None)


def client_binary() -> str | None:
    override = os.environ.get(CLIENT_BIN_ENV, "").strip()
    if override:
        return override if os.access(override, os.X_OK) else None
    for candidate in ("/opt/WorkBuddy/workbuddy", "/opt/WorkBuddy/WorkBuddy", "/usr/bin/workbuddy"):
        if os.access(candidate, os.X_OK):
            return candidate
    return shutil.which("workbuddy")


def import_client_state(state_path: Path | None = None, *, expected_uid: str | None = None,
                        save: bool = True) -> dict:
    """从本机已登录的 WorkBuddy 客户端导入登录态。"""
    auth_file = client_auth_path()
    if not auth_file:
        raise NeedsLogin("未找到 WorkBuddy 客户端登录文件（可用 AUTO_WORKBUDDY_CLIENT_AUTH 指定）")
    binary = client_binary()
    if not binary:
        raise NeedsLogin("未找到 WorkBuddy 客户端可执行文件（可用 AUTO_WORKBUDDY_CLIENT_BIN 指定）")
    env = {**os.environ, "ELECTRON_RUN_AS_NODE": "1", "WB_AUTH_FILE": str(auth_file)}
    env.pop("ELECTRON_NO_ATTACH_CONSOLE", None)
    try:
        proc = subprocess.run([binary, "-e", DECRYPT_JS], capture_output=True, text=True,
                              env=env, timeout=25)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise NeedsLogin(f"读取客户端登录态失败：{exc}") from exc
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr or "").strip()[:160]
        raise NeedsLogin(f"读取客户端登录态失败：客户端解密进程退出异常 {detail}".strip())
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        raise NeedsLogin("读取客户端登录态失败：返回格式异常") from exc
    access = str(data.get("accessToken") or "")
    if len(access) < 50 or access.count(".") < 2:
        raise NeedsLogin("客户端当前未登录或登录态不可用")
    claims = jwt_payload(access)
    uid = data.get("uid") or claims.get("sub")
    if expected_uid and uid and uid != expected_uid:
        raise NeedsLogin(f"客户端当前登录账号（uid={uid}）与目标账号（uid={expected_uid}）不一致，跳过自动重导")
    state = {
        "accessToken": access,
        "refreshToken": str(data.get("refreshToken") or "") or None,
        "domain": data.get("domain") or HOST,
        "uid": uid,
        "name": claims.get("name") or claims.get("preferred_username") or claims.get("nickname"),
        "expiresAt": data.get("expiresAt"),
        "refreshExpiresAt": data.get("refreshExpiresAt"),
        "source": "client",
        "importedAt": datetime.now(BEIJING).isoformat(timespec="seconds"),
    }
    if save:
        save_state(state, state_path)
        log(f"已从 WorkBuddy 客户端导入登录态：{state.get('name') or '(未命名账号)'} "
            f"| uid={state.get('uid') or '?'} | domain={state['domain']}")
    return state


def can_reimport_from_client(state: dict) -> bool:
    """网页授权账号不从桌面客户端覆盖，避免误把别的账号覆盖成主号。"""
    source = state.get("source")
    return not source or source == "client"


def reimport_from_client(state: dict, state_path: Path | None = None) -> bool:
    try:
        fresh = import_client_state(state_path, expected_uid=state.get("uid"))
    except NeedsLogin as exc:
        log(f"自动重新登录失败：{exc}")
        return False
    state.clear()
    state.update(fresh)
    return True


def login_headers(anon: bool = False) -> dict:
    head = {"X-Requested-With": "XMLHttpRequest", "X-Domain": HOST, "X-Product": "SaaS"}
    if anon:
        head["X-No-Authorization"] = "true"
        head["X-No-User-Id"] = "true"
    return head


def anon_headers() -> dict:
    return {
        "X-Requested-With": "XMLHttpRequest",
        "X-Domain": HOST,
        "X-Product": "SaaS",
        "X-No-Authorization": "true",
        "X-No-User-Id": "true",
        "X-No-Enterprise-Id": "true",
        "X-No-Department-Info": "true",
    }


def account_headers(state: dict, token: str) -> dict:
    uid = state.get("uid") or jwt_payload(token).get("sub") or ""
    return {
        "X-User-Id": uid,
        "X-Domain": state.get("domain") or HOST,
        "X-Product": "SaaS",
        "X-Requested-With": "XMLHttpRequest",
    }


def is_expired(state: dict, skew_seconds: int = 300) -> bool:
    expires_at = state.get("expiresAt")
    if not expires_at:
        return False
    return time.time() * 1000 >= float(expires_at) - skew_seconds * 1000


def refresh_token(state: dict, state_path: Path | None = None) -> str:
    refresh = state.get("refreshToken")
    if not refresh:
        raise NeedsLogin("没有 refreshToken")
    headers = {
        "X-Requested-With": "XMLHttpRequest",
        "X-Refresh-Token": refresh,
        "X-Auth-Refresh-Source": "plugin",
        "X-Product": "SaaS",
    }
    hosts = [state.get("domain") or HOST]
    if "copilot.tencent.com" not in hosts:
        hosts.append("copilot.tencent.com")
    last_error = None
    for host in hosts:
        status, body, raw = request("POST", f"https://{host}{TOKEN_REFRESH}",
                                    headers={**headers, "X-Domain": host})
        payload = (body or {}).get("data") or {}
        code = (body or {}).get("code")
        if status in (401, 403) or str(code) == "12153" or "refresh token is invalid" in raw.lower():
            last_error = NeedsLogin("WorkBuddy 登录态已失效")
            continue
        if status != 200 or code != 0 or not payload.get("accessToken"):
            last_error = RuntimeError(f"刷新 token 失败：HTTP {status} {(body or {}).get('msg', '')}")
            continue
        now = time.time() * 1000
        state.update({
            "accessToken": payload["accessToken"],
            "refreshToken": payload.get("refreshToken") or refresh,
            "tokenRefreshedAt": int(now),
        })
        if payload.get("expiresIn"):
            state["expiresAt"] = int(now + float(payload["expiresIn"]) * 1000)
        if payload.get("refreshExpiresIn"):
            state["refreshExpiresAt"] = int(now + float(payload["refreshExpiresIn"]) * 1000)
        save_state(state, state_path)
        return state["accessToken"]
    raise last_error or RuntimeError("刷新 token 失败")


def _ensure_token(state: dict, state_path: Path | None = None) -> str:
    if not state.get("accessToken"):
        raise NeedsLogin("尚未登录")
    if is_expired(state):
        if not state.get("refreshToken"):
            raise NeedsLogin("访问令牌已过期且没有 refreshToken")
        log("访问令牌将过期，正在刷新")
        return refresh_token(state, state_path)
    return state["accessToken"]


def ensure_token(state: dict, allow_import: bool = True, state_path: Path | None = None) -> str:
    try:
        return _ensure_token(state, state_path)
    except NeedsLogin as exc:
        if not allow_import or not can_reimport_from_client(state):
            raise
        log(f"{exc}；尝试从 WorkBuddy 客户端自动重新登录")
        reimport_ok = reimport_from_client(state) if state_path is None else reimport_from_client(state, state_path)
        if not reimport_ok:
            raise
        return _ensure_token(state, state_path)


def _authed_post_once(state: dict, path: str, state_path: Path | None = None):
    token = ensure_token(state, allow_import=False, state_path=state_path)
    status, body, raw = request("POST", f"https://{state.get('domain') or HOST}{path}",
                                token=token, headers=account_headers(state, token))
    if status in (401, 403) and state.get("refreshToken"):
        log(f"{path} 返回 {status}，刷新 token 后重试")
        token = refresh_token(state, state_path)
        status, body, raw = request("POST", f"https://{state.get('domain') or HOST}{path}",
                                    token=token, headers=account_headers(state, token))
    if status in (401, 403):
        raise NeedsLogin("WorkBuddy 鉴权失败")
    return status, body, raw


def authed_post(state: dict, path: str, state_path: Path | None = None):
    try:
        return _authed_post_once(state, path, state_path)
    except NeedsLogin as exc:
        if not can_reimport_from_client(state):
            raise
        log(f"{exc}；尝试从 WorkBuddy 客户端自动重新登录")
        reimport_ok = reimport_from_client(state) if state_path is None else reimport_from_client(state, state_path)
        if not reimport_ok:
            raise
        return _authed_post_once(state, path, state_path)


def authed_post_any(state: dict, *paths: str, state_path: Path | None = None):
    """客户端的 /v2 前缀与网页版无前缀接口并存，404 时依次回退。"""
    last = (404, None, "")
    for path in paths:
        last = authed_post(state, path, state_path=state_path)
        if last[0] != 404:
            return last
    return last


def _resolve_login_target(alias: str | None, uid: str | None, name: str | None) -> tuple[str, Path]:
    if alias:
        return resolve_account_path(alias)
    if not accounts_dir_enabled():
        return DEFAULT_ALIAS, STATE_PATH
    existing = find_account_by_uid(uid)
    if existing:
        return existing
    if not STATE_PATH.is_file() or not load_state(STATE_PATH).get("uid"):
        return DEFAULT_ALIAS, STATE_PATH
    return allocate_account_alias(name, uid)


def cmd_import(args: argparse.Namespace) -> int:
    """从本机 WorkBuddy 客户端导入登录态。"""
    account = getattr(args, "account", None)
    if account:
        alias, target_path = resolve_account_path(account)
        import_client_state(target_path)
        log(f"导入完成：[{alias}] -> {target_path}，可用 status 验证今日签到状态")
        return 0
    state = import_client_state(save=False)
    alias, target_path = _resolve_login_target(None, state.get("uid"), state.get("name"))
    save_state(state, target_path)
    log(f"已从 WorkBuddy 客户端导入登录态：[{alias}] {state.get('name') or '(未命名账号)'} "
        f"| uid={state.get('uid') or '?'} | domain={state['domain']}")
    log(f"登录态已保存到 {target_path}，可用 status 验证今日签到状态")
    return 0


def cmd_login(args: argparse.Namespace) -> int:
    account = getattr(args, "account", None)
    if account:
        resolve_account_path(account)
    status, body, raw = request("POST", f"https://{HOST}{AUTH_STATE}", headers=login_headers(anon=True))
    data = (body or {}).get("data") or {}
    if status != 200 or (body or {}).get("code") != 0 or not data.get("authUrl") or not data.get("state"):
        log(f"登录初始化失败：HTTP {status} {(body or {}).get('msg', raw[:120])}")
        return 1
    state = {"host": HOST, "domain": HOST, "authState": data["state"], "source": "web",
             "createdAt": datetime.now(BEIJING).isoformat(timespec="seconds")}
    log("请用手机或电脑浏览器打开下面的链接，登录并确认授权（不会触发签到）：")
    print(data["authUrl"], flush=True)
    print(flush=True)
    if args.dry_run:
        log("dry-run：只生成授权链接，不等待授权")
        return 0

    deadline = time.time() + args.timeout
    token_payload = None
    while time.time() < deadline:
        time.sleep(args.interval)
        code_status, code_body, _ = request(
            "GET", f"https://{HOST}{AUTH_TOKEN}{urllib.parse.quote(data['state'])}", headers=anon_headers())
        code = (code_body or {}).get("code")
        payload = (code_body or {}).get("data") or {}
        if code_status in (429,) or code_status >= 500:
            continue
        if code_status == 200 and code == 0 and payload.get("accessToken"):
            token_payload = payload
            break
        if code_status == 200 and code == RETRY_FETCH_TOKEN:
            continue
        if code_status in (401, 403) or (code_status == 200 and code not in (0, RETRY_FETCH_TOKEN)):
            log(f"授权失败：HTTP {code_status} {(code_body or {}).get('msg', '')}")
            return 1
        # 其余情况（例如已登记但用户尚未确认）继续等待
    if not token_payload:
        log("等待授权超时，请重新执行 login")
        return EXIT_NEEDS_LOGIN

    access = token_payload["accessToken"]
    claims = jwt_payload(access)
    now_ms = int(time.time() * 1000)
    state.update({
        "accessToken": access,
        "refreshToken": token_payload.get("refreshToken"),
        "expiresAt": now_ms + int(float(token_payload.get("expiresIn") or 0) * 1000) if token_payload.get("expiresIn") else None,
        "uid": claims.get("sub"),
        "name": claims.get("name") or claims.get("preferred_username") or claims.get("nickname"),
        "loggedInAt": datetime.now(BEIJING).isoformat(timespec="seconds"),
    })

    for _ in range(8):
        acc_status, acc_body, _ = request(
            "GET", f"https://{HOST}{AUTH_ACCOUNT}{urllib.parse.quote(data['state'])}",
            token=access,
            headers={"X-Requested-With": "XMLHttpRequest", "X-Domain": HOST, "X-Product": "SaaS",
                     "X-No-User-Id": "true", "X-No-Enterprise-Id": "true", "X-No-Department-Info": "true"})
        acc = (acc_body or {}).get("data") or {}
        if acc_status == 200 and (acc_body or {}).get("code") == 0 and isinstance(acc, dict) and acc:
            state["uid"] = acc.get("uid") or state.get("uid")
            state["name"] = acc.get("name") or acc.get("nickname") or state.get("name")
            state["email"] = acc.get("email") or acc.get("mail")
            break
        if (acc_body or {}).get("code") == RETRY_FETCH_ACCOUNT or acc_status in (401, 403) or acc_status >= 500:
            time.sleep(args.interval)
            continue
        break

    target_alias, target_path = _resolve_login_target(account, state.get("uid"), state.get("name"))
    save_state(state, target_path)
    log(f"登录成功：[{target_alias}] {state.get('name') or '(未命名账号)'} | uid={state.get('uid') or '?'}")
    log(f"登录态已保存到 {target_path}")
    return 0


def fetch_status(state: dict, state_path: Path | None = None) -> dict:
    status, body, raw = authed_post_any(state, CHECKIN_STATUS, CHECKIN_STATUS.removeprefix("/v2"),
                                        state_path=state_path)
    if status == 404:
        return {"kind": "no-activity", "message": "当前域名没有签到活动（接口 404）"}
    if status != 200 or (body or {}).get("code") != 0:
        raise RuntimeError(f"签到状态查询失败：HTTP {status} {(body or {}).get('msg', raw[:120])}")
    data = (body or {}).get("data") or {}
    checked = data.get("today_checked_in") is True or data.get("checked_in") is True
    return {
        "kind": "already" if checked else "claimable",
        "checked": checked,
        "streakDays": data.get("streak_days"),
        "dailyCredit": data.get("daily_credit"),
        "todayCredit": data.get("today_credit"),
        "raw": data,
    }


def do_claim(state: dict, status_info: dict, state_path: Path | None = None) -> dict:
    if status_info.get("kind") == "already":
        return {"kind": "already", "message": f"今日已签（连签 {status_info.get('streakDays') or '?'} 天）",
                "claimed": 0}
    status, body, raw = authed_post_any(state, DAILY_CHECKIN, DAILY_CHECKIN.removeprefix("/v2"),
                                        state_path=state_path)
    code = (body or {}).get("code")
    message = (body or {}).get("msg") or (body or {}).get("message") or ""
    if 200 <= status < 300 and (code == 0 or code is None):
        data = (body or {}).get("data") or {}
        amount = data.get("credit") or data.get("today_credit") or data.get("daily_credit") or 0
        return {"kind": "checked-in", "message": "签到成功", "claimed": amount, "raw": data}
    if status == 404:
        return {"kind": "no-activity", "message": "签到接口 404，活动可能已下线", "claimed": 0}
    if code == 10001 or ALREADY_SIGNED.search(message) or ALREADY_SIGNED.search(raw):
        return {"kind": "already", "message": "今日已签", "claimed": 0}
    raise RuntimeError(f"签到失败：HTTP {status} {message or raw[:160]}")


def _target_accounts(args: argparse.Namespace) -> list[tuple[str, Path]]:
    if getattr(args, "account", None):
        return [resolve_account_path(args.account)]
    return discover_accounts() or [(DEFAULT_ALIAS, STATE_PATH)]


def _run_for_accounts(args: argparse.Namespace, worker) -> int:
    targets = _target_accounts(args)
    multi = len(targets) > 1 or (len(targets) == 1 and targets[0][0] != DEFAULT_ALIAS)
    results = []
    saw_needs_login = False
    saw_runtime_error = False

    for alias, path in targets:
        state = load_state(path)
        label = account_label(alias, state)
        prefix = f"[{label}] " if multi else ""
        try:
            if getattr(args, "account", None) and not path.is_file():
                raise NeedsLogin(f"账号 {alias} 尚未登录（未找到 {path}）")
            if alias != DEFAULT_ALIAS and not path.is_file():
                raise NeedsLogin(f"账号 {alias} 尚未登录")
            payload = worker(state, path, prefix)
            results.append({
                "alias": alias,
                "uid": state.get("uid"),
                "name": state.get("name"),
                "ok": True,
                "result": payload,
            })
        except NeedsLogin as exc:
            saw_needs_login = True
            log(f"{prefix}{exc}")
            results.append({
                "alias": alias,
                "uid": state.get("uid"),
                "name": state.get("name"),
                "ok": False,
                "error": str(exc),
                "needsLogin": True,
            })
        except (RuntimeError, urllib.error.URLError, TimeoutError) as exc:
            saw_runtime_error = True
            log(f"{prefix}失败：{exc}")
            results.append({
                "alias": alias,
                "uid": state.get("uid"),
                "name": state.get("name"),
                "ok": False,
                "error": str(exc),
            })

    if args.json:
        if len(targets) == 1:
            if results[0]["ok"]:
                print(json.dumps(results[0]["result"], ensure_ascii=False, indent=2))
        else:
            print(json.dumps({"accounts": results}, ensure_ascii=False, indent=2))

    if saw_runtime_error:
        return 1
    if saw_needs_login:
        return EXIT_NEEDS_LOGIN
    return 0


def cmd_accounts(args: argparse.Namespace) -> int:
    """列出已配置的所有账号及登录态状态。"""
    accounts = discover_accounts()
    rows = []
    for alias, path in accounts:
        state = load_state(path)
        has_token = bool(state.get("accessToken"))
        token_status = "未登录" if not has_token else ("待刷新" if is_expired(state) else "有效")
        rows.append({
            "alias": alias,
            "name": state.get("name"),
            "uid": state.get("uid"),
            "domain": state.get("domain") or HOST,
            "source": state.get("source") or "unknown",
            "tokenStatus": token_status,
            "path": str(path),
        })
    if not rows:
        log("尚未配置任何账号；可执行 login 或 import 添加")
    else:
        for row in rows:
            log(f"[{row['alias']}] {row['name'] or '(未命名)'} | uid={row['uid'] or '?'} "
                f"| source={row['source']} | token={row['tokenStatus']} | {row['path']}")
    if args.json:
        print(json.dumps({"accounts": rows}, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    """只查询今日状态，不领取（可用于验证链路）。"""
    def _work(state: dict, path: Path, prefix: str) -> dict:
        info = fetch_status(state, state_path=path)
        if info["kind"] == "already":
            log(f"{prefix}今日已签，连签 {info.get('streakDays') or '?'} 天；每日额度 {info.get('dailyCredit') or '?'}")
        elif info["kind"] == "no-activity":
            log(f"{prefix}{info['message']}")
        else:
            log(f"{prefix}今日未签，可以领取（每日额度 {info.get('dailyCredit') or '?'}）")
        return info

    return _run_for_accounts(args, _work)


def cmd_claim(args: argparse.Namespace) -> int:
    """幂等领取；今天已签会直接返回 already。"""
    def _work(state: dict, path: Path, prefix: str) -> dict:
        info = fetch_status(state, state_path=path)
        result = do_claim(state, info, state_path=path)
        if result["kind"] == "checked-in":
            log(f"{prefix}签到成功，+{result['claimed']} 积分")
        else:
            log(f"{prefix}{result['message']}")
        return result

    return _run_for_accounts(args, _work)


def cmd_run(args: argparse.Namespace) -> int:
    """status + claim，供定时任务使用。"""
    return cmd_claim(args)


def cmd_logout(args: argparse.Namespace) -> int:
    """删除本地登录态。"""
    if getattr(args, "all", False):
        removed = 0
        for _, path in discover_accounts():
            try:
                path.unlink()
                removed += 1
            except FileNotFoundError:
                pass
        log(f"已删除全部 {removed} 个本地登录态")
        return 0
    account = getattr(args, "account", None)
    if account:
        alias, path = resolve_account_path(account)
        try:
            path.unlink()
            log(f"已删除账号 [{alias}] 的本地登录态")
        except FileNotFoundError:
            log(f"账号 [{alias}] 未保存本地登录态")
        return 0
    accounts = discover_accounts()
    if len(accounts) > 1:
        log("检测到多个账号，请用 --account <别名> 指定要注销的账号，或使用 --all 删除全部")
        return 1
    target = accounts[0][1] if accounts else STATE_PATH
    try:
        target.unlink()
    except FileNotFoundError:
        pass
    log("已删除本地登录态")
    return 0


def acquire_lock():
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    handle = LOCK_PATH.open("a+")
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("已有实例在运行，本次跳过", flush=True)
        sys.exit(0)
    return handle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="WorkBuddy 国内版每日签到")
    sub = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="额外输出 JSON")
    account_opt = argparse.ArgumentParser(add_help=False)
    account_opt.add_argument("--account", help="账号别名（默认 default，其余保存在 .workbuddy_accounts/<别名>.json）")

    login = sub.add_parser("login", help="一次性浏览器授权", parents=[common, account_opt])
    login.add_argument("--timeout", type=int, default=600, help="等待扫码/确认的秒数")
    login.add_argument("--interval", type=float, default=3.0, help="轮询间隔秒数")
    login.add_argument("--dry-run", action="store_true", help="只生成授权链接，不等待")

    sub.add_parser("accounts", help=cmd_accounts.__doc__, parents=[common])
    for name, func in (("import", cmd_import), ("status", cmd_status), ("claim", cmd_claim),
                       ("run", cmd_run)):
        sub.add_parser(name, help=func.__doc__, parents=[common, account_opt])
    logout = sub.add_parser("logout", help=cmd_logout.__doc__, parents=[common, account_opt])
    logout.add_argument("--all", action="store_true", help="删除全部账号的本地登录态")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "login":
        try:
            return cmd_login(args)
        except ValueError as exc:
            log(str(exc))
            return 1
    if args.command == "accounts":
        return cmd_accounts(args)
    acquire_lock()
    try:
        return {"import": cmd_import, "status": cmd_status, "claim": cmd_claim,
            "run": cmd_run, "logout": cmd_logout}[args.command](args)
    except ValueError as exc:
        log(str(exc))
        return 1
    except NeedsLogin as exc:
        log(str(exc))
        return EXIT_NEEDS_LOGIN
    except (RuntimeError, urllib.error.URLError, TimeoutError) as exc:
        log(f"失败：{exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
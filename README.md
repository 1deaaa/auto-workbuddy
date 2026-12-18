# auto-workbuddy

WorkBuddy 国内版每日签到（Buddy 加油站，100 积分/天）的无人值守领取工具，零第三方依赖（Python 3.10+）。

支持两种登录方式：**扫码授权**（适合多账号、无客户端）和**从本机已登录客户端导入**（免扫码）。

## 为什么走接口而不是网页按钮

WorkBuddy 网页端没有签到按钮，但签到接口本身可用。本工具用与官方客户端相同的浏览器授权流程拿到登录态，之后每天只调用：

| 用途 | 接口 |
| --- | --- |
| 登录初始化 | `POST https://www.codebuddy.cn/v2/plugin/auth/state?platform=WorkBuddy` |
| 换取令牌 | `GET  /v2/plugin/auth/token?state=…` |
| 签到状态 | `POST /v2/billing/meter/checkin-activity-status` |
| 签到 | `POST /v2/billing/meter/daily-checkin` |
| 续期 | `POST /v2/plugin/auth/token/refresh` |

签到前先查状态，已签过直接返回，不会重复加分；接口本身对重复签到返回 `code=10001`（今天已签到），因此定时任务多跑几次也安全。

## 获取与快速开始

```bash
git clone https://github.com/1deaaa/auto-workbuddy.git
cd auto-workbuddy
python3 workbuddy_daily.py --help
```

## 扫码登录多个账号（逐步引导）

每个账号执行一次 `login`，用 `--account` 指定一个别名（字母、数字、下划线、中文均可）：

```bash
# 账号 1（主账号，别名可省略，默认保存为 default）
python3 workbuddy_daily.py login

# 账号 2（例如另一个 QQ 号）
python3 workbuddy_daily.py login --account qq2

# 账号 3
python3 workbuddy_daily.py login --account wx3
```

执行后终端会打印一条授权链接并进入等待（默认最多 600 秒）：

```text
请用手机或电脑浏览器打开下面的链接，登录并确认授权（不会触发签到）：
https://www.codebuddy.cn/login?platform=WorkBuddy&state=...
```

引导步骤：

1. 把这条链接发给用户，用**任意设备**（手机、笔记本或本机桌面）的浏览器打开；
2. 选择 **QQ 或微信扫码**（或手机号）登录，并在页面上点击确认授权；
3. 终端出现 `登录成功：[别名] …` 即完成，登录态自动保存（权限 `0600`）；
4. 要添加另一个账号，**等上一条 `login` 结束后**换一个别名重复执行即可。链接与本次登录绑定，请用对应账号扫码，不要在等待期间拿另一个账号去扫同一条链接；
5. 最后执行 `python3 workbuddy_daily.py accounts` 检查所有账号，再执行 `python3 workbuddy_daily.py run` 一次性为全部账号签到。

> 授权动作本身不会签到，也不会消耗当天积分。`login` 默认阻塞等待授权结果，多账号请逐个执行（或开多个终端分别执行，各用不同别名）。

### 脚本/Agent 自动化时的配合方式

若由 AI Agent 引导用户登录，推荐流程：

1. 在后台/独立终端启动 `python3 workbuddy_daily.py login --account <别名>`；
2. 从输出中取出 `https://www.codebuddy.cn/login?...` 链接原样发给用户，让其浏览器打开并扫码确认；
3. 等待进程输出「登录成功」后再继续下一个账号，最后用 `status` 验证、用 `run` 为全部账号签到。

## 另一种登录方式：从本机客户端导入（免扫码）

仅当**本机 WorkBuddy 客户端已经登录**时可用。脚本会解密客户端保存的登录态（5.6+ 为 `$wbEncrypted` 信封），通过客户端自带的 Electron 原生存储绑定在内存中取密钥，不落盘、不打印 token：

```bash
python3 workbuddy_daily.py import
```

默认读取 `$HOME/.local/share/CodeBuddyExtension/Data/Public/auth/workbuddy-desktop.info`，客户端可执行文件默认探测 `/opt/WorkBuddy/workbuddy`。可用 `AUTO_WORKBUDDY_CLIENT_AUTH` / `AUTO_WORKBUDDY_CLIENT_BIN` 覆盖。

注意：

- 多开实例使用独立 `HOME` 时，`import` 读取的是**当前 `$HOME` 对应实例**的登录态；
- 客户端未登录或已退出时 `import` 会失败，请改用上面的扫码 `login`。

## 多账号管理

默认主账号保存在 `.workbuddy_state.json`（别名为 `default`），额外账号保存在 `.workbuddy_accounts/<别名>.json`（权限 `0600`）：

```bash
# 查看已配置的全部账号及令牌状态
python3 workbuddy_daily.py accounts

# 只查询/签到指定账号
python3 workbuddy_daily.py status --account qq2
python3 workbuddy_daily.py run --account qq2

# 注销指定账号（多账号时防止误删全部）
python3 workbuddy_daily.py logout --account qq2
```

- `status` / `claim` / `run` 不带 `--account` 时，会自动遍历**全部已配置账号**依次签到；单个账号失败不会中断其余账号。
- 若运行 `login` 时未带 `--account` 且默认账号已存在不同 `uid`，脚本会自动在 `.workbuddy_accounts/` 下分配新文件，不会覆盖原有主账号。
- 网页授权账号（`source=web`）失效时只会返回退出码 `75` 提示重新 `login`，不会误用本机桌面客户端的登录态覆盖。

## 验证与每日领取

```bash
# 只查询今日状态（今天已领过也能验证整条链路）
python3 workbuddy_daily.py status

# 为全部已配置账号签到（幂等，已签过的会自动跳过）
python3 workbuddy_daily.py run
```

如果今天已经签过，会输出「今日已签，连签 N 天」。这条链路同时验证了：授权令牌有效、请求头正确、签到接口可访问。

## 定时任务（每天自动签到所有账号）

仓库自带 systemd 用户单元 `auto-workbuddy.service` / `auto-workbuddy.timer`，默认北京时间 **00:01** 触发，`run` 会遍历全部已配置账号：

```bash
mkdir -p ~/.config/systemd/user
cp auto-workbuddy.service auto-workbuddy.timer ~/.config/systemd/user/

# 若本仓库不在 ~/auto-workbuddy，请把 WorkingDirectory 改成实际路径
sed -i "s#%h/auto-workbuddy#$PWD#" ~/.config/systemd/user/auto-workbuddy.service

systemctl --user daemon-reload
systemctl --user enable --now auto-workbuddy.timer
loginctl enable-linger "$USER"        # 未登录桌面也运行
systemctl --user list-timers auto-workbuddy.timer
journalctl --user -u auto-workbuddy.service -n 30 --no-pager
```

WorkBuddy 的签到周期按自然日计算（活动窗口从 `00:00:00` 开始），所以零点后一分钟领取即可；`Persistent=true` 会在关机/休眠错过触发时于下次启动补跑，签到本身幂等。

## 自动重新登录

凭证失效时按三层处理，全部自动：

1. 访问令牌临近过期 → 用 refreshToken 调 `/v2/plugin/auth/token/refresh` 续期；
2. refreshToken 也失效（401 / 12153）→ 自动从本机 WorkBuddy 客户端重新导入最新登录态（仅对客户端来源或客户端仍登录时有效）；
3. 仍失败 → 返回退出码 `75`，需要人工执行一次 `import`（客户端登录后）或 `login`（浏览器扫码授权）。

退出码：

- `0` 已签到 / 领取成功
- `75` 登录态失效，需要重新执行 `login`（或客户端登录后 `import`）
- `1` 网络或接口异常

## 测试

```bash
python3 -m unittest discover -s tests -v
```

## 安全与边界

- 登录态只保存在本机 `.workbuddy_state.json` / `.workbuddy_accounts/`（0600），不写日志、不上传；这些文件已在 `.gitignore` 中忽略，请勿提交。
- 正常运行时不需要每天操作：令牌续期和客户端重新导入都是自动的。
- 客户端退出登录或网页授权失效时，重新执行一次 `login --account <别名>` 或 `import` 即可。
- 该接口与官方桌面客户端同源，官方改协议时可能需要更新本工具。

## 参考

- [不用装客户端：WorkBuddy 网页版全自动签到领积分实操记录](https://cloud.tencent.com.cn/developer/article/2788253)
- [WorkBuddy 免费积分领取全攻略](https://www.cloud.tencent.com/developer/article/2766229)
- [CreditDaddy（同源协议实现）](https://github.com/techysy/CreditDaddy)

# agy-acc

[English](README.md)

支持系统钥匙串与 SSH 无头模式文件存储的 Google Antigravity CLI（`agy`）多账号切换工具，调用官方 `agy usage --json` 查询配额。

## 为什么用 agy-acc

| 对比项 | `agy-acc` | `agy-swap` | 手动 `/logout` + `/login` |
| --- | --- | --- | --- |
| 凭据存储 | 桌面端仅系统钥匙串；SSH/无头模式 `0600` 文件 | 默认明文 `vault.json`（`0600`），可选钥匙串 | 单槽位 |
| 配额查询 | 调用官方 `agy usage --json` | 直接请求 Google 配额接口 | `agy usage` |
| 运行依赖 | Python 3.10+ 标准库 | Go 二进制 | 无 |
| 支持平台 | Linux、macOS | Linux、macOS、Windows | 全平台 |
| 定位 | 手动切号、备注与进程检查 | TUI、自动接力切号、目录绑定 | 单账号使用 |

## 工作原理

- `agy` 在桌面会话中将活跃 OAuth token 保存在系统钥匙串（`service=gemini`、`username=antigravity`），而在 SSH 或无可用钥匙串的服务器上会切换为文件存储（`~/.gemini/antigravity-cli/antigravity-oauth-token`，`0600`）。`agy-acc` 自动对齐这一行为：
  - **钥匙串模式**（Linux 桌面 `secret-tool`、macOS `security`）：将账号快照保存在 `service=agy-accounts`，全程走 `stdin`/`stdout`，不向磁盘写明文 token。
  - **文件模式**（SSH/无头 Linux、`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` 或钥匙串未解锁）：管理 `~/.gemini/antigravity-cli/antigravity-oauth-token`（及已存在的 `jetski-standalone-oauth-token`），并将备份快照保存在 `${XDG_STATE_HOME:-~/.local/state}/agy-acc/tokens/`（目录 `0700`、文件 `0600`）。
  - 可随时通过 `--backend auto|keyring|file` 或环境变量 `AGY_ACC_BACKEND` 覆盖自动选择。
- 从已保存账号切出前，会自动把刷新后的最新 token 回存到原别名槽位；当前激活登录未保存时默认拒绝覆盖，需显式传 `-f`。
- `agy-acc add` 会先保护当前账号，再仅清理本地激活槽位（不执行会吊销授权的 `/logout`），随后拉起 `agy` 完成新账号登录；若未完成登录直接退出，会自动恢复原账号。
- 备注与配额缓存等非敏感信息保存在 `${XDG_STATE_HOME:-~/.local/state}/agy-acc/meta.json`（权限 `0600`）。

**注意事项：**

- 已运行的 `agy` 或 `agy acp` 进程会在内存中缓存旧凭据，并在约 1 小时刷新 token 时回写钥匙串。切号后建议重启旧进程，或加 `--kill-old`（会自动跳过当前命令行所在的祖先进程）。
- Antigravity 桌面客户端共用同一个 `gemini`/`antigravity` 钥匙串条目，切换 CLI 账号前建议先关闭桌面端。
- 本工具仅在本地切换账号凭据；账号本身的地区资格、身份复验（`VERIFY`）与套餐限额仍受 Google 服务端规则约束。

## 环境要求

- Python 3.10+
- `PATH` 中已安装 `agy`（Antigravity CLI）
- Linux 桌面环境：`secret-tool`（`libsecret`）且桌面钥匙串已解锁；SSH / 无头服务器无需额外依赖
- macOS：系统自带 `/usr/bin/security`

## 安装

### Git 克隆 + 软链接

```bash
git clone https://github.com/ZreXoc/agy-acc.git
cd agy-acc
./install.sh
```

可选参数：`--copy`、`--bin-dir DIR`、`--uninstall`。

### 包管理器安装

```bash
uv tool install git+https://github.com/ZreXoc/agy-acc
# 或
pipx install git+https://github.com/ZreXoc/agy-acc
```

## 快速上手

```bash
# 1. 保存当前已登录的账号
agy-acc save main --note "主力"

# 2. 不吊销当前授权，直接登录并保存第二个账号
agy-acc add work --note "备用"

# 3. 查看账号列表与缓存配额
agy-acc ls
# Active: work (bob@example.com)
# Saved:
#     main  alice@example.com  # 主力
#   * work  bob@example.com    # 备用

# 4. 轮流查询所有已保存账号的官方配额（查完自动恢复原激活账号）
agy-acc usage --all

# 5. 切回主力账号并清理非祖先旧 agy 进程
agy-acc use main --kill-old
```

## 命令一览

| 命令 | 说明 |
| --- | --- |
| `agy-acc [--backend auto\|keyring\|file] <cmd>` | 手动指定凭据后端（也支持环境变量 `AGY_ACC_BACKEND`） |
| `agy-acc [ls \| status] [--json]` | 查看当前登录、已保存账号、缓存配额与备注 |
| `agy-acc save <alias> [-f] [--note TEXT]` | 将当前登录凭据保存为 `<alias>` |
| `agy-acc add [alias] [-f] [--note TEXT]` | 保护当前账号，拉起 `agy` 登录新号并保存 |
| `agy-acc use <alias> [-f] [--kill-old]` | 切换到已保存账号（自动回存原号刷新后的 token） |
| `agy-acc clear [-f] [--kill-old]` | 仅清空本地激活槽位，不吊销 OAuth 授权 |
| `agy-acc rename <old> <new> [-f]` | 重命名别名并同步迁移备注与配额缓存 |
| `agy-acc note <alias> [text \| --clear]` | 查看、设置或清空账号备注 |
| `agy-acc rm <alias>` | 删除已保存账号及本地元数据 |
| `agy-acc usage [--all] [--json]` | 调用官方 `agy usage --json` 查询配额并更新缓存 |
| `agy-acc procs [--kill] [--kind agy\|cli\|acp\|all]` | 查看或向非祖先 `agy`/`antigravity` 进程发送 `SIGTERM` |
| `agy-acc doctor` | 检查钥匙串后端、`agy` CLI、元数据权限与运行中进程 |

## 许可证

[MIT](LICENSE)

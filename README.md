<p align="center">
  <img src="docs/banner.svg" alt="srv2nas-clone — PullVault" width="100%">
</p>

<h1 align="center">srv2nas-clone</h1>

<p align="center">
  <strong>NAS-native, pull-based backups for game servers and websites.</strong><br>
  <sub>NAS 主动拉取服务器数据。服务器不需要开放备份端口，也无法反向触达 NAS。</sub>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-1b7a65.svg"></a>
  <a href="https://www.python.org/"><img alt="Python 3.12" src="https://img.shields.io/badge/python-3.12-3776AB?logo=python&logoColor=white"></a>
  <a href="https://www.docker.com/"><img alt="Docker" src="https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white"></a>
  <a href="https://www.openssh.com/"><img alt="OpenSSH 10.6" src="https://img.shields.io/badge/ssh-OpenSSH%2010.6-2b6f63"></a>
  <a href=".github/workflows/ci.yml"><img alt="CI" src="https://github.com/TTStick/srv2nas-clone/actions/workflows/ci.yml/badge.svg"></a>
</p>

<p align="center">
  <a href="#-为什么是拉取">为什么是拉取</a> ·
  <a href="#-截图">截图</a> ·
  <a href="#-快速开始">快速开始</a> ·
  <a href="#-安全模型">安全模型</a> ·
  <a href="#-开发与测试">开发与测试</a>
</p>

---

**srv2nas-clone**（界面名 **PullVault**）是一个运行在 NAS Docker 上的自托管备份管理器。它通过固定指纹的 SSH + rsync，从游戏服务器、网站服务器主动 **拉取** 文件和数据库导出，保存为带硬链接增量的时间点快照。

> 所有截图使用 `example.com` 演示数据；仓库不包含任何真实服务器地址、私钥或密码。

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="PullVault 控制台概览" width="100%">
</p>

## ✨ 功能一览

| 能力 | 说明 |
| --- | --- |
| **只拉不推** | NAS 发起 SSH/rsync；服务器没有 NAS 地址、凭据或反向通道 |
| **多服务器 / 多任务** | 每台服务器独立密钥、主机指纹、多个远程目录 |
| **SSH 主机指纹固定** | 首次扫描后人工核对，之后严格校验 `known_hosts` |
| **容器内密钥管理** | 私钥只在 `/data/keys`；不读取宿主 `~/.ssh`，不使用宿主 SSH Agent |
| **密钥 / 密码认证** | 自动生成 Ed25519，或导入无口令私钥 / 加密保存密码 |
| **快照与硬链接** | 每个时间点保留完整目录视图，相同文件跨快照硬链接，省空间 |
| **排除 / 限速 / 压缩** | 跳过缓存日志、限制带宽、可选 rsync `-z` |
| **定时 / 单次 / 补跑** | 每日/每周、单次预约、错过定时后 24 小时内补跑 |
| **Webhook 告警** | 失败、恢复、可选每次成功；地址加密保存，不跟随重定向 |
| **快照浏览与恢复** | 浏览目录树、下载单个文件、删除快照；只读安全边界 |
| **维护与审计** | 修改密码、清理旧日志/临时目录、安全事件写容器日志 |

## 🧭 为什么是拉取

传统备份经常在服务器上放脚本，把数据“推到” NAS。这要求 NAS 暴露接收端，或者把 NAS 凭据放到服务器上。一旦服务器失守，攻击者可能沿着备份通道摸到 NAS。

srv2nas-clone 反过来：

```mermaid
flowchart LR
    subgraph VPS["被备份服务器"]
        G[游戏数据 / 网站]
        DB[(数据库导出)]
    end

    subgraph NAS["NAS · Docker"]
        C["PullVault<br/>调度器 + 控制台"]
        S[(快照<br/>/backups)]
        K[(私钥 / known_hosts<br/>/data)]
        U[浏览器]
    end

    U -->|管理| C
    C -->|固定主机指纹<br/>SSH 出站| G
    C -->|固定主机指纹<br/>SSH 出站| DB
    C -->|rsync 拉取<br/>硬链接快照| S
    C -->|仅容器内读取| K

    G -.->|没有反向通道| C
    DB -.->|没有 NAS 凭据| C
```

- 服务器侧不需要 Agent，不需要开放备份端口。
- 不需要把 NAS 的 SSH 密钥或控制台密码放在服务器上。
- 服务器被入侵时，最多只能影响它自己能读到的数据；它没有进入 NAS 的路径。

## 📸 截图

<p align="center">
  <img src="docs/screenshots/job-detail.png" alt="任务详情：计划、传输选项、排除规则" width="100%">
</p>

| 快照列表 | 快照文件浏览 |
| --- | --- |
| <img src="docs/screenshots/snapshots.png" alt="快照列表"> | <img src="docs/screenshots/snapshot-browser.png" alt="快照文件浏览"> |

<p align="center">
  <img src="docs/screenshots/settings.png" alt="设置：密码、Webhook、维护" width="100%">
</p>

## 🚀 快速开始

### 环境要求

- NAS / Linux 主机，支持 Docker + Docker Compose v2
- x86_64 或 arm64
- 服务器侧有 `rsync >= 3.0` 和 SSH
- NAS 备份卷剩余空间充足

### 1. 准备

```bash
git clone https://github.com/TTStick/srv2nas-clone.git
cd srv2nas-clone

cp .env.example .env
```

编辑 `.env`：

```dotenv
PUID=1000
PGID=1000
BIND_ADDR=192.168.1.20
APP_PORT=8787
APP_TIMEZONE=Asia/Shanghai
COOKIE_SECURE=0
```

`PUID/PGID` 会在镜像构建时写入容器用户。修改后必须重建：

```bash
mkdir -p data backups
sudo chown -R 1000:1000 data backups   # 改成你的 PUID:PGID

docker compose build --no-cache
docker compose up -d
```

> 默认只监听 `127.0.0.1`。NAS 上请显式设置 `BIND_ADDR` 为 NAS 内网 IP；不要直接暴露到公网。

### 2. 初始化管理员

```bash
docker compose logs app | grep 安装码
```

打开 `http://NAS_IP:8787`，输入安装码，创建管理员。安装码只用于阻止局域网内其他人抢先初始化。

### 3. 添加服务器

1. 服务器 → 添加服务器。
2. 填写 SSH 地址、端口、用户名。
3. 推荐选择 **SSH 密钥**：保存时自动生成 Ed25519 密钥。
4. 复制页面上的公钥，追加到服务器目标用户：
   ```bash
   mkdir -p ~/.ssh && chmod 700 ~/.ssh
   echo '<页面上的公钥>' >> ~/.ssh/authorized_keys
   chmod 600 ~/.ssh/authorized_keys
   ```
5. 扫描主机指纹，并在服务器上核对：
   ```bash
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```
6. 指纹一致后信任，再测试连接。

> 强烈建议创建专用只读备份账号，而不是直接使用 root。

### 4. 创建备份任务

配置：

- 远程路径：每行一个绝对路径
- NAS 本地目录：必须是唯一相对路径
- 排除规则：例如 `cache/`、`*.log`
- 限速：KB/s，0 表示不限速
- 远程预处理命令：例如 `mysqldump --single-transaction ...`
- 每日/每周时间、保留份数、错过补跑

任务完成后可在任务详情点击 **快照**，浏览或下载恢复所需文件。

## 🔐 安全模型

### 连接方向

```
服务器  ←── SSH / rsync 出站 ──  NAS PullVault  ──→  本地备份卷
   ↑                                                   │
   └──────── 没有反向通道 / 没有 NAS 凭据 ─────────────┘
```

### 已实现

- **主机指纹固定**：`StrictHostKeyChecking=yes`，不自动信任首次连接。
- **不读宿主 SSH**：`-F /dev/null`、`IdentityAgent=none`，清除 `SSH_AUTH_SOCK` / `SSH_AGENT_PID` / `SSH_ASKPASS`。
- **私钥容器化**：只允许 `/data/keys` 内的普通文件；路径越界、符号链接会被拒绝。
- **输入边界**：主机名、SSH 用户名、任务名、远程路径、本地目录、快照路径都做严格校验。
- **只读拉取**：rsync `--safe-links`、无 `--delete`、不执行/解压拉取内容。
- **最小权限落盘**：目录 700、文件 600，不保留远端 owner/group/特殊位。
- **容器硬化**：非 root、只读根文件系统、`cap_drop: ALL`、`no-new-privileges`、无 Docker socket。
- **控制台安全**：登录、scrypt 密码哈希、CSRF、CSP、登录限速、开放重定向防护、HSTS（HTTPS 时）。
- **通知安全**：Webhook URL 加密保存、不回显、拒绝 3xx 重定向。
- **审计**：登录、改密、密钥、主机指纹、任务/服务器/快照删除、通知与维护设置写入容器日志。
- **基础镜像**：Alpine 3.25 + OpenSSH 10.6；构建时移除运行时 `pip`，减少攻击面。

### 发布时验证

在 **1.2.0** 构建上执行过：

- `20` 个单元测试通过
- Alpine 内真实密码 SSH + rsync + 排除 + 限速 + 压缩 + 预处理命令端到端通过
- 路径穿越、符号链接逃逸、响应头注入、开放重定向、登录限速、Webhook 重定向拒绝等安全回归
- `pip-audit`：无已知漏洞
- Trivy 镜像扫描：**HIGH / CRITICAL / MEDIUM = 0**
- Bandit：无中高危

> 安全是持续过程。部署前请重新运行依赖/镜像扫描。

### 你需要自己补的

1. **HTTPS**：控制台没有内置 TLS。公网访问必须放在 HTTPS 反向代理后，并设置 `COOKIE_SECURE=1`。
2. **磁盘加密**：私钥以 600 权限存放，但未做额外应用层加密；请加密 NAS 数据卷/共享。
3. **专用账号**：服务器上使用只读备份账号，不要长期用 root。
4. **恢复演练**：定期从快照下载/复制文件，验证可恢复性。
5. **告警与监控**：配置 Webhook；被入侵的服务器仍可能用超大文件占满备份盘。

## 🗂️ 快照与恢复

快照结构：

```text
/backups/<job-local-subdir>/
  20261210-103000/
    game/
      config.yml
      saves/world.dat
    sql/game.sql
  20261209-103000/
    ...
```

- 相同文件与上一份快照硬链接，空间不会按份数线性增长。
- 网页可浏览快照目录树并下载单个文件。
- 可直接在 NAS 文件管理器复制快照目录。
- 删除快照不会影响其他快照中硬链接的文件。
- 不提供远程写回服务器；恢复由你在 NAS/服务器侧手工完成，保持只读安全边界。

## 🔔 Webhook 通知

设置页支持：

- 备份失败
- 从失败恢复为成功
- 每次成功（可选）
- 发送测试通知

示例 payload：

```json
{
  "event": "backup_failed",
  "title": "备份失败：游戏服每日备份",
  "message": "任务：游戏服每日备份\n触发：定时\n状态：失败\n...",
  "run_id": 42,
  "status": "failed",
  "trigger": "schedule",
  "error": "rsync exit code 23",
  "console_url": "http://nas.local:8787/runs/42"
}
```

可接 ntfy、自建 Webhook、自动化平台等。通知失败只写运行日志，不影响备份结果。

## 🐳 无 Docker Hub 的离线部署

如果 NAS 无法访问 Docker Hub：

```bash
# 在有网络的工作机交叉构建目标架构镜像
docker buildx build --platform linux/amd64 \
  --build-arg APP_UID=1000 --build-arg APP_GID=1000 \
  -t pullvault:nas-amd64 --load .

docker save pullvault:nas-amd64 | gzip -9 > pullvault-nas-amd64.tar.gz
```

把源码和镜像传到 NAS：

```bash
scp pullvault-nas-amd64.tar.gz user@nas:/tmp/
docker load -i /tmp/pullvault-nas-amd64.tar.gz
```

在 NAS 的 `.env` 中设置：

```dotenv
PULLVAULT_IMAGE=pullvault:nas-amd64
```

然后只启动，不重建：

```bash
docker compose up -d
```

## 🛠️ 开发与测试

```bash
python3.12 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

DATA_DIR=$(mktemp -d) BACKUP_ROOT=$(mktemp -d) \
  python -m unittest discover -s tests -v

docker compose up -d --build
docker compose logs -f app
```

项目结构：

```text
app.py                 Web 控制台、认证、表单
ssh_ops.py             主机指纹、SSH wrapper、rsync
backup_engine.py       快照、硬链接、保留策略、运行日志
scheduler.py           定时、预约、错过补跑
snapshots.py           快照浏览/下载安全边界
notifications.py       Webhook 通知
maintenance.py         日志/失败临时目录清理
security.py            密码哈希、Fernet、密钥
templates/             中文界面
static/                本地 CSS/JS（无 CDN）
docs/                  Banner、截图
tests/                 20 个单元测试
```

## ⚠️ 当前限制

- 不支持自定义 Cron；提供每日/每周 + 单次预约，补跑窗口固定 24 小时。
- 保留策略是最近 N 份，没有日/周/月 GFS 分层。
- 没有自动重试、自动完整性校验或自动恢复演练。
- 通知是通用 JSON Webhook，没有内置 SMTP 邮件模板。
- 恢复只读，不提供远程写回。
- 数据库一致性依赖任务中的 `mysqldump` / `pg_dump` 预处理命令。
- 单管理员，无 2FA；公网访问需自备 HTTPS。
- 一次一个任务实例，同一任务不会并发执行。

## 🤝 贡献

欢迎 Issue / Pull Request。提交前请确保：

- `python -m unittest discover -s tests -v` 通过
- 不包含真实服务器地址、凭据、私钥或备份内容
- 涉及安全边界的改动附测试

## 📄 License

[MIT](LICENSE) © 2026 TTStick

---

<p align="center">
  <sub>Built for NAS owners who prefer their backups to flow in one direction: in.</sub>
</p>

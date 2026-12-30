# ss2022-mac — Native macOS Shadowsocks 2022 Client in C

[English](README.md) | 简体中文

纯 C11 编写的原生 macOS Shadowsocks 2022（**SIP022** + **SIP023**）客户端，编译为独立的 macOS 二进制文件（兼容 Apple Silicon `/opt/homebrew` 与 Intel `/usr/local`），不依赖任何非系统 `.dylib` 动态库。

## 核心特性

- **完整支持 Shadowsocks 2022（SIP022 & SIP023）**
  - `2022-blake3-aes-128-gcm`（16 字节 PSK）
  - `2022-blake3-aes-256-gcm`（32 字节 PSK）
  - `2022-blake3-chacha20-poly1305`（32 字节 PSK，UDP 使用 XChaCha20-Poly1305 24 字节 Nonce）
  - **SIP023 多用户可扩展身份头**（冒号分隔 `iPSK:uPSK`）
  - 完整 **TCP** 流转发与会话级 **UDP** 转发（`±30s` 时间戳校验 + 2048 包滑动窗口防重放）
- **IPv4 / IPv6 双栈**
  - 远程服务器支持 IPv4 字面量、IPv6 字面量（`2001:db8::1` 或 `[2001:db8::1]:8388`）和双栈域名（非阻塞异步 DNS 工作线程池 + 60 秒内存缓存 + Happy-Eyeballs 回退）。
  - 本地同时监听 `127.0.0.1` 与 `[::1]`：
    - **混合端口（默认 `7890`）**：自动识别 `SOCKS5`、`HTTP`（支持 HTTP/1.1 Keep-Alive 多主机复用及 RFC 9112 请求走私防护）、`HTTPS CONNECT` 以及 `/proxy.pac`。
    - **独立 SOCKS5 端口（默认 `1080`）**：支持 `SOCKS5 CONNECT` 与 `UDP ASSOCIATE`（含对端 IP 校验）。
- **macOS 双代理模式 + 休眠唤醒自愈**
  - **系统代理模式（`--system-proxy` / `--pac`，无需 `sudo`）**：自动配置活跃网络服务的 HTTP/HTTPS/SOCKS5 或 PAC，同步注入 `launchctl` GUI 环境变量，退出时自动还原。
  - **透明 TUN + Fake-IP 模式（`--tun`，需 `sudo`）**：创建内核 `utunN` 虚拟网卡（`198.18.0.1/15`，MTU `1380`）与内嵌 Fake-IP DNS（`198.18.0.1:53`），在用户态通过 O(1) 流表与 FakeDNS 哈希表完成 IPv4 TCP/UDP 转发与 `DIRECT` 域名真实 IP 反查；出站直连与直连 DNS 均通过 `IP_BOUND_IF` / `IPV6_BOUND_IF` 绑定物理网卡，避免 DNS 回环；内置 macOS 合盖休眠唤醒多阶段路由/DNS/连接自愈。
- **安全、稳定性与性能加固**
  - 单缓冲区 16 MiB 上限与峰值回缩、AEAD Nonce / UDP `packet_id` 耗尽熔断、`sodium_memzero` 密钥清零、配置/备份/控制 socket 严格 `0600` 权限、代理下行零拷贝直读及路由规则预编译。

## v1.2.0 更新与优化

与服务端 `ss2022-server v1.2.0` 版本对齐，本版本重点完成安全与文件操作加固、macOS 空闲零轮询节能优化及生命周期/构建体验打磨：

- **安全与文件操作加固**：
  - **线程安全日志与防符号链接（`src/common/log.c`）**：日志级别改为 `_Atomic int`，文件写入与开关由 `pthread_mutex_t` 互斥保护（适配后台异步 DNS 线程池）；日志文件通过 `open(..., O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0640)` + `fchmod()` 打开，避免 `sudo --tun` 下跟随符号链接或生成过宽权限日志。
  - **PID 文件安全写入（`src/cli/control.c`）**：写入 `ss2022.pid` 时由裸 `fopen()` 改为 `open(..., O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600)` + `fdopen()`。
  - **配置校验与 URI 敏感内存清零（`src/config/config.c`）**：`ss_config_load_file()` 以 `O_CLOEXEC` 打开配置并通过 `fstat()` 校验常规文件（`S_ISREG`），检测到组/其他用户可读权限（`0077`）时主动告警提醒 `chmod 600`，再由 `json_object_from_fd()` 解析；`ss_config_parse_uri()` 在所有返回路径统一使用 `sodium_memzero()` 清理 `body`、`userinfo` 及 Base64 解码栈缓冲。
  - **栈溢出保护（`Makefile`）**：全局编译选项启用 `-fstack-protector-strong`。
- **事件循环与资源清理**：
  - **消除 `kqueue` 每秒空轮询（`src/event/loop.c`）**：运行状态位升级为 `_Atomic bool`，注册 `EVFILT_USER` 用户唤醒事件并在 `ss_loop_stop()` 触发 `NOTE_TRIGGER`，移除原先固定 1 秒的 `kevent()` 超时轮询，兼顾即时退出响应与 macOS 笔记本续航。
  - **释放线程本地 OpenSSL 上下文（`src/crypto/crypto_2022.c`、`src/cli/main.c`）**：新增 `ss_crypto_thread_cleanup()`，在守护进程退出及 `connect test` 结束前统一释放 4 个线程局部 `EVP_CIPHER_CTX`。
- **构建与状态体验**：
  - **支持 `DESTDIR` 分阶段安装（`Makefile`）**：安装目标更新为 `$(DESTDIR)$(PREFIX)/bin/ss2022`，同时保持默认 `PREFIX ?= $(HOME)/.local` 不变。
  - **状态输出显示版本号（`src/cli/control.c`）**：`ss2022 status` 首行同步展示当前运行版本（`RUNNING (v1.2.0, pid=..., uptime=...)`），便于日常核对。

## 编译、测试与安装

```bash
# 编译（自动探测 Homebrew 前缀及 OpenSSL 4 / 3、libsodium、json-c）
make clean && make all

# 运行单元测试 + 3 组端到端回环测试（IPv4/IPv6、全部 3 种加密套件、SIP023、UDP）
make test

# 安装到 ~/.local/bin/ss2022（可通过 PREFIX=/custom/path 覆盖）
make install
```

编译产物位于 `./bin/ss2022`（以及单元测试 `./bin/test_crypto_protocol`）。`make install` 默认安装到 `~/.local/bin/ss2022`（请确保 `~/.local/bin` 已在 `PATH` 中）。

## 快速上手

### 1. 准备配置文件

```bash
# 生成随机 Base64 PSK（搭建服务端时可选）
./bin/ss2022 keygen 2022-blake3-aes-256-gcm

# 导入 ss:// 节点链接（支持 IPv4、[IPv6]、域名及 SIP023 iPSK:uPSK）
./bin/ss2022 import 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@<SERVER_IP_OR_HOST>:8388#MyNode' -c config.json

# 或直接复制示例配置修改
cp configs/config.example.json config.json
```

### 2. 常用启动方式

**方式 A：无 `sudo` 系统代理（适合浏览器、终端与 Antigravity）**

```bash
# 后台启动，开启系统代理并按 rules 规则分流
./bin/ss2022 start -c config.json --system-proxy --mode rule

# 验证 Google / Gemini / Antigravity / YouTube / X 连通性
./bin/ss2022 test

# 带代理环境变量启动或重启 Antigravity
./bin/ss2022 launch Antigravity --restart --system-proxy

# 停止并自动恢复 macOS 原始代理设置
./bin/ss2022 stop
```

**方式 B：`sudo` 透明 TUN + 系统代理（推荐，支持 `Gemini.app` 等所有原生应用）**

`Gemini.app`（`SwiftUI` + `grpc-swift`/`SwiftNIO`）底层忽略环境变量和系统代理，且受 Hardened Runtime 限制，必须使用 `--tun` 接管（详见 [docs/gemini-macos-tun-proxy.md](docs/gemini-macos-tun-proxy.md)）。

```bash
# 1. 如已有非 root 实例运行，先停止以释放 7890 / 1080 端口
./bin/ss2022 stop

# 2. 启动 TUN + 系统代理 + 规则分流
#    注：sudo 下会自动解析原用户（SUDO_USER）家目录的 ~/.ss2022 并将 control.sock
#    自动 chown 给 SUDO_UID，日常执行 status / mode / node / stop 均无需再加 sudo
sudo ./bin/ss2022 start -c config.json --system-proxy --mode rule --tun

# 3. 查看状态与测试（无需 sudo）
./bin/ss2022 status
./bin/ss2022 test

# 4. 停止并自动恢复 macOS 路由表、DNS 与系统代理
./bin/ss2022 stop
```

## 核心参数详解

### `--mode` 分流模式对比

| 模式 | 说明 | 适用场景 |
| :--- | :--- | :--- |
| `global` | **全局代理**。除回环/局域网地址及代理服务器自身外，所有流量全部走远程节点。 | 临时全走代理、不关心国内直连速度。 |
| `rule` | **本地规则分流（推荐）**。所有流量先进入 `ss2022`（通过系统代理或 `--tun`），由 `ss2022` 按配置中的 `rules` 顺序决定 `PROXY`、`DIRECT` 或 `REJECT`。 | 日常主力模式；同时兼容浏览器、CLI 与 `--tun` 接管的全部应用。 |
| `pac` | **PAC 自动代理**。客户端（浏览器/系统网络栈）拉取 `http://127.0.0.1:<mixed_port>/proxy.pac` 自行判断直连或代理；同时 `--system-proxy` 会切换为 macOS PAC 模式，进入本地端口的连接也按 `rules` 兜底。 | 仅使用浏览器且希望直连流量完全绕过本地代理端口。 |
| `direct` | **全部直连**。保持守护进程运行，但所有连接直接走本地物理网络，不经过远程节点。 | 临时关闭代理又不想退出进程。 |

### `--system-proxy`、`--pac` 与 `--tun` 的区别与组合

- `--system-proxy`：自动启用 macOS 各活跃网络服务的 HTTP/HTTPS（`mixed_port`）和 SOCKS5（`socks_port`）系统代理，并通过 `launchctl setenv` 注入 `HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`grpc_proxy` 等环境变量。
- `--pac`：启用 macOS 系统代理的 **PAC 自动配置模式**（自动指向 `http://127.0.0.1:<mixed_port>/proxy.pac`，隐含启用系统代理）。
- `--tun`：创建内核 `utunN` 虚拟网卡并将系统 DNS 设为 `198.18.0.1`，在 IP 层透明接管 TCP/UDP 与 DNS 流量。需要 `sudo` 权限。
- **推荐组合**：`--system-proxy --mode rule --tun` 可同时覆盖浏览器（直走本地端口，延迟更低）与不遵循系统代理的原生应用/终端工具（自动走 `utun`）。

### 完整命令行选项（适用于 `run` / `start` / `launch` / `connect test`）

| 参数 | 短参数 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `--config <path>` | `-c` | `./config.json` 或 `~/.ss2022/config.json` | 指定 JSON 配置文件路径 |
| `--server <host>` | `-s` | 无 | 直接指定远程服务器（IPv4、IPv6 或域名），可不依赖配置文件 |
| `--server-port <port>` | `-p` | 无 | 直接指定远程服务器端口 |
| `--method <cipher>` | `-m` | `2022-blake3-aes-256-gcm` | 指定加密套件（见下方列表） |
| `--password <b64_psk>` | `-k` | 无 | 指定 Base64 PSK（SIP023 多用户用 `iPSK:uPSK`） |
| `--uri <ss://...>` | `-u` | 无 | 直接使用 `ss://` URI 启动，无需配置文件 |
| `--mixed-port <port>` | `-l` | `7890` | 本地混合端口（SOCKS5 + HTTP + HTTPS + `/proxy.pac`） |
| `--socks-port <port>` | `-S` | `1080` | 本地独立 SOCKS5 端口（TCP + UDP ASSOCIATE，`0` 表示关闭） |
| `--mode <mode>` | 无 | 配置文件值或 `global` | 初始分流模式：`global` \| `rule` \| `pac` \| `direct` |
| `--system-proxy` | 无 | 关闭 | 自动开启 macOS 系统代理并注入 `launchctl` 环境变量 |
| `--pac` | 无 | 关闭 | 开启 macOS 系统代理 PAC 模式 |
| `--tun` | 无 | 关闭 | 开启 macOS `utun` 透明代理与 Fake-IP DNS（需 `sudo`） |
| `--allow-lan` | 无 | 关闭 | 监听 `0.0.0.0` / `::` 以允许局域网设备连接（默认仅 `127.0.0.1` / `::1`） |
| `--state-dir <dir>` | 无 | `~/.ss2022` | 状态目录（存放 `control.sock`、`ss2022.log` 与代理备份） |
| `--restart` | `-r` | 关闭 | 仅 `launch` 使用：先精准关闭目标 `.app/Contents/` 下进程再重启 |
| `--new` | 无 | 关闭 | 仅 `launch` 使用：以 `open -n` 打开新的应用实例 |
| `--all` | 无 | 关闭 | 仅 `connect test` 使用：依次测试配置文件中全部远程节点 |
| `--verbose` | `-v` | 关闭 | 开启 `DEBUG` 级详细日志 |
| `--version` | `-V` | 关闭 | 显示当前版本号 |
| `--help` | `-h` | 关闭 | 显示命令行帮助 |

支持的加密套件（`--method`）：
- `2022-blake3-aes-128-gcm`
- `2022-blake3-aes-256-gcm`
- `2022-blake3-chacha20-poly1305`

## 子命令详细说明

### `run` — 前台运行（便于调试观察实时日志）

```bash
# 前台运行，日志直接打印到终端，按 Ctrl+C 自动恢复系统代理/DNS/路由
./bin/ss2022 run -c config.json --system-proxy --mode rule

# 开启 TUN + 详细 DEBUG 日志排查连接与路由问题
sudo ./bin/ss2022 run -c config.json --system-proxy --mode rule --tun -v

# 不使用配置文件，直接通过命令行参数或 ss:// URI 临时运行
./bin/ss2022 run -s 203.0.113.10 -p 8388 -m 2022-blake3-aes-256-gcm -k '<BASE64_PSK>' --system-proxy
./bin/ss2022 run -u 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@203.0.113.10:8388#Temp' --system-proxy
```

### `start` / `stop` / `status` — 后台守护进程管理

```bash
# 后台启动守护进程（日志写入 ~/.ss2022/ss2022.log）
sudo ./bin/ss2022 start -c config.json --system-proxy --mode rule --tun

# 查看当前运行状态（PID、活跃节点、端口、模式、utun 接口、活跃隧道与流量）
./bin/ss2022 status

# 停止守护进程并自动恢复 macOS 代理、DNS 与路由表
# 若守护进程异常退出导致系统代理残留，直接执行 stop 也会自动从备份还原
./bin/ss2022 stop
```

### `node` — 查看与热切换节点

配置文件中通过顶层节点 + `servers` 数组可配置最多 32 个节点，运行中可随时无感切换（TUN 模式下会自动刷新新节点的物理网卡绕行路由）：

```bash
# 列出所有已配置节点（带 * 号为当前活跃节点）
./bin/ss2022 node list

# 按索引号切换（索引从 0 开始）
./bin/ss2022 node use 1

# 按节点名称切换
./bin/ss2022 node use backup-ss2022-ipv6
```

### `mode` / `proxy` / `tun` — 运行时热控制

无需重启守护进程，通过控制 socket 实时生效：

```bash
# 热切换分流模式
./bin/ss2022 mode rule
./bin/ss2022 mode pac
./bin/ss2022 mode global
./bin/ss2022 mode direct

# 热开关 macOS 系统代理（守护进程未运行时 proxy off 也可单独清理残留代理）
./bin/ss2022 proxy on
./bin/ss2022 proxy pac
./bin/ss2022 proxy off

# 热开关 TUN 透明代理（前提是守护进程以 sudo 启动）
./bin/ss2022 tun on
./bin/ss2022 tun off
```

### `launch` — 带代理环境启动或重启 macOS 应用

```bash
# 启动指定 .app 并注入 grpc_proxy / HTTP_PROXY / HTTPS_PROXY / ALL_PROXY 及 Chromium 代理参数
./bin/ss2022 launch Antigravity
./bin/ss2022 launch Gemini

# 先精准结束该 .app/Contents/ 下已有进程再重启，确保新环境变量立即生效
./bin/ss2022 launch Antigravity -r --system-proxy
./bin/ss2022 launch Gemini --restart

# 打开新的应用实例
./bin/ss2022 launch Antigravity --new
```

### `import` / `keygen` / `test` / `connect test` / `service` — 工具与自启动管理

```bash
# 导入 ss:// 节点并写入配置文件（默认 ./config.json）
./bin/ss2022 import 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@[2001:db8::1]:8388#IPv6Node' -c config.json

# 生成随机 Base64 PSK（默认 2022-blake3-aes-256-gcm）
./bin/ss2022 keygen
./bin/ss2022 keygen 2022-blake3-aes-128-gcm
./bin/ss2022 keygen 2022-blake3-chacha20-poly1305

# 代理连通性测试（默认检测 Google、Gemini、Antigravity、YouTube、X；也可传入自定义 URL）
./bin/ss2022 test
./bin/ss2022 test https://api.github.com

# 直连测试远程 Shadowsocks 2022 服务器（无需启动守护进程，依次检测 DNS 解析、TCP 建连、SS-2022 TCP 握手与 UDP 探测）
./bin/ss2022 connect test -c config.json
./bin/ss2022 connect test --all -c config.json
./bin/ss2022 connect test 1 -c config.json
./bin/ss2022 connect test -u 'ss://2022-blake3-aes-256-gcm:<BASE64_PSK>@<SERVER>:8388#Node'

# 安装 / 卸载 macOS 登录自启动 LaunchAgent（~/Library/LaunchAgents/com.carbon.ss2022.plist）
./bin/ss2022 service install -c config.json --system-proxy
./bin/ss2022 service uninstall
```

## 配置文件说明（`config.json`）

完整示例见 [configs/config.example.json](configs/config.example.json)：

```json
{
  "name": "primary-ss2022-ipv4",
  "server": "203.0.113.10",
  "server_port": 8388,
  "method": "2022-blake3-aes-256-gcm",
  "password": "<BASE64_PSK>",
  "local_address": "127.0.0.1",
  "mixed_port": 7890,
  "socks_port": 1080,
  "allow_lan": false,
  "enable_ipv6_inbound": true,
  "mode": "rule",
  "system_proxy": false,
  "tun": false,
  "dns_remote": "8.8.8.8:53",
  "dns_direct": "223.5.5.5:53",
  "servers": [
    {
      "name": "backup-ss2022-ipv6",
      "server": "2001:db8::8388",
      "server_port": 8388,
      "method": "2022-blake3-chacha20-poly1305",
      "password": "<BASE64_PSK>"
    }
  ],
  "rules": [
    "DOMAIN-SUFFIX,ip138.com,DIRECT",
    "DOMAIN-SUFFIX,qq.com,DIRECT",
    "DOMAIN-SUFFIX,baidu.com,DIRECT",
    "DOMAIN-SUFFIX,163.com,DIRECT",
    "DOMAIN-SUFFIX,google.com,PROXY",
    "DOMAIN-SUFFIX,googleapis.com,PROXY",
    "DOMAIN-SUFFIX,gstatic.com,PROXY",
    "DOMAIN-SUFFIX,antigravity.google,PROXY",
    "DOMAIN-SUFFIX,cn,DIRECT",
    "IP-CIDR,192.168.0.0/16,DIRECT",
    "FINAL,PROXY"
  ]
}
```

### `rules` 规则语法

规则按从上到下顺序匹配，命中即停止；支持以下类型与动作（`PROXY` / `DIRECT` / `REJECT`）：

- `DOMAIN,<完整域名>,<动作>`：精确匹配域名（如 `DOMAIN,example.com,DIRECT`）。
- `DOMAIN-SUFFIX,<域名后缀>,<动作>`：后缀匹配域名及其所有子域名（如 `DOMAIN-SUFFIX,qq.com,DIRECT`）。
- `DOMAIN-KEYWORD,<关键词>,<动作>`：域名包含关键词即匹配（如 `DOMAIN-KEYWORD,google,PROXY`）。
- `IP-CIDR,<网段>,<动作>`：匹配 IPv4 CIDR 网段（如 `IP-CIDR,192.168.0.0/16,DIRECT`）。
- `IP-CIDR6,<IPv6网段>,<动作>`：匹配 IPv6 CIDR 网段（如 `IP-CIDR6,fc00::/7,DIRECT`）。
- `FINAL,<动作>`：兜底规则，未命中上述任何规则时生效（通常为 `FINAL,PROXY`）。

> 命令行参数（如 `--mode rule`、`--system-proxy`、`--tun`、`-l`、`-S`）优先级高于配置文件中的同名字段。

## 日志与故障排查

- **查看后台日志**：`tail -f ~/.ss2022/ss2022.log`（在 `sudo` 下也会自动解析原用户 `SUDO_USER` 的 `~/.ss2022` 目录与 `control.sock`，如需自定义仍可通过 `--state-dir` 指定）。
- **休眠唤醒后断网**：TUN 模式已内置合盖休眠检测与多阶段路由/DNS/连接自动修复，通常开盖后数秒内自动恢复；若网络环境刚切换，可通过 `./bin/ss2022 status` 或查看日志确认 `Repairing TUN network state` 是否完成。
- **异常退出后系统代理未恢复**：执行 `./bin/ss2022 stop` 或 `./bin/ss2022 proxy off` 即可根据 `~/.ss2022/macos_proxy_backup.json` 自动还原系统代理与 DNS。

## 目录结构

```text
shadowsocks-client-remake/
├── Makefile                         # 自动探测 Homebrew OpenSSL 4/3、libsodium、json-c；支持 PREFIX 与 DESTDIR
├── include/ss2022.h                 # 公共类型、版本号、缓冲区/Socket 辅助、日志与字节序工具
├── third_party/blake3/              # 内置纯 C BLAKE3 实现
├── src/
│   ├── cli/                         # CLI 子命令入口（main.c）与 Unix Domain 控制套接字 IPC（control.c）
│   ├── common/                      # 线程安全日志、带上限自动回缩缓冲区、IPv4/IPv6/SOCKS 地址编解码
│   ├── config/                      # JSON 配置读写、权限校验与 SIP002/SIP022 ss:// URI 解析
│   ├── crypto/                      # BLAKE3 KDF、OpenSSL AES-GCM/ECB、libsodium (X)ChaCha20-Poly1305、SIP023 EIH 与防重放窗口
│   ├── event/                       # 原生 macOS kqueue 事件循环（EVFILT_USER 即时唤醒 + 防 UAF 批量分发）
│   ├── inbound/                     # Mixed（HTTP/HTTPS/SOCKS5/PAC）监听与独立 SOCKS5（TCP + UDP ASSOCIATE）服务
│   ├── macos/                       # macOS 系统代理（networksetup）、launchctl 环境变量注入与应用代理启动器
│   ├── net/                         # 异步 DNS 线程池、60s 内存缓存、Happy-Eyeballs TCP/UDP 出站与 IP_BOUND_IF 网卡绑定
│   ├── protocol/                    # Shadowsocks 2022（SIP022 + SIP023）TCP 流与 UDP 会话封包层
│   ├── router/                      # 预编译分流引擎（DOMAIN/SUFFIX/KEYWORD/IP-CIDR/IP-CIDR6/FINAL）与 PAC 生成器
│   └── tun/                         # macOS utun 透明代理、用户态 IPv4 TCP/UDP 协议栈、Fake-IP DNS 与休眠唤醒自愈
├── configs/config.example.json      # 多节点 + 规则分流示例配置
├── docs/gemini-macos-tun-proxy.md   # macOS 官方 Gemini.app 与 Antigravity.app 代理机制深度分析
└── tests/                           # 加密/协议单元测试与 IPv4/IPv6 回环端到端集成测试套件
```

## 延伸文档

- [docs/gemini-macos-tun-proxy.md](docs/gemini-macos-tun-proxy.md) — macOS 官方 `Gemini.app`（`grpc-swift` / `SwiftNIO` + Hardened Runtime）为何需要 `--tun` 模式，以及与 `Antigravity.app` 的架构对比。

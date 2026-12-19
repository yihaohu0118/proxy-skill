# westlake-connect

> 本仓库同时是一份**网络连接 skill**：各台机器（笔记本、LinsLab、DILab、外部 GPU 机器）怎么访问 Hugging Face / GitHub / PyPI、怎么跨集群传大文件，见 [`SKILL.md`](SKILL.md) 和 `scripts/`（真实地址只放本地 `~/.config/proxy-skill/config.env`，模板 `config.example.env`）。

无界面的 EasyConnect（深信服 SSL VPN）客户端，用 Rust 编写，面向西湖大学 VPN（`vpn.westlake.edu.cn`），也适用于其他 EasyConnect 服务器。

它登录 VPN 后建立 L3 隧道，在本机提供 **SOCKS5** 和 **HTTP** 代理。TCP/IP 协议栈跑在用户态（smoltcp），所以：

- 不需要 root / sudo；
- 不创建虚拟网卡（TUN），不改系统路由、DNS 或网络设置；
- macOS 和 Linux 服务器都能用（Linux 上提供静态链接的 musl 单文件）。

典型用途：在没有 EasyConnect 图形客户端的机器上，通过 SOCKS5 走 VPN 访问内网 SSH 跳板机（"梯子"），做大文件传输。

## 功能

- `--login`：交互式登录。用户名、密码（不回显），服务器要求时再输入短信验证码或 TOTP 动态码；图形验证码会存成图片让你输入。
- `--socks [地址]`：SOCKS5 代理，默认 `127.0.0.1:1080`（仅 CONNECT，无认证）。
- `--http [地址]`：HTTP 代理，默认 `127.0.0.1:8080`（支持 `CONNECT` 和普通 `http://` 请求）。
- 分流：默认只有 `10.0.0.0/8` 走隧道，其余目的地址拒绝。可用 `--route` 指定 CIDR 或域名后缀，`--direct` 让其余地址从本机直连。
- 保活与重连：每 60 秒调用 `update_session.csp` 保持会话；收发流断开会自动重建（虚拟 IP 不变时已有 TCP 连接不断）；整体断开时指数退避重连；会话失效时，如有密码（配置文件里的，或本次 `--login` 输入后只留在内存里的）会自动重新登录。
- 内网域名：若 VPN 下发了内网 DNS 服务器，匹配 `--route` 域名后缀的主机名会通过隧道解析。
- `--pipe HOST:PORT`：通过本地 SOCKS5 连到目标，并把 stdin/stdout 接上去，可直接用作 ssh 的 `ProxyCommand`（不依赖 `nc` 的版本差异）。
- `--probe`：不带任何凭据检查服务器：读取登录参数，并与隧道端点做一次 TLS 握手。
- `--logout`：注销服务器会话并删除本地会话文件。

## 构建

需要 Rust 工具链（不需要 sudo）：

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
source "$HOME/.cargo/env"
```

在仓库目录里：

```sh
cargo build --release
# 产物：target/release/westlake-connect
```

### Linux x86_64 静态二进制（给服务器用）

在 macOS 上用 [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) 交叉编译：

```sh
rustup target add x86_64-unknown-linux-musl
cargo install --locked cargo-zigbuild
python3 -m pip install --user ziglang        # 或者自行安装 zig
cargo zigbuild --release --target x86_64-unknown-linux-musl
# 产物：target/x86_64-unknown-linux-musl/release/westlake-connect （静态链接，直接 scp 到服务器即可）
```

## 使用

### 一行命令：登录并启动 SOCKS5 代理

```sh
./target/release/westlake-connect --login --socks
```

按提示输入用户名、密码（以及短信/TOTP 验证码，如果服务器要求）。看到 `tunnel up; proxies are ready` 后，`127.0.0.1:1080` 就可以用了。保持这个终端开着（或放进 `tmux`/`screen`），`Ctrl-C` 退出。

也可以分两步：

```sh
./target/release/westlake-connect --login      # 只登录，会话保存到 ~/.config/westlake-connect/session.json
./target/release/westlake-connect --socks      # 用保存的会话启动代理
```

同时开 HTTP 代理：`--socks --http`；换监听地址：`--socks 127.0.0.1:1081`。

> 提示：同一账号同时在官方 EasyConnect 客户端和本程序上登录，服务器可能会踢掉其中一个会话。建议先退出官方客户端。

### 通过 SOCKS5 访问内网 SSH 跳板（梯子）

在 `~/.ssh/config` 里加一段（把尖括号里的占位符换成你的跳板地址、端口和用户名）：

```sshconfig
Host westlake-ladder
    HostName <intranet-host>
    Port <port>
    User <user>
    ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p
    ServerAliveInterval 30
```

然后 `ssh westlake-ladder`，或者 `rsync -av -e ssh 大文件 westlake-ladder:目标目录/`、`scp` 等。

如果服务器上的 `nc` 不支持 `-X 5`（例如 nmap 的 ncat），改用本程序自带的管道模式：

```sshconfig
    ProxyCommand westlake-connect --pipe %h:%p
```

（`--pipe` 默认连 `127.0.0.1:1080`，可用 `--via` 改。）

### 分流规则

```sh
# 只让 10.0.0.0/8 和 172.16.0.0/12 走隧道，其余拒绝（默认只有 10.0.0.0/8）
westlake-connect --socks --route 10.0.0.0/8 --route 172.16.0.0/12

# 某个内网域名后缀也走隧道（用 VPN 下发的内网 DNS 解析）
westlake-connect --socks --route 10.0.0.0/8 --route .example.edu.cn

# 不在规则里的目的地从本机直连，而不是拒绝
westlake-connect --socks --direct

# 全部走隧道
westlake-connect --socks --route '*'
```

### 配置文件

`~/.config/westlake-connect/config.json`（目录权限 700、文件 600；可用环境变量 `WESTLAKE_CONNECT_HOME` 换目录）。所有字段都可省略：

```json
{
  "server": "vpn.westlake.edu.cn",
  "username": "<你的用户名>",
  "routes": ["10.0.0.0/8"],
  "direct_others": false,
  "dns_servers": [],
  "tunnel_cipher": null,
  "insecure_skip_verify": false
}
```

- `password`：可选。`--login --save-password` 会把密码写进这个文件（权限 600），之后会话过期时程序能自己重新登录（若服务器每次都要短信验证码，则仍需人工输入）。不保存时，密码只在本次进程内存里。
- 会话文件 `session.json`（TWFID，权限 600）。程序不会在日志或终端里打印密码、TWFID 或隧道 token。

### 排错

```sh
westlake-connect --probe          # 不带凭据：服务器版本、隧道加密套件、证书检查、TLS 握手是否成功
westlake-connect --socks -v       # 调试日志（-vv 更详细）
westlake-connect --logout         # 注销并删除本地会话
```

## 安全说明

- 代理没有认证，默认只监听 `127.0.0.1`。监听其他地址时会打印警告：能连上这个端口的人都能使用你的 VPN。
- 登录用的 HTTPS 用 rustls + Mozilla 根证书校验服务器证书。
- 隧道使用 VPN 服务器要求的旧式 TLS（TLS 1.1 + `AES128-SHA`，见下文），同样校验证书链和主机名：隧道端点只发送叶子证书，程序用同一服务器 HTTPS 端口提供的中间证书补全证书链后再验证。`--insecure` 可以关闭校验（仅用于私有 CA 的服务器）。
- 仓库里不包含任何账号、密码或会话信息；`.gitignore` 排除了配置和会话文件。

## 协议说明（简要）

1. `GET /por/login_auth.csp?apiversion=1`：得到临时 TWFID、RSA 公钥、CSRF 随机码、隧道加密套件（`<SSLCipherSuite><EC>`）等。
2. `POST /por/login_psw.csp?anti_replay=1&encrypt=1&type=cs`：密码拼接 `_<CSRF码>` 后用 RSA PKCS#1 v1.5 加密、十六进制上传。返回 `NextAuth`/`NextService` 决定是否需要短信（`login_sms.csp` → `login_sms1.csp`）或 TOTP（`login_token.csp`）。
3. 用已认证的 TWFID 在一条 HTTPS 连接上请求 `/por/conf.csp` 和 `/por/rclist.csp`；这条 TLS 连接里服务器选择的 **session id** 的前 31 个十六进制字符 + `\0` + TWFID 组成 48 字节的隧道 token。
4. 隧道连接是 ClientHello 中 session id 为 `L3IP` 的 TLS 1.1 连接（与网页共用 443 端口，服务器靠 session id 区分）。先发"查询 IP"请求得到虚拟 IP（这条连接要一直保持），再分别建立发送流（`0x05`）和接收流（`0x06`），之后每个 TLS 记录就是一个 IP 包。
5. 本程序在虚拟 IP 上运行 smoltcp 协议栈，把 SOCKS5/HTTP 代理的连接变成隧道里的 TCP 连接。

关于旧式 TLS：西湖大学服务器（M7.6.9R1）要求隧道使用 `AES128-SHA`，其他学校的服务器常用 `RC4-SHA`。rustls 不支持这些套件和自定义 session id，OpenSSL 3 需要特殊编译才有 RC4，因此本项目自带了一个只覆盖所需部分的精简 TLS 1.0/1.1 客户端（RSA 密钥交换，`AES128-SHA` / `AES256-SHA` / `RC4-SHA`），纯 Rust 实现，便于静态编译。它已与 LibreSSL `s_server` 做过互通测试，并与西湖大学服务器完成过握手。

## 测试

```sh
cargo test
cargo clippy --all-targets
```

测试覆盖：登录请求编码与 RSA 密码加密、服务器响应解析、TLS PRF（标准测试向量）、记录层加解密、ClientHello 编码、隧道握手报文、IP 包切分、SOCKS5/HTTP 请求解析；集成测试包括 SOCKS5/HTTP → smoltcp → 模拟的内网主机，以及一个进程内的假 EasyConnect 服务器（HTTPS 登录 + 短信验证、token 推导、旧式 TLS 隧道、收发流），并验证接收流断开后自动重建、已有 TCP 连接不中断。

## 未实现 / 限制

- 不支持 TUN 模式（全局代理）、UDP、IPv6 目的地址。
- 不支持客户端证书登录、"TCP 隧道"（`TCPP`，用于不分配虚拟 IP 的服务器）。
- 短信/TOTP 流程按开源实现和网页端脚本编写，尚未在真实账号上验证；如有问题请用 `-v` 查看日志。

## 致谢与来源

EasyConnect 协议没有公开文档。本项目的协议知识来自以下开源项目的逆向工程成果（均为 AGPL-3.0 许可）；本项目没有复制其中的代码，是独立的 Rust 实现：

- [EasierConnect](https://github.com/lyc8503/EasierConnect)（lyc8503）
- [zju-connect](https://github.com/Mythologyli/zju-connect)（Mythologyli）

整体架构（用户态 smoltcp 协议栈 + 本地 SOCKS5/HTTP 代理、重连与心跳、命令行与 `~/.config` 配置）参考了 [ustc-iwan](https://github.com/yyy1mu/ustc-iwan) 的设计思路（那是另一种 VPN 协议的客户端），同样没有复制代码。

本项目与深信服、西湖大学均无关联。请遵守所在单位的网络使用规定。

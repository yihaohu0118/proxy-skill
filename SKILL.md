---
name: proxy-skill
description: How each of our machines (laptop, LinsLab login node and det containers, DILab nodes, the external GPU machine) reaches the internet (Hugging Face, GitHub, PyPI) and how to move files between clusters. Use before any download, upload, pip install, git clone or cross-cluster transfer on these machines, and when a download hangs or a host is unreachable.
---

# 网络连接 skill：各台机器怎么上外网、怎么跨集群传文件

本仓库有两部分：
- **westlake-connect**（`src/`，Rust）：无界面 EasyConnect 客户端，登录西湖大学 VPN 后在本机提供 SOCKS5 / HTTP 代理，用来进西湖内网（LinsLab 登录节点、"西湖梯子"）。用法见 `README.md`。
- **本 skill**（`SKILL.md`、`scripts/`）：每台机器怎么访问 HF / GitHub / PyPI，以及跨集群怎么传文件。

> 本仓库是公开的。所有地址、端口、内网域名、token 都只放在本地的 `config.env`（模板见 `config.example.env`，已被 `.gitignore` 忽略）。脚本只打印"已设置 / 未设置 / 通 / 不通"和速度，**不打印任何具体值**。

## 0. 先跑探测，再决定走哪条路

```bash
source scripts/load_config.sh                 # 读 ~/.config/proxy-skill/config.env 或 ./config.env
bash scripts/check_net.sh laptop              # 本机
bash scripts/check_net.sh linslab             # LinsLab 登录节点（经 ssh 别名）
bash scripts/check_net.sh dilab               # DILab 节点（经 ssh 别名，自动带公司代理）
```

输出每条路径：TCP 是否可达、huggingface.co API、HF CDN 下载速度（100 MB 区间）、GitHub、PyPI。

## 1. 速查表（2026-12-19 实测，`check_net.sh` 输出）

| 机器 | huggingface.co API | HF 大文件（100 MB 区间） | GitHub | PyPI | hf-mirror | 推荐做法 |
|---|---|---|---|---|---|---|
| 笔记本 | 直连不通；本地代理 200（约 1.2 s） | **CDN 直连 17.7 MB/s**；走本地代理只有 0.1 MB/s | 代理 200 | 代理 200 | 直连 200 | `source scripts/hf_env.sh laptop`（API 走代理，CDN 直连） |
| **DILab 节点** | 直连不通；**公司代理** 200（约 1.5 s） | 走公司代理 **3.5–8.4 MB/s**；CDN 直连不通 | 公司代理 200 | 公司代理 200 | 直连不通 | `source scripts/hf_env.sh dilab`（全部走公司代理，CDN 不能放进 NO_PROXY） |
| **LinsLab 登录节点** | 直连不通；**笔记本反向隧道** 200（约 1.3 s） | **CDN 直连 11.5 MB/s**；走隧道只有 1.3 MB/s | **直连 200** | 隧道 200 | 直连 200 | `bash scripts/linslab_tunnel.sh up` → `source scripts/hf_env.sh linslab`（API 走隧道，CDN 直连） |
| LinsLab det 容器（计算节点） | 不通（隧道只在登录节点的 loopback 上） | 不通 | — | — | — | **在登录节点下载到 NAS**，容器只读 NAS |
| 外部 GPU 机器 | 公司代理（在 shell 里 export 标准代理变量） | 同左 | 只许 clone，**不许 push** | 公司代理 | — | 产出只上传私有 HF 仓库 |

- LinsLab **连不上公司代理**（TCP 不可达）；公司代理只有 DILab 和外部 GPU 机器能用。
- 关键规律：HF 的 API（`huggingface.co`）必须走代理，但 LFS 大文件会 302 到 CDN（`cdn.hf.co` 等）。**能直连 CDN 的机器（笔记本、LinsLab）一定要把 CDN 放进 NO_PROXY**，速度差 7–100 倍；不能直连的（DILab）只能走代理。
- 单连接速度波动大（DILab 同一天测到 3.5 和 8.4 MB/s）；大下载用 `hf_fetch.py`（8 路并发）。

hf-mirror：笔记本和 LinsLab 能直连镜像站（DILab 不能），**只能用于公开仓库、不带 token**。带 token 的请求（私有仓库、gated 数据集如 WenetSpeech）**只发官方 huggingface.co**。

## 2. 标准流程

### 2.1 DILab：公司代理
```bash
source scripts/hf_env.sh dilab     # export http(s)_proxy / HTTP(S)_PROXY / no_proxy（值来自 config.env）
python -m pip install ...           # pip、git、curl、huggingface_hub 都从环境变量继承代理
python scripts/hf_fetch.py --repo Qwen/Qwen3-ASR-1.7B --out /path/models/qwen3-asr-1.7b-<rev>-<date>-v1
```
- 长时间后台任务：把 `source scripts/hf_env.sh dilab` 写进任务的 wrapper（运行时 export），**不要写进仓库里的脚本或配置**。

### 2.2 LinsLab 登录节点：笔记本反向隧道 + CDN 直连
```bash
bash scripts/linslab_tunnel.sh status   # 先看有没有已开的隧道（端口占用 = 已有隧道，直接复用）
bash scripts/linslab_tunnel.sh up       # 没有才开：ssh -N -R 127.0.0.1:$LINSLAB_TUNNEL_PORT:127.0.0.1:$LAPTOP_PROXY_PORT
scp -r scripts $LINSLAB_ALIAS:~/proxy-skill/                        # 第一次：把脚本拷到登录节点
ssh $LINSLAB_ALIAS "source ~/proxy-skill/hf_env.sh linslab && $LINSLAB_HF_PYTHON -I ~/proxy-skill/hf_fetch.py --repo ... --out ..." 
bash scripts/linslab_tunnel.sh down     # 用完关掉（只关自己开的那个 pid）
```
- `hf_env.sh linslab` 设置 `HTTPS_PROXY=http://127.0.0.1:$LINSLAB_TUNNEL_PORT`，并把 HF 的 CDN / 存储域名（`cdn.hf.co`、`xethub.hf.co`、`amazonaws.com`）放进 `NO_PROXY`：**API 走隧道，大文件直连**。
- 登录节点的系统 python 没有 huggingface_hub，用 `$LINSLAB_HF_PYTHON`（`python -I` 运行）。
- 隧道依赖笔记本在线；笔记本网络抖动会断（`Can't assign requested address`），断了重新 `up`，进行中的上传要重跑。
- 隧道把笔记本代理暴露在**共享登录节点**的 loopback 上：只在需要时开，用完关。
- 登录节点上可能有别人的代理进程（例如另一个端口上的 mihomo）：**不是自己的不要用、不要动**。

### 2.3 西湖 VPN（EasyConnect）与西湖梯子
- **西湖梯子 `$RELAY_ALIAS`**：就是 LinsLab 登录节点，从西湖网络进去。笔记本到中转约 **12.1 MB/s**，旧路径只有 5.8 MB/s。
  - 适合笔记本 ↔ LinsLab 之间的较大文件。
  - 中转能连 hf-mirror，连不上 huggingface.co。
  - 只用 key 登录（BatchMode），**不要用别人的密码登录配置**。
- **没有官方图形客户端的机器**（Linux 服务器、无界面的 Mac）**用 `westlake-connect`**：
  ```bash
  cargo zigbuild --release --target x86_64-unknown-linux-musl   # 在笔记本上交叉编译出静态单文件，scp 到服务器
  ./westlake-connect --login --socks          # 在 tmux 里由本人交互登录（密码 / 短信只由本人输入）
  # ~/.ssh/config：ProxyCommand westlake-connect --pipe %h:%p   （或 nc -X 5 -x 127.0.0.1:1080 %h %p）
  ```
  - 代理只监听 `127.0.0.1`，不要绑到别的地址：在**共享服务器**上，任何能连到这个端口的人都能用你的 VPN。
  - 共享服务器上**不要用 `--save-password`**，用完执行 `--logout`。
  - 同一账号同时登录官方客户端和 westlake-connect，可能会互相踢掉会话。
- **可能的新路径（还没实测）**：在 DILab 节点上跑 westlake-connect，就能直接 ssh 或 rsync 到 LinsLab 登录节点，checkpoint 不再需要绕笔记本或 HF。
  - 先用小文件测速，再和 2.4 的 HF 中转比较。
  - 登录要由本人在 DILab 的 tmux 里完成，agent 不代输凭证。
  - 先确认单位的网络使用规定是否允许。

### 2.4 跨集群传大文件（DILab ↔ LinsLab）
- ssh 管道接力（DILab → 笔记本 → LinsLab）只有 **0.17–0.41 MB/s**，不要用来传 checkpoint。
- 用 **HF 私有仓库中转**：DILab 经公司代理上传 → LinsLab 登录节点经隧道拿 API、直连 CDN 下载（约 10+ MB/s）。
  - 上传用 `HF_HUB_DISABLE_XET=1`（经典 LFS 分片；xet 路径在 10 GB 文件上会静默卡住）。
  - 私有空间满了会 403 "Private storage limit reached"：先清理或问人，**不要擅自改公开**。
  - 每个文件做 sha256 清单，接收端逐个核对。
- 能在原地评测就原地评测，尽量不搬 checkpoint。

### 2.5 外部 GPU 机器
- 运行前在 shell 里 export 标准代理变量（值由机器管理者提供）。
- 只 `git clone --depth 1` 后删除 `.git`；**不向 GitHub 推送**。
- 产出只上传指定的私有 HF 仓库；`HF_TOKEN` 只通过环境变量，不落盘、不进日志。

## 3. 安全规则（每条都踩过坑）
1. token、密码、私钥、代理地址、IP、内网域名**不进任何仓库、issue、PR、交接文档、日志**；token 文件 0600，放仓库外，用完从集群删除。
2. 带 token 的请求只发官方 `huggingface.co`，**绝不发镜像站**。
3. 不用别人的代理、账号、ssh 配置或 key；只停自己开的隧道（按 pid）。
4. 开隧道前先 `status`：端口已占用就复用已有隧道，不要重复开。
5. det 容器里没有网：所有下载在登录节点完成，写到带版本号的新目录并附 `manifest.json`（来源、revision、sha256、许可、日期）。
6. 登录节点上建的 venv 的 python 是指向宿主路径的符号链接：det job 要额外 bind mount 宿主的同名路径，否则容器里找不到解释器。
7. 下载前估算体积；共享盘快满时（> 95%）先停下问人。
8. VPN 账号、密码、短信码、TWFID 会话只在本人终端输入或保存在 `~/.config/westlake-connect/`（权限 600），agent 不代输、不读取、不复制。

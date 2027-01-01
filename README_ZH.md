# agentic-vps-ops

[![MIT](https://img.shields.io/badge/license-MIT-23774e)](LICENSE) ![Ubuntu](https://img.shields.io/badge/server-Ubuntu%20LTS-e95420) ![SwiftUI](https://img.shields.io/badge/monitor-SwiftUI-1363ad) ![Orca](https://img.shields.io/badge/Orca-read--only%20by%20default-6356ad)

[English](README.md) · **简体中文** · [快速开始](#快速开始) · [Orca 运维手册](docs/05-orca-agent-ops-playbook.md)

在一台 Ubuntu VPS 上运行双栈 VLESS-REALITY 网关。连接中断时，分别检查家庭网络、主备线路、代理出口和服务器。平时从 Mac 菜单栏或仅限管理员的手机状态页查看用量，无需额外开放公网管理端口。

**可以分步部署。** Xray 和客户端负责转发，采集器负责计量，手机状态页展示快照，Orca 管家按计划巡检。Mac 和机器人离线时，服务器上的 Linux 定时器仍可独立运行。

## 系统架构

```mermaid
flowchart LR
    Mac["macOS · Clash Verge Rev 与 VPSMonitor.app"] --> Policy["Mihomo · 私网放行后拒绝 UDP/443"]
    Mac --> Tail["Tailscale · MagicDNS 与设备互联"]
    Phone["iOS · Shadowrocket 与管理员状态页"] --> Tail
    Phone --> V6["IPv6 · CMIN2 主线"]
    Phone --> V4["IPv4 · CN2 GIA 后备"]
    Policy --> V6
    Policy --> V4
    V6 --> Edge["UFW TCP 443 · xray@main · REALITY"]
    V4 --> Edge
    Edge --> Exit["freedom · 域名出口 ForceIPv4"]
    Edge --> Web["管理员 HTTP · 127.0.0.1:18080 沙箱"]
    Edge --> API["StatsService · 127.0.0.1:10085"]
    API --> Meter["采集器 · vnStat 与内核计数器"]
    Meter --> Web
    Timer["到期检查 · 每 10 分钟"] --> Edge
    Mac --> SSH["SSH 复用 · UFW 限制 TCP 22 新连接"]
    Bot["Orca · SOUL 与 MEMORY · 定时预检"] --> SSH
    SSH --> Meter
```

示例线路来自美国西部 KVM VPS 的部署场景。两条线路终止于同一主机，可应对单一地址族中断。主机宕机会同时影响两条线路。

## 为什么不用 3x-ui 或重型 Web 面板？

需要通过浏览器频繁开通账号的团队可以考虑管理面板。本项目适合成员相对稳定、熟悉 SSH 的小规模部署。

| 维度 | 面板式部署 | 本项目 |
| --- | --- | --- |
| 管理入口 | 维护 Web 登录、监听端口与应用状态 | 复用现有 SSH 信任关系，手机只读经过筛选的快照 |
| 变更 | 通过表单与面板状态生成配置 | 先备份在线 JSON，用 `xray run -test` 测试候选，再替换并验证 |
| 恢复 | 恢复面板状态并核对生成的配置 | 恢复受保护的文件和对应版本的程序，运维者负责备份与演练 |
| 计量 | 依赖面板具体设置 | 读取 Xray 累计计数且不清零，另用主机 RX + TX 核对账单 |
| 维护成本 | 适合交互式管理 | 自行维护 Linux 服务、客户端兼容性与告警策略，省去面板运行时和数据库 |

## 功能矩阵

| 能力 | 验收重点 |
| --- | --- |
| 安全与最小暴露面 | SSH 仅密钥登录、限制新连接，业务开放 TCP 443。StatsService 与状态页只监听回环。 |
| 双栈调优 | IPv6 优先、IPv4 后备，`fq` + BBR，按链路测算缓冲，可选拒绝客户端 QUIC。 |
| Tailscale 共存 | 睡眠唤醒和网络切换后，MagicDNS 与设备互联仍走正确路径。 |
| Mac 四层监控与手机沙箱 | 物理网卡 HTTPS、Mihomo 子节点、计时出口验证、服务器五分钟趋势。手机页面使用静态 CSP 摘要。 |
| 成员用量、共享配额与自动到期 | 对照周期均值和 72 小时预测。归档身份续期后无需重配客户端。没有按成员字节数强制停用的功能。 |
| Orca AI 运维 | 周日巡检、每日 shell 预检、Carbon → Neon → Astra 变更复核。写操作须经所有者授权。 |

## 快速开始

示例地址、身份与密钥均需按实际情况替换。在 Git 仓库外保存私人配置。在对应机器的仓库根目录执行各段命令。

### 1. 服务器 · Ubuntu 22.04 或 24.04

先完成[新机部署指南](docs/01-vps-init-and-xray-reality.md)至 **Stage credentials and config**。保留控制台恢复通道，准备 `xray` 与 `vps-web` 账号、已核验的 Xray 与 GeoIP 数据、准确时钟、运行中的 vnStat 和快照目录。确认 443 空闲。从历史基线 26.6.27 升至 26.7+ 前，先验证旧客户端。

| 源文件 | 目标与必改字段 |
| --- | --- |
| [Xray 模板](server/xray-config.example.json) | `/usr/local/etc/xray/main.json`，root:xray 0640。替换全部保留成员的 UUID、私钥、短 ID、获准使用的目标和 SNI，删除闲置用户。 |
| [运维模板](server/config.example.json) | `/etc/vps-ops/config.json`，root:vps-web 0640。核对网卡、服务器时区、计费和成员别名。禁止写入凭据。 |

前置条件就绪后，在新机 root 终端执行。

```sh
(
  set -eu
  cfg=/usr/local/etc/xray/main.json
  if grep -Eq 'REPLACE_WITH_|00000000-0000-4000-8000-|0123456789abcdef' "$cfg"; then
    echo 'Replace all demo credentials first.' >&2
    exit 1
  fi
  runuser -u xray -- /usr/local/bin/xray run -test -config "$cfg"
  install -m 0755 server/*.py /usr/local/sbin/
  install -m 0644 server/systemd/*.service server/systemd/*.timer /etc/systemd/system/
  install -D -m 0644 server/systemd/xray-stats-collect.timer.d/90-status.conf /etc/systemd/system/xray-stats-collect.timer.d/90-status.conf
  systemctl daemon-reload
  systemctl enable --now xray@main.service
  systemctl enable --now xray-stats-final.service xray-stats-collect.timer
  systemctl start xray-stats-collect.service
  systemctl enable --now vps-status-web.service
  /usr/local/sbin/xray-stats-collect.py --report --days 7
  /usr/local/sbin/xray-expiry-ctl.py check --dry-run --verbose
  ss -ltnp | grep -E ':(443|10085|18080) '
)
```

核实 10085 和 18080 仅监听回环。审阅到期策略及预演结果后再执行 `systemctl enable --now xray-expiry-check.timer`。若网卡数据缺失，参阅[首次采集与恢复](docs/04-observability-and-expiry.md)。

### 2. 客户端 · 私人副本

```sh
mkdir -p "$HOME/.config/vps-clients"
chmod 0700 "$HOME/.config/vps-clients"
(umask 077 && cp -n clients/clash-verge.example.yaml clients/vless-uri.example.txt "$HOME/.config/vps-clients/")
```

编辑 [Mihomo 配置](clients/clash-verge.example.yaml)或[两条 VLESS URI](clients/vless-uri.example.txt) 的私人副本。填写两条入口地址、成员自己的 UUID、公钥、短 ID 和 SNI。导入后分别测试实际 HTTPS 请求。URI 只携带节点设置，详见[成员接入指南](clients/member-onboarding-guide.md)。

管理员通过隧道打开 `http://status.1-1-1-1.sslip.io`，另用普通成员身份确认无法读取。不要公开状态页监听端口。

### 3. Mac · VPSMonitor.app

需要 Apple Silicon、macOS 12 或更新系统以及 Swift 命令行工具。构建脚本拒绝覆盖已有应用。

```sh
./mac-monitor/build.sh --output-dir "$HOME/Applications"
cfg="$HOME/Library/Application Support/VPSMonitor/config.json"
mkdir -p "$(dirname "$cfg")"
test -e "$cfg" || install -m 0600 mac-monitor/config.example.json "$cfg"
open -e "$cfg"
```

将 `expectedExitIPs` 改为已核实的出口地址，核对 SSH 别名、本地代理和 Mihomo socket。受限 SSH 账号可参考[只读包装脚本](docs/04-observability-and-expiry.md)。保存后继续。

```sh
app="$HOME/Applications/VPSMonitor.app"
"$app/Contents/MacOS/VPSMonitor" --validate-config "$HOME/Library/Application Support/VPSMonitor/config.json" && open "$app"
```

### 4. Orca · 可选的 VPS 管家

先新建独立的 `vps-steward` 机器人。下面的命令保留已有文件，若有默认内容需手动合并。

```sh
(
  set -eu
  bot="$HOME/.orca/bots/vps-steward"
  test -d "$bot"
  mkdir -p "$bot/memory"
  cp -n orca-ops-demo/SOUL.md.example "$bot/SOUL.md"
  cp -n orca-ops-demo/MEMORY.md.example "$bot/MEMORY.md"
  cp -n orca-ops-demo/memory/server-topology.example.md "$bot/memory/server-topology.md"
)
```

确认 SSH 账号只能执行计划中的只读命令。按[自动化配方](docs/05-orca-agent-ops-playbook.md)在 Home Chat 配置每周巡检和每日到期预检。无告警时到期任务不唤醒模型。SSH 失败也会导致跳过，因此需要独立复查跳过记录。

## 验证命令

需要 Python 3、用于状态页测试的 Node.js，以及内置 Psych YAML 模块的 Ruby。分享前先执行隐私扫描。

```sh
python3 -I -B -X utf8 -m unittest discover -s server/tests -p 'test_*.py' -v
ruby -ryaml -e 'YAML.safe_load(File.read("clients/clash-verge.example.yaml"))'
./scripts/privacy-check.sh
```

在支持的 Mac 上运行离线诊断，并验证新的本地签名应用。

```sh
./mac-monitor/build.sh --test-only
./mac-monitor/build.sh --output-dir "$(mktemp -d)"
```

离线检查无法覆盖实际路由、运行中的 systemd 沙箱、客户端握手和 SSH 权限。邀请成员前需要逐项实测。

## 文档索引

| 指南 | 解决的问题 |
| --- | --- |
| [01 · VPS 与 Xray](docs/01-vps-init-and-xray-reality.md) | SSH 加固、准备凭据、变更与回滚 |
| [02 · 双栈调优](docs/02-network-and-dualstack-tuning.md) | 缓冲区估算、入口与出口分开验证 |
| [03 · Tailscale 与 Clash](docs/03-tailscale-and-clash-coexistence.md) | 排查 MagicDNS，验证远程桌面不消耗 VPS 流量 |
| [04 · 监控与到期](docs/04-observability-and-expiry.md) | 验证沙箱、诊断故障、预测用量与成员续期 |
| [05 · Orca 运维](docs/05-orca-agent-ops-playbook.md) | 配置巡检，阅读两次故障的联合复盘 |
| [Orca 示例目录](orca-ops-demo/) | 复制角色、记忆、提示词和复核流程 |

## 使用范围

仅用于学习及管理有权操作的系统和网络。请遵守适用法律、服务商条款和组织政策。监测用量前应取得成员同意并保护记录。项目采用 [MIT 许可证](LICENSE)。

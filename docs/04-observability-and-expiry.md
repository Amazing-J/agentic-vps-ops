# 04 · 状态页、四层监控与到期管理

## First collection

先按[安装指南](01-vps-init-and-xray-reality.md)部署实例、脚本和服务单元。确认 `timedatectl show -p NTPSynchronized --value` 为 `yes`，`vnstat --iflist` 包含配置网卡。以下命令用服务器 root 执行。

```sh
(
  set -eu
  systemctl enable --now xray-stats-final.service xray-stats-collect.timer
  systemctl start xray-stats-collect.service
  /usr/local/sbin/xray-stats-collect.py --report --days 7
  systemctl enable --now vps-status-web.service
  systemctl list-timers --all xray-stats-collect.timer
  ss -ltnp | grep -E ':(443|10085|18080) '
  curl --noproxy '*' -fsS -H 'Host: vps.status' http://127.0.0.1:18080/api/status |
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["collection"], d["meter"], d["health"]["link_state"])'
)
```

第一次写采集建立账本，之后 `--json` 和 `--report` 只读。新 vnStat 库可能尚未写入第一批数据，先查 `journalctl -u xray-stats-collect.service -n 20`、网卡、时区与最近更新时间。错过一次发布时，旧快照仍可能存在。对照 `collected_at`、`persisted_at` 和 `quota.metered_at`，分别判断采集、持久化、网卡计量的新鲜度。

## Tunnel-only mobile dashboard

手机先启用 **owner** 节点，确保精确域名分流命中代理，再打开 `http://status.1-1-1-1.sslip.io` 或 `http://vps.status`，可保存至主屏。两个地址都用 HTTP 80，由隧道保护。不要把地址当成公开 HTTPS 网站或绕开代理访问。状态页自身不提供互联网身份验证。

| 边界 | 如何执行 | 验收 |
| --- | --- | --- |
| [Xray 路由](../server/xray-config.example.json) | `routeOnly` 嗅探 HTTP Host，限 `edge` 入站、TCP/80、指定完整域名及 `user: ["owner"]`，重定向到 `127.0.0.1:18080` | owner 可读，普通成员同域名落到 blackhole。直连 10085/18080 受阻。 |
| [systemd](../server/systemd/vps-status-web.service) | 独立 `vps-web` 用户、`ProtectSystem=strict`、`TemporaryFileSystem=/etc:ro`，只读映射程序、快照目录和可选配置 | `ExecStartPre` 在沙箱内确认非 root、敏感路径不可见、`SystemCallFilter=~connect` 使主动连接返回 EPERM。 |
| [Python](../server/vps-status-web.py) | `python3 -I -B -S -X utf8` 加载独立标准库程序。检查 Host、Origin、快照类型、属主、权限与大小 | 无允许的 Host 得到 403，损坏或不可读快照返回 503。主机本地进程可以自行设置 Host，不能将本机视为不可信多租户环境。 |
| `/api/status` | 只输出白名单数值、枚举与状态。`member_id` 仅接受 1 至 64 的整数。标题与成员别名来自配置投影的 `meta` | 页面使用 `textContent`，内联脚本与样式保持静态，CSP 用 SHA-256 摘要限定内容。API 不应包含凭据、原始备注和自由文本日志。 |

在服务器上核对 `systemctl status vps-status-web.service` 与以下响应。再用不同身份的独立客户端做正反向验证，避免缓存误导。任何未授权成员能读到实时数据时，停止分发并检查路由顺序。

```sh
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/
curl --noproxy '*' -sI -H 'Host: vps.status' http://127.0.0.1:18080/ | grep -i content-security-policy
```

## Four diagnostic layers

[SwiftUI 菜单栏应用](../mac-monitor/VPSMonitor.swift)把彼此独立的信号排在同一个时间轴上。

| 层 | 采样 | 如何判断 |
| --- | --- | --- |
| 1 · Physical | `DirectProbe` 通过 `curl --interface` 绑定物理网卡，如 `en0`，禁用代理，访问带有效 IP SAN 的 HTTPS 字面量 | 尽量绕过 TUN 和 Fake-IP。检查证书、HTTP 结果与时间。两处探针失效时也要排除探针本身或网卡选择问题。 |
| 2 · Route | 经 Mihomo Unix socket 读取 `PROXY`、`⚡ VPS 自动主备` 和两个子节点的选择、历史、延迟 | 父组缓存的 `alive: false` 无法替代新鲜的子节点结果。过期探测记为未知。 |
| 3 · E2E | 经 `localHTTPProxy` 发起计时 HTTPS 请求，依次尝试 Cloudflare trace 与 ipify，核对 HTTP CONNECT、响应和 `expectedExitIPs` | 探针服务可看到请求出口。出口不符记为未确认。监听缺失，或有双线失败、疑似攻击佐证的传输失败，连续两次才触发对应不可用判定。 |
| 4 · Host | SSH 复用连接读取 `--json`。`/proc/net/snmp` 提供主机 TCP 重传，`/proc/net/dev` 提供指定接口的 RX/TX | 按接近 5 分钟的有效窗口计算，查看 `link_window_secs`。重启或计数回退时重建基线。 |

`warming_up` 表示缺少有效基线，`normal` 表示未触发阈值，`degraded` 关注重传，`inbound_anomaly` 关注入站不对称，`attack_suspected` 需要进一步核对上游事件。`net_rx_mib_5m` 是正的 RX 减 TX 差值按五分钟折算。主机计数包含其他业务。流量突增、备份下载和干扰都可能改变比值。状态机没有能力确认攻击来源。

默认 `~/Library/Caches/com.example.vpsmonitor/ssh/status.tsv` 滚动保留最近七天的九列粗粒度证据，包含时间、事件、状态、采集、代理、过期、链路、历史缺口和当前缺口。无原始请求、地址或账号。时间线仍应留在本机。

## Mac setup

需要 Apple Silicon、macOS 12 或更新版本及 Swift 命令行工具。在仓库根目录执行。

```sh
./mac-monitor/build.sh --test-only
./mac-monitor/build.sh --output-dir "$HOME/Applications"
cfg="$HOME/Library/Application Support/VPSMonitor/config.json"
mkdir -p "$(dirname "$cfg")"
test -e "$cfg" || install -m 0600 mac-monitor/config.example.json "$cfg"
open -e "$cfg"
```

[配置模板](../mac-monitor/config.example.json)中修改 `expectedExitIPs` 为**实际获准的出口**，核准 `sshHostAlias`、`clashSocketPath`、`localHTTPProxy` 和四个组或节点字段。`{uid}` 由应用替换。配置优先级为 `VPS_MONITOR_CONFIG` 指定路径、上述 Library 文件、`~/.config/vps-monitor/config.json`、内置默认值。文件限本人持有、32 KiB 以内、禁止组和其他用户写入。

`remoteStatsCommand` 接受绝对路径加固定的 `--json` 参数。若管理账号仅可用 sudo 执行采集，在服务器上用 `visudo` 仅授权该账号免密执行 `/usr/local/sbin/xray-stats-collect.py --json`，并把下列包装脚本以 root 持有、0755 保存到 `/usr/local/sbin/vps-monitor-read`。将配置值改为 `/usr/local/sbin/vps-monitor-read --json`，不在 JSON 中嵌入 shell 或 sudo。SSH 主机密钥须事先验证。

```sh
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = "--json" ] || exit 2
exec /usr/bin/sudo -n /usr/local/sbin/xray-stats-collect.py --json
```

```sh
app="$HOME/Applications/VPSMonitor.app"
"$app/Contents/MacOS/VPSMonitor" --validate-config "$HOME/Library/Application Support/VPSMonitor/config.json" && open "$app"
```

构建脚本会拒绝覆盖已有应用。更新时另选空目录，通过验证再更换程序。登录启动可在应用内开启，另有 [LaunchAgent 示例](../mac-monitor/com.example.vpsmonitor.plist.example)。

## Sampling and forecast

- [采集器](../server/xray-stats-collect.py)读取累计值并计算差量，不清空 Xray 计数。基础定时器每 15 分钟运行。[一分钟覆盖项](../server/systemd/xray-stats-collect.timer.d/90-status.conf)启用后，`/run/xray-stats-collect/link.json` 保存 RAM 样本，`/var/lib/vps-status/status.json` 每分钟原子刷新，无强制 fsync。后者若位于磁盘，仍可能发生写入。
- `/var/lib/xray-stats/usage.json` 正常约每 15 分钟持久化一次。`--force` 会立即写入。[xray-stats-final.service](../server/systemd/xray-stats-final.service) 通过 `PartOf`、`After` 和 `ExecStop` 在有序停止前执行 `--final`。断电和进程崩溃仍可能留下缺口。
- 成员流量按 Xray 计数展示，**共享配额**按 vnStat 的 RX + TX 计量，含系统流量。`billing.reset_day_utc` 在 UTC 零点切换，短月截到月末。例值为每月 18 日，北京时间 08:00。更改 `quota_gib` 时同步修改 `alert_tiers_gib`，或省略该项采用 70%、85%、95%。
- `proj_cycle_gib` 按本周期平均日用量外推，`proj_trend_gib` 按最近 72 个完整小时外推，均为已用量加预计剩余用量。例：已用 600 GiB、剩 10 天，两种日速率为 30 与 20 GiB，则分别预计 900 与 800 GiB。以较高值对照阈值，1000 GiB 示例会触发 850 GiB 档。
- 缺小时记录时近期趋势可能为空。周期中途安装的首月可能有 `vnstat_mid_cycle_init`，应标注部分覆盖。仅在核实本期基线、确保与现库无重叠后，才配置 `initial_cycle_start`、`initial_baseline_rx_bytes` 和 `initial_baseline_tx_bytes`。最终结算以服务商账单为准。

## Expiry and renewal

先检查现有成员和拟停用名单。以下在 root 终端执行。到期工具会维护锁文件，预演不修改成员策略。

```sh
ctl=/usr/local/sbin/xray-expiry-ctl.py
"$ctl" status --json
"$ctl" check --dry-run --verbose
"$ctl" alerts --json
```

确认时间、名单和自动执行范围后才启用 `systemctl enable --now xray-expiry-check.timer`。每 10 分钟执行一次 `check`，owner 永久豁免。以下为**分别执行**的授权操作示例，先换成真实别名和期限。

| 目的 | 命令 |
| --- | --- |
| 给现有成员指定到期日期 | `"$ctl" set alice --expires 2030-06-30` |
| 延长一个月 | `"$ctl" renew alice --months 1` |
| 手动停用 | `"$ctl" disable alice` |
| 核对结果 | `"$ctl" status --json`，再验证 443 和成员实际连接 |

[到期工具](../server/xray-expiry-ctl.py)维护 `/etc/xray-users/expiry.json`。停用时保留原身份到 `/root/vps-keys/disabled-users.json`，修改 Xray 前备份并测试候选文件，重启会短暂影响现有连接。续期从当前时间与原到期时间的较晚者起算，按月计算时适配月末。归档完好且服务器密钥未变时，可恢复原身份，成员无需重配。泄露凭据应另走吊销换钥流程。

`has-alerts` 的退出码 0 表示有待处理项，1 表示没有，2 表示工具出错。`ack-alerts` 会写入确认状态，通知成功且获准后才可使用。详见[Orca 运维手册](05-orca-agent-ops-playbook.md)。

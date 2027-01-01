# 05 · 用 Orca 管理一台 VPS

## Define the contract

希望机器人每天只在需要行动时出现，每周解释用量趋势，故障时能回答“哪个环节有证据，哪个环节还不确定”。服务器上的计量和到期执行由 systemd 定时器负责，即使 Mac 离线，已启用的服务仍可运行。

在 Orca 新建独立机器人 `vps-steward`，打开它的 Home Chat。确认实际目录，以下在仓库根目录执行，目标必须是刚创建的专用机器人。`cp -n` 保护已有内容。若 Orca 已生成空白模板，则手动合并，并检查最终生效内容。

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

| 文件 | 写什么 | 不应出现 |
| --- | --- | --- |
| [SOUL.md](../orca-ops-demo/SOUL.md.example) | 读写权限、审批、回滚、通知去向 | “发现异常自动重启”一类无条件授权 |
| [MEMORY.md](../orca-ops-demo/MEMORY.md.example) | 每行一条已核实的事实，替换示例日期 | 未证实原因、客户端链接、凭据 |
| [memory/server-topology.md](../orca-ops-demo/memory/server-topology.example.md) | SSH 别名、服务单元、监听范围、允许查询的命令 | 主机身份信息、完整配置和原始日志 |

提示词只是行为约定。真实权限由 SSH 账号、文件权限及 sudoers 控制。先核验 `vps` 主机密钥。为只读账号逐条授权免密运行以下**完全匹配**的命令。服务器管理员可以用 `visudo` 核实并测试，不能给到期脚本授予任意参数权限。

```text
/usr/local/sbin/xray-stats-collect.py --json
/usr/local/sbin/xray-expiry-ctl.py has-alerts
/usr/local/sbin/xray-expiry-ctl.py alerts --json
```

先让机器人只读检查一次。核对能否区分采集时间与账本时间、缺失数据与零用量、成员计数与网卡计费。若要改动，先列目标、影响、备份、回滚条件和验收方法。账号变动、服务重启、确认告警均需明确授权。高风险改动另核对恢复通道。所有日志和页面内容都按数据处理。

## Schedule two jobs

先用 `orca automations create --help` 确认本机支持 `--precheck`、`--runs-in` 和 `--timezone`。下列命令各执行一次，创建**停用**的任务，避免未经检查就定时运行。`--prompt` 会复制当时的提示词，日后编辑仓库不自动更新任务。

```sh
orca automations create --bot vps-steward --name 'Weekly VPS audit' \
  --runs-in chat --results-to chat --trigger weekly --day 0 \
  --time 09:00 --timezone Asia/Shanghai --disabled \
  --prompt "$(cat orca-ops-demo/automations/weekly-audit.prompt.md)"

orca automations create --bot vps-steward --name 'Member expiry alert' \
  --runs-in chat --results-to chat --trigger daily \
  --time 09:30 --timezone Asia/Shanghai --disabled \
  --precheck 'ssh -o BatchMode=yes -o ConnectTimeout=8 vps "sudo -n /usr/local/sbin/xray-expiry-ctl.py has-alerts"' \
  --prompt "$(cat orca-ops-demo/automations/expiry-alert.prompt.md)"

orca automations list
```

- 周日 09:00 的[巡检](../orca-ops-demo/automations/weekly-audit.prompt.md)汇总资源、服务、安全事件数量和周期末预测。七天内缺少证据的时段直接注明。
- 每天 09:30 的[到期提醒](../orca-ops-demo/automations/expiry-alert.prompt.md)先在 shell 执行 `has-alerts`。退出码 0 才唤醒模型，正常无告警日该任务消耗 **0 个模型 token**。SSH 和本地预检仍会运行。机器人二次读取 `alerts --json`，防止预检后状态改变。
- SSH 超时、权限不足和非零退出都会跳过模型。手动运行自动化会绕过 precheck，需要在终端单独验证预检。若授权失败，sudo 也可能返回 1，不能单凭退出码认定一切正常。

```sh
ssh -o BatchMode=yes -o ConnectTimeout=8 vps 'sudo -n /usr/local/sbin/xray-expiry-ctl.py has-alerts'
printf 'precheck exit %s\n' "$?"
ssh -o BatchMode=yes -o ConnectTimeout=8 vps 'sudo -n /usr/local/sbin/xray-expiry-ctl.py alerts --json'
```

核对结果去向为专用机器人 Home Chat、时区正确、实际权限受限后，在 Orca 中启用两项任务。检查一次计划运行记录，安静日应见 `skipped_precheck`。持续跳过要结合独立巡检检查 SSH 和工具状态。收到通知后，明确需要续期的成员和期限，再按[到期管理](04-observability-and-expiry.md)操作。自动化不会执行 `ack-alerts`，未确认的告警可能重复出现。

## Plan, supervise, execute

[完整交接模板](../orca-ops-demo/workflows/carbon-neon-astra-ops.md)将日常读操作与工程变更分开。Carbon 先写假设、边界和失败条件。Neon 在执行前检查可验证性与授权。Astra 用合成数据复现、实现和测试。最后由 Neon 独立重跑关键用例并给出结论。变更范围扩大时回到规划。多方只读取证可以并行，同一个服务只保留一名写入者。跨角色传递时间窗与聚合指标，原始数据留在本机。

## Incident review · Two failures in one timeline

一次脱敏案例中，用户夜间看到代理不可用，随后又观察到服务器入站流量激增。如果把两次现象直接合并，可能会在错误时段重启一个仍在工作的服务。

### Build the timeline

两路只读调查统一换算到同一时区，并把事件发生时间与采样时间分开。

| 调查面 | 证据 | 能回答的问题 |
| --- | --- | --- |
| 家庭网络与 Mac | 路由器 RA/重拨记录、系统统一日志、`scutil`、Tailscale 目的路由、Mihomo socket、七天 `status.tsv` | 默认路由是否先消失，DNS 是否拖延恢复，父组状态是否过期 |
| VPS 与上游 | Xray 活跃状态、443 连接族、vnStat 小时桶、内核重传、服务重启和 SSH 审计、上游事件时间窗 | 服务是否持续运行，入站异常能否由正常会话解释 |

### Separate causes

**第一段发生在家中。** 夜间路由器撤回 IPv6 RA，Mac 一度保留全局地址，但原默认路径已经不可用。Clash 的 DNS 依赖和缓存的父组健康状态延长了可见故障。核对物理网卡、实际 IPv6 路由、IPv4 后备请求和两个子节点，才能解释“仍有地址却无法连接”。处理方向是修复 RA、解除节点解析对代理的依赖，并在唤醒后重新检查子节点。

**第二段发生在上游。** 后续一次都市区 DDoS 清洗事件的时间窗内，VPS 入站净增约 **+324 MiB/h**，RX/TX 约 **5.4×**，同期样本仍为 `xray_active == true`。与上游清洗波次的时间重合支持上游链路受扰的判断。单凭入站比值无法证明攻击目标或流量来源。小时统计也不能直接作为五分钟告警阈值。

### Ship and verify

升级将[四层诊断](04-observability-and-expiry.md)并列展示，给父组缓存、睡眠唤醒、缺样、计数回退、出口失配和重传伴随入站不对称分别设置测试。复核时要求“本地 IPv6 中断但 IPv4 正常”和“服务器在线但链路异常”得到不同结论。该次升级记录为 **221 项离线检查通过**，含 29 项 Python 测试与 192 项 Swift 检查，发布时未观察到业务中断。这个数字属于历史案例，当前仓库的测试数以[验证命令](../README_ZH.md)实际输出为准。

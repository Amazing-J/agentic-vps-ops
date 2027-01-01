# 01 · 从空白 Ubuntu 到可回滚的 Xray 实例

## Access first

适用范围为 Ubuntu 22.04 / 24.04、systemd、独立双栈 KVM VPS。以下服务器命令在新机的 root 终端、仓库根目录执行。先保留云控制台和已登录会话，通过第二个终端确认自己的管理员账号能用密钥登录并提权。已有业务、非标准 SSH 端口或云防火墙需要单独核对，不能照搬新机规则。

```sh
apt-get update
apt-get install -y openssh-server ufw unattended-upgrades vnstat iproute2 curl ca-certificates python3 tzdata openssl sensible-utils
sshd -T | grep -E '^(port|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|x11forwarding) '
timedatectl status
ip -br link
```

确认 SSH 端口确为 22。将下列内容保存至 `/etc/ssh/sshd_config.d/99-hardening.conf`。OpenSSH 对多数设置使用首次取得的值，较早加载的云镜像片段可能覆盖此文件。查阅 [Ubuntu OpenSSH 指南](https://documentation.ubuntu.com/server/how-to/security/openssh-server/) 并以有效配置为准。

```text
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
X11Forwarding no
```

```sh
sshd -t && sshd -T | grep -E '^(pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|x11forwarding) '
```

若结果符合预期，执行 `systemctl reload ssh`，在独立终端用 `ssh -o ControlPath=none -o BatchMode=yes vps true` 验证新连接。失败就用原会话撤回改动。再确认 `/etc/default/ufw` 启用 IPv6，检查[防火墙规则](https://documentation.ubuntu.com/server/how-to/security/firewalls/)及云侧入站策略。

```sh
ufw default deny incoming
ufw default allow outgoing
ufw limit 22/tcp
ufw allow 443/tcp
ufw show added
ufw enable
ufw status verbose
```

确认两种地址族中都没有更早的宽泛 SSH allow 规则，也没有 10085 或 18080 的公网放行。监控程序频繁新建 TCP 连接可能触发 `ufw limit`。在**管理端**的 `~/.ssh/config` 中为专用别名设置复用，先核验服务器主机密钥，再让后台任务使用它。

```sshconfig
Host vps
    HostName 203.0.113.10
    User operator
    ControlMaster auto
    ControlPath ~/.ssh/cm-%C
    ControlPersist 5m
    ServerAliveInterval 30
```

替换地址与账号，保护 `~/.ssh` 为 0700。后台只授予必要的只读命令。采集器需要访问 root 的账本，可用 `visudo` 为受限账号逐条授权准确的命令和参数，例如 `/usr/local/sbin/xray-stats-collect.py --json`，用 SSH 直接调用时在命令前加 `sudo -n`。Mac 应用改用[固定参数的包装脚本](04-observability-and-expiry.md)。不要对脚本通配授权，尤其是包含写操作的到期工具。

## Baseline maintenance

在 `/etc/apt/apt.conf.d/50unattended-upgrades` 核对允许来源，只保留适用的安全更新源。用 `dpkg-reconfigure -plow unattended-upgrades` 启用定时任务，通过 `unattended-upgrade --dry-run --debug` 查看来源及候选包。手工安装的 Xray 要另做版本管理。

```sh
install -D -m 0644 server/systemd/journald.conf.d/99-size-limit.conf /etc/systemd/journald.conf.d/99-size-limit.conf
systemctl restart systemd-journald
journalctl --disk-usage
systemctl enable --now vnstat
vnstat --iflist
timedatectl show -p NTPSynchronized -p Timezone
```

`SystemMaxUse=200M` 限制持久化日志占用，生效后旧活动文件可能仍占空间。该文件属于 journald。网络设置另见[内核与双栈](02-network-and-dualstack-tuning.md)。

## Choose a compatible build

从 [Xray 官方发行页](https://github.com/XTLS/Xray-core/releases) 选择与 CPU 匹配且已经在测试机确认的版本，按该版本发布信息核对下载来源与摘要。解压到私有目录，确保其中有 `xray` 和 `geoip.dat`。模板的 `geoip:private` 需要后者。记录原版本与资源文件，保留可恢复副本。新机上执行下列步骤，替换解压路径。

```sh
(
  set -eu
  dist=/root/xray-release
  test -s "$dist/xray" && test -s "$dist/geoip.dat" || exit 1
  install -m 0755 "$dist/xray" /usr/local/bin/xray
  install -D -m 0644 "$dist/geoip.dat" /usr/local/share/xray/geoip.dat
  /usr/local/bin/xray version
)
```

### Xray 26.6.27 vs 26.7+

在混用旧手机、桌面内核和新设备的部署中，**26.6.27** 曾同时兼容传统 X25519 与支持 X25519MLKEM768 的客户端，因此保留为当时的回退基线。长期运行需要复查安全更新。升级后的同一种超时可能有不同原因。

| 版本样本 | 排查重点 |
| --- | --- |
| [26.7.11 升级报告](https://github.com/XTLS/Xray-core/issues/6482) | 有关版本默认要求最低客户端版本。先核对 `minClientVer`、客户端内核和服务启动警告。 |
| [26.9.8 及后续版本的互操作记录](https://github.com/SagerNet/sing-box/issues/4520) | 部分组合还要求 ClientHello 提供 X25519MLKEM768 key share。只改版本限制无法修复此类失败。查看 [Mihomo TLS 参数](https://wiki.metacubex.one/config/proxies/tls/) 并验证客户端实现。 |

每次升级先在隔离环境运行同一配置，分别用旧、新客户端走 IPv4 和 IPv6 加载实际 HTTPS 页面。记录**核心版本**、握手结果与出口。任一必要组合失败就暂缓升级。`run -test` 和延迟探测都无法覆盖这项检查。

## Stage credentials and config

以下只适合首次部署。先创建服务账号和目录，再把示例复制到仓库外。已存在的服务账号需核实主组及权限。拒绝覆盖现有配置。

```sh
(
  set -eu
  for u in xray vps-web; do
    id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$u"
  done
  install -d -m 0700 /root/vps-keys
  install -d -o root -g xray -m 0750 /usr/local/etc/xray
  install -d -o root -g vps-web -m 0750 /var/lib/vps-status
  install -d -m 0755 /etc/vps-ops
  test ! -e /usr/local/etc/xray/main.json
  test ! -e /etc/vps-ops/config.json
  install -o root -g xray -m 0640 server/xray-config.example.json /usr/local/etc/xray/main.json
  install -o root -g vps-web -m 0640 server/config.example.json /etc/vps-ops/config.json
)
```

在私有、无录屏的终端使用 `/usr/local/bin/xray uuid` 为每人各生成一次身份，运行 `/usr/local/bin/xray x25519` 生成 REALITY 密钥对，`openssl rand -hex 8` 生成短 ID。不要把输出写入聊天、日志、工单或仓库。下列两份配置分别编辑。

- [Xray 入站](../server/xray-config.example.json) 使用 `inbounds[0].settings.users`，每人的 `email` 是统计标识，`id` 是保密的 UUID。删除未启用成员，替换所有剩余身份、`privateKey`、`shortIds`。`streamSettings.network` 为 `"raw"`。按 [REALITY 文档](https://xtls.github.io/config/transports/reality.html) 选择获准使用、可达且兼容 TLS 的 `realitySettings.target` 和匹配的 `serverNames`。客户端只取公钥、短 ID、SNI 与本人的身份。
- [运维配置](../server/config.example.json) 设置 `interface`、`server_timezone`、`display_timezone`、`billing` 和 `members`。服务器时区要与 vnStat 记录的当地时间匹配。每个 `members[].id` 对应上面的 `email`，`member_id` 是稳定且唯一的数字，不能放 UUID。保留 `owner` 与路由规则一致。该文件对状态页进程可读，严禁存放凭据。

`log.access: "none"` 关闭访问日志。HTTP/TLS 嗅探配合 `routeOnly: true` 用于选路。TCP/25 受出站阻断，465/587 不受这条规则影响。状态页的 owner 规则必须在同域名阻断之前。详见[路由与权限验证](04-observability-and-expiry.md)。

## First start

编辑完成后再执行。先检查 `ss -ltnp 'sport = :443'`。若安装器留下默认实例，确认没有业务依赖它后才执行 `systemctl disable --now xray.service`。其他占用者需要先迁移。

```sh
(
  set -eu
  cfg=/usr/local/etc/xray/main.json
  chown root:xray "$cfg"
  chmod 0640 "$cfg"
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
  systemctl is-active xray@main.service
  ss -ltnp | grep -E ':(443|10085) '
)
```

确认时间已同步、vnStat 已采到实际网卡，再执行[首次采集与状态页验收](04-observability-and-expiry.md)。分别从两种地址族验证真实请求。只看到一行 IPv6 通配监听，仍需确认 IPv4 请求可用。

## Change and rollback

人工改动前协调维护窗口，避免与到期任务并发。每次先备份再编辑候选文件，同目录替换。下例只用于已投产且确认过变更范围的实例。

```sh
(
  set -eu
  umask 077
  live=/usr/local/etc/xray/main.json
  backup="/root/vps-keys/main-$(date -u +%Y%m%dT%H%M%SZ).json"
  test ! -e "$backup"
  install -m 0600 "$live" "$backup"
  printf 'Backup %s\n' "$backup"
  candidate=$(mktemp --suffix=.json /usr/local/etc/xray/.candidate.XXXXXXXX)
  trap 'rm -f "$candidate"' EXIT
  cp "$live" "$candidate"
  sensible-editor "$candidate"
  chown root:xray "$candidate"
  chmod 0640 "$candidate"
  runuser -u xray -- /usr/local/bin/xray run -test -config "$candidate"
  mv "$candidate" "$live"
  systemctl restart xray@main.service
  systemctl is-active xray@main.service
  ss -ltnp 'sport = :443'
)
```

校验失败时原文件仍在。替换后重启失败、监听缺失或端到端验证失败时，立即用本次备份重新执行候选流程，将编辑步骤替换为从该备份复制内容。再次核对服务、443、双栈请求和状态页权限。涉及内核升级时同时恢复配套二进制和资源。不要仅凭 `systemctl restart` 的退出码宣布恢复。

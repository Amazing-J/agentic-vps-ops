# 02 · 双栈选路与内核调优

## Measure before tuning

用同一客户端、同一测试目标，分时段固定选中两条线路，记录握手、首字节、持续吞吐与重传。先确认 VPS 的 IPv6 默认路由与公网连通性。更换出口、切换节点和改变缓冲区要分开测试，否则难以判断哪项生效。

```sh
ip -br link
ip -6 route show default
ip -4 route show default
sysctl net.ipv4.tcp_available_congestion_control net.core.default_qdisc
tc qdisc show
ss -s
free -h
```

跨洋长肥管道的一个估算是 `带宽时延积 = 瓶颈比特率 × RTT / 8`。若单流目标 500 Mbit/s、往返 160 ms，飞行数据约 9.54 MiB。16 MiB 为自动调节留出余地。多连接并发会叠加内存压力，尤其在 2 GiB VM 上，调完后要同时检查 `/proc/net/sockstat`、可用内存、丢包和交换活动。

## Kernel profiles

[基础配置](../server/sysctl/99-bbr-network.conf)与[传输配置](../server/sysctl/99-vpn-tuning.conf)分开部署。参考 [Linux IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html) 对照实际内核。

| 参数 | 生效条件和代价 |
| --- | --- |
| `fq` + `bbr` | 发送端按流排队与 pacing。先确认内核支持 BBR。已有网卡队列可能继续沿用旧 qdisc，重查 `tc qdisc show`。 |
| `rmem_max` / `wmem_max` 16 MiB，`rmem_default` / `wmem_default` 2 MiB | 后者是通用 socket 默认值。TCP 自己的读写三元组分别从 128 KiB、64 KiB 的默认值自动调节到 16 MiB，UDP 最低收发值各 64 KiB。 |
| `tcp_slow_start_after_idle=0` | 空闲后可保留拥塞窗口，有利于间歇请求。路径容量下降时留意突发重传。 |
| `tcp_mtu_probing=1` | 检测到疑似 PMTU 黑洞时启用探测。小包通、大传输停滞时仍应查 MTU 与 ICMP。 |
| `tcp_notsent_lowat=16384`、`tcp_fastopen=3` | 限制未发队列的可写通知门槛，开启客户端和服务端 TFO 能力。实际使用取决于应用与路径。 |
| `vm.swappiness=15`、`kernel.panic=-1` | 有 swap 时保留一部分换页空间。panic 立即重启，需提前确认控制台和崩溃记录可用。 |
| `accept_ra=2` | 允许转发开启时继续接收 IPv6 路由通告。仅适用于信任上游 RA 的网络，检查实际网卡上的值。 |

以下在全新 VPS、仓库根目录、root 终端中运行。已有同名配置时先人工合并。虚拟化平台禁止改内核参数或没有 BBR 时停止，保留基线。

```sh
(
  set -eu
  modprobe tcp_bbr
  sysctl -n net.ipv4.tcp_available_congestion_control | grep -w bbr
  before="/root/vps-keys/sysctl-$(date -u +%Y%m%dT%H%M%SZ).conf"
  for f in server/sysctl/*.conf; do
    test ! -e "/etc/sysctl.d/$(basename "$f")"
    awk '/^[a-z]/ {print $1}' "$f" | while read -r k; do sysctl "$k"; done
  done > "$before"
  printf 'Rollback values in %s\n' "$before"
  for f in server/sysctl/*.conf; do
    install -m 0644 "$f" /etc/sysctl.d/
    sysctl -p "/etc/sysctl.d/$(basename "$f")"
  done
)
sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_fastopen
nic=$(ip -6 route show default | awk '/dev/ {for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
test -z "$nic" || cat "/proc/sys/net/ipv6/conf/$nic/accept_ra"
tc qdisc show
```

如果出现回退，移走本次新增的两个 `/etc/sysctl.d/` 文件，执行 `sysctl -p` 加上刚打印的备份路径，重测新建连接。重启后还要验证网卡初始化结果。journald 限额只放在 `/etc/systemd/journald.conf.d/`。

## IPv6 in, native IPv4 out

示例把 CMIN2 IPv6 放在第一位，CN2 GIA IPv4 作为后备。线路名称只是部署假设，实际路径由运营商和时段决定。Mihomo 的 `fallback` 按顺序选首个健康节点，主线恢复后新连接可以回切。既有连接断开时需由应用重连。

[服务端](../server/xray-config.example.json) 的 `direct` 出站使用 `freedom` 和 `domainStrategy: "ForceIPv4"`。当 Xray 收到域名时，出口选 IPv4，入口仍可用 IPv6。它不会为 IPv6 字面量执行 NAT64，仅有 AAAA 的目标也可能不可达。分别固定两条入口，用自己信任的双栈 HTTPS 回显服务核对出口。看到同一个 IPv4 无法推断入口是否切换成功，还要对照 Mihomo 子节点和服务器的 443 连接族。

## QUIC fallback experiment

[客户端](../clients/clash-verge.example.yaml) 在尾网与局域网豁免之后、普通分流之前应用一条规则。

```yaml
- "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT"
```

在运营商对 UDP/443 限速的网络里，快速拒绝可让支持回退的浏览器改试 TCP，常见结果为 HTTP/2 经 Vision 传输。规则也覆盖其后的直连站点，依赖纯 QUIC 的应用可能失败。用浏览器协议列和同一资源加载时间做开关对照，有回归就删除这条规则或把必要例外放在它前面。服务器无需为此开放 UDP/443。

下一步阅读[尾网共存与故障定位](03-tailscale-and-clash-coexistence.md)。

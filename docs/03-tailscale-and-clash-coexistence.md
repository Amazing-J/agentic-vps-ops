# 03 · Clash Verge Rev 与 Tailscale 共存

## Keep three paths separate

| 流量 | 应经过 | 验证点 |
| --- | --- | --- |
| 尾网远程桌面和局域网文件传输 | 当前 Tailscale 接口或物理局域网 | 设备地址走尾网，局域网不落入 PROXY |
| 尾网名称 | MagicDNS，`100.100.100.100` | 全名返回实际尾网地址 |
| 需要代理的公网 HTTPS | 系统代理或 TUN → Mihomo → 双栈组 | 子节点、出口都与预期相符 |

先单独连接 Tailscale，打开 [MagicDNS](https://tailscale.com/kb/1081/magicdns)，确认可以访问已获授权的设备。测试分流时先关闭 exit node，记录原来使用的子网路由和系统代理。再导入[私人配置副本](../clients/clash-verge.example.yaml)，启用 Clash Verge Rev 的规则模式、系统代理 `127.0.0.1:8888` 和 TUN。检查合并后的有效配置，图形界面覆盖项可能改变端口、DNS 或规则顺序。

## Route by destination

[Mihomo TUN](https://wiki.metacubex.one/config/inbound/tun/) 的 `route-exclude-address` 排除 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48`，让系统把它们交给当前尾网接口。系统代理可能直接收到 URL，因此 `rules` 还要给两个网段和 `ts.net` 配置 DIRECT，排在 UDP/443 拒绝、地区规则及 MATCH 前。若尾网只覆盖特定域名，可把后缀缩小到 `example-tailnet.ts.net` 对应的私有名称。

不要使用 `100.100.100.100#utun11`。睡眠、网络重连或 VPN 启动顺序变化后，接口编号可能重排。每次唤醒都查当前目的路由，不能把看到 `utun` 当成命中了正确的 VPN。

```sh
route -n get 100.100.100.100 | grep interface
scutil --dns | grep -E 'ts\.net|100\.100\.100\.100|if_index'
scutil --proxy | grep -E 'HTTPEnable|HTTPPort|HTTPSEnable|HTTPSPort'
tailscale status
tailscale ping desktop.example-tailnet.ts.net
dscacheutil -q host -a name desktop.example-tailnet.ts.net
```

把示例全名换成实际设备。命令需要本地 Tailscale CLI，输出只在本机查看。持续显示 DERP 表示使用中继，出现 direct 或明确的对端地址再判为点对点。两者都需核对出口路由，尤其要排查中继经系统代理转发的情况。

## Break DNS loops

[Mihomo DNS](https://wiki.metacubex.one/config/dns/) 使用 Fake-IP，但 `fake-ip-filter` 对 `+.ts.net` 返回真实结果，`nameserver-policy` 将查询交给 `100.100.100.100`。前者决定返回哪类地址，后者决定向谁查询，两项缺一不可。短名称失败时先试全名。局域网使用独立 DNS 时，将 `+.lan` 指向本地可信解析器，避免系统 DNS 再次转回 Mihomo。

两个代理入口均使用 IP 字面量。`proxy-server-nameserver` 为以后改用域名节点保留不依赖代理的解析路径。若节点解析也必须经过失效的代理，探测、解析和家中网络重拨会互相放大。公共 DNS 只用于允许交给它的普通域名，替换前核对本地隐私要求。

夜间断线后按以下顺序取证，先保存时间再刷新状态。

1. `route -n get -inet6 default` 与 `ifconfig en0` 检查默认网关和全局地址。网卡名按实际情况替换。残留地址无法证明路由通告仍有效。
2. 锁定 `VPS-IPv4-Fallback` 后重试同一请求，直接探针正常且只有 IPv6 失败时，先核对路由器 RA、前缀租期和重拨时间。
3. 比较两个子节点的最近探测时间与实际 HTTP 请求。父组可能还显示旧失败。刷新探测，再恢复 `⚡ VPS 自动主备`。
4. 尾网地址通但名称失败时检查 MagicDNS 与 Fake-IP 例外。只在启用 TUN 后失败时，对比启用前后的目的路由。恢复时先撤销本次改动，避免同时重启两端丢失证据。

## Verify zero VPS bytes

安排一个空闲窗口。关掉其他代理业务，记录当前成员累计上下行和同长度空闲窗口的背景流量。通过尾网全名连接桌面，确认 `tailscale ping` 已直连，复制一份已知大小的文件。另做一次局域网传输。比较 Mihomo 连接记录、两端路由与下一个采样窗口的成员计数。

**验收目标为两次传输各自贡献 0 B VPS 流量。** 自动健康探测、SSH 和其他成员会改变网卡总量。只有能隔离这些流量且计数窗口完整时，才记录精确的 0 B。无法分离就记录“未观察到与传输量对应的增量”，另约隔离复测。若出现接近文件大小的增量，检查 exit node、系统代理旁路、子网路由和中继路径。

## iOS handoff

在提供内置 Tailscale 的 Shadowrocket 版本中，由内置引擎完成尾网授权与 DNS，公网走单独导入的 VLESS 节点。用蜂窝网络和 Wi-Fi 各验证一次尾网全名、远程桌面与公网请求。若版本没有内置引擎，分别测试两个 VPN 配置，避免抢占同一系统隧道。URI 无法代替以上分流设置。

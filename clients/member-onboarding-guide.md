# 两条线路，一个成员账号

管理员通过私密渠道发送两条已替换占位符的链接。两条线路使用**同一个人的 UUID**，共享用量记录与到期时间。不要转发链接、二维码、配置截图或诊断包。链接泄露时联系管理员吊销并重新签发。

## Import

| 设备 | 导入与启用 |
| --- | --- |
| iPhone / Shadowrocket | 逐条复制链接，在添加节点时从剪贴板导入，允许建立 VPN。先选 IPv6，移动网络无法连接时试 IPv4。需要访问尾网时看下方说明。 |
| Android / v2rayNG | 从剪贴板批量导入两行，选中节点后启动 VPN。分别执行真连接测试，再用浏览器打开一个应走代理的 HTTPS 页面。 |
| Android / FlClash | 从文件导入管理员为你制作的独立 YAML，选择规则模式、启用 VPN，确认 PROXY 指向自动主备。 |
| Windows / v2rayN | 从剪贴板批量导入，设为活动服务器，启用系统代理。分别测试两个节点。退出前恢复原系统代理。 |
| macOS / Clash Verge Rev | 导入私人 YAML，启用系统代理和 TUN，使用规则模式。检查 PROXY 选中「⚡ VPS 自动主备」。 |

URI 只描述节点，分流、DNS、UDP 策略与自动切换由客户端另行设置。使用支持内置 Tailscale 的 Shadowrocket 版本时，在应用内单独授权尾网，检查 MagicDNS 和设备权限。不要同时启动第二个系统 VPN。详见[共存指南](../docs/03-tailscale-and-clash-coexistence.md)。

## Check the connection

1. 各用一条线路打开同一目标。测速成功只说明探针可达，还要实际加载网页。两条都失败时先核准系统时间、客户端内核版本和到期日。
2. 切到 IPv4 后恢复，多半需要检查本地 IPv6。将时间、网络类型、线路名、错误类别发给管理员即可。不要提交出口地址。
3. 仅管理员可以访问状态页。成员无法访问是预期行为。普通到期续期后重新连接原节点即可，凭据泄露或管理员换钥时必须重新导入。

## Administrator handoff

从 [URI](vless-uri.example.txt) 或 [YAML](clash-verge.example.yaml) 创建离线副本。示例为虚构的 owner，占位值不能登录。每人独立生成身份，两条线路必须同步替换。

| URI | Mihomo | 服务端来源 |
| --- | --- | --- |
| 用户部分 | `uuid` | 该成员的 `settings.users[].id`，绝不能发 owner 的身份给成员 |
| 方括号内 IPv6 或裸 IPv4 | `server` | 实际入口，YAML 中 IPv6 不加方括号 |
| `sni` | `servername` | `realitySettings.serverNames` 中的有效名称 |
| `pbk` | `reality-opts.public-key` | REALITY 公钥，私钥留在服务器 |
| `sid` | `reality-opts.short-id` | 服务端接受的短 ID，保留前导零 |
| `fp`、`flow`、`type` | `client-fingerprint`、`flow`、`network` | Chrome 指纹、Vision、TCP。服务端使用 `raw` |

导入后检查 REALITY 和 Vision 仍启用。URI 不保证携带内核的混合密钥交换开关，升级前先做[版本兼容测试](../docs/01-vps-init-and-xray-reality.md)。

# Authorized topology

Replace the sample assumptions after local verification. Keep only aliases and operational facts here. Store the real endpoint in SSH configuration.

| Component | Expected contract |
| --- | --- |
| SSH alias | `vps`, verified host key, multiplexing enabled |
| Ingress | TCP 443 on both address families, `xray@main.service` |
| Xray config | `/usr/local/etc/xray/main.json`, root:xray 0640, never dump its contents |
| Operations config | `/etc/vps-ops/config.json`, no credentials |
| Private services | StatsService on `127.0.0.1:10085`, status on `127.0.0.1:18080` |
| Dashboard | `http://status.1-1-1-1.sslip.io` via owner tunnel only |
| Meter | vnStat RX + TX, example eth0, 1000 GiB, reset day 18 UTC |
| Local display | Asia/Shanghai, confirm actual host timezone separately |
| Member aliases | owner, alice, bob, charlie. Owner is exempt from expiry. |
| Backups | `/root/vps-keys/`, mode 0700, never list or transfer contents to the bot |

## Read commands

Use only approved commands. Summarize privately and exclude raw identifiers from the report. These examples assume exact read commands have been authorized for noninteractive sudo.

```sh
ssh -o BatchMode=yes -o ConnectTimeout=8 vps 'systemctl is-active xray@main.service vps-status-web.service vnstat.service xray-stats-final.service'
ssh -o BatchMode=yes -o ConnectTimeout=8 vps 'systemctl list-timers --all xray-stats-collect.timer xray-expiry-check.timer'
ssh -o BatchMode=yes -o ConnectTimeout=8 vps 'uptime && free -m && df -h /'
ssh -o BatchMode=yes -o ConnectTimeout=8 vps 'sudo -n /usr/local/sbin/xray-stats-collect.py --json'
ssh -o BatchMode=yes -o ConnectTimeout=8 vps 'sudo -n /usr/local/sbin/xray-expiry-ctl.py alerts --json'
```

Compare the age of the sample and meter, any gaps and both cycle projections. Check the physical path, then the two child nodes, actual exit and host counters. If data is stale, report the missing layer. A failed read does not authorize a service restart.

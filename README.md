# agentic-vps-ops

[![MIT](https://img.shields.io/badge/license-MIT-23774e)](LICENSE) ![Ubuntu](https://img.shields.io/badge/server-Ubuntu%20LTS-e95420) ![SwiftUI](https://img.shields.io/badge/monitor-SwiftUI-1363ad) ![Orca](https://img.shields.io/badge/Orca-read--only%20by%20default-6356ad)

**English** · [简体中文](README_ZH.md) · [Quick start](#quick-start) · [Orca playbook](docs/05-orca-agent-ops-playbook.md)

Run a dual-stack VLESS-REALITY gateway on one Ubuntu VPS. When a connection fails, see whether the home network, an individual route, the proxy exit or the server is responsible. Check usage from a Mac menu bar or an owner-only mobile page. No extra public dashboard port is required.

**Start small.** Xray and a client provide the data path. Add the collector for accounting, the dashboard for mobile access, and the optional Orca steward for scheduled reviews. Linux timers keep running independently of the Mac and the agent.

## Architecture

```mermaid
flowchart LR
    Mac["macOS · Clash Verge Rev + VPSMonitor.app"] --> Policy["Mihomo · reject UDP/443 after private routes"]
    Mac --> Tail["Tailscale · MagicDNS and peer routes"]
    Phone["iOS · Shadowrocket + owner dashboard"] --> Tail
    Phone --> V6["IPv6 · CMIN2 primary"]
    Phone --> V4["IPv4 · CN2 GIA fallback"]
    Policy --> V6
    Policy --> V4
    V6 --> Edge["UFW TCP 443 · xray@main · REALITY"]
    V4 --> Edge
    Edge --> Exit["freedom · ForceIPv4 for domains"]
    Edge --> Web["Owner HTTP · sandbox on 127.0.0.1:18080"]
    Edge --> API["StatsService · 127.0.0.1:10085"]
    API --> Meter["Collector · vnStat + kernel counters"]
    Meter --> Web
    Timer["Expiry timer · 10 min"] --> Edge
    Mac --> SSH["SSH multiplexing · UFW limit TCP 22"]
    Bot["Orca · SOUL + MEMORY · scheduled precheck"] --> SSH
    SSH --> Meter
```

The route names describe one US-West KVM deployment. Both addresses terminate on one host. Failover can survive a lost address family, but a host outage affects both routes.

## Why not 3x-ui or a heavy web panel?

A panel can be a good fit for teams that need browser-based provisioning. This project targets a small, stable member list and an operator comfortable with SSH.

| Decision | Panel-based deployment | This repository |
| --- | --- | --- |
| Administration | Protect a web login, listener and application state | Use an existing SSH trust path. The mobile page only reads a filtered snapshot. |
| Changes | Provision through forms and panel-managed state | Back up the live JSON, test a candidate with `xray run -test`, then replace and verify. |
| Recovery | Restore panel state and reconcile generated configuration | Restore protected files and the matching binary. Operators own backups and recovery drills. |
| Accounting | Behavior depends on panel settings | Read cumulative Xray counters without resetting them. Compare with separate host RX + TX. |
| Operator effort | Convenient interactive management | Maintain Linux services, client compatibility and alert policy directly. No panel runtime or panel database to patch. |

## Feature matrix

| Capability | What to verify |
| --- | --- |
| Security and minimal attack surface | Key-only SSH, rate limiting and TCP 443. StatsService and the sandboxed web process bind to loopback. |
| Dual-stack tuning | IPv6 first, IPv4 fallback, `fq` + BBR, measured buffer sizes and optional client QUIC rejection. |
| Tailscale coexistence | MagicDNS and peer traffic retain their own routes across sleep and network changes. |
| Four-layer Mac and sandboxed mobile observability | Physical HTTPS probe, Mihomo children, timed exit validation and five-minute server trends. Static CSP hashes protect the mobile UI. |
| Per-user usage, shared quota and auto-expiry | Compare cycle-average and 72-hour projections. Renew an archived identity without reconfiguring clients. There is no per-user byte cap. |
| Orca AI operations | Sunday audit, shell-gated daily expiry review and Carbon → Neon → Astra change review. Mutations require owner authorization. |

## Quick start

All addresses, IDs and keys are examples. Use private copies outside Git. Run each block from the repository root on the indicated machine. The five detailed guides are in Chinese with English section headings.

### 1. Server · Ubuntu 22.04 or 24.04

Follow the [fresh-host steps](docs/01-vps-init-and-xray-reality.md) through **Stage credentials and config** first. Keep console recovery access. Prepare the `xray` and `vps-web` accounts, verified Xray binary and GeoIP data, synchronized clock, active vnStat and snapshot directory. Ensure 443 is free. Check older clients before moving from the historical 26.6.27 baseline to 26.7+.

| Copy from | Destination and required edits |
| --- | --- |
| [Xray template](server/xray-config.example.json) | `/usr/local/etc/xray/main.json`, root:xray 0640. Replace every retained UUID, private key, short ID, authorized target and SNI. Delete unused users. |
| [Operations template](server/config.example.json) | `/etc/vps-ops/config.json`, root:vps-web 0640. Match interface, server timezone, billing and member aliases. Keep credentials out. |

On a fresh host, run as root once the prerequisites above are ready.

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

Verify 10085 and 18080 are loopback-only. Review the expiry policy and dry run before enabling `systemctl enable --now xray-expiry-check.timer`. Check [first collection and recovery](docs/04-observability-and-expiry.md) if the meter has no recent sample.

### 2. Clients · private copies

```sh
mkdir -p "$HOME/.config/vps-clients"
chmod 0700 "$HOME/.config/vps-clients"
(umask 077 && cp -n clients/clash-verge.example.yaml clients/vless-uri.example.txt "$HOME/.config/vps-clients/")
```

Edit the copies of the [Mihomo profile](clients/clash-verge.example.yaml) or [two VLESS URIs](clients/vless-uri.example.txt). Set both addresses, the member's UUID, public key, short ID and SNI. Import into the client, then verify each line with real HTTPS traffic. URI imports carry node settings only. See the [member guide](clients/member-onboarding-guide.md).

For the owner, route `http://status.1-1-1-1.sslip.io` through the tunnel. Verify a second, non-owner identity cannot read it. Never publish the dashboard listener.

### 3. Mac · VPSMonitor.app

Use Apple Silicon, macOS 12+ and Swift command line tools. The build refuses to overwrite an existing bundle.

```sh
./mac-monitor/build.sh --output-dir "$HOME/Applications"
cfg="$HOME/Library/Application Support/VPSMonitor/config.json"
mkdir -p "$(dirname "$cfg")"
test -e "$cfg" || install -m 0600 mac-monitor/config.example.json "$cfg"
open -e "$cfg"
```

Set `expectedExitIPs` to verified egress addresses. Match the SSH alias, local proxy and Mihomo socket. For a restricted SSH account, use the [read-only wrapper](docs/04-observability-and-expiry.md). Save the file before continuing.

```sh
app="$HOME/Applications/VPSMonitor.app"
"$app/Contents/MacOS/VPSMonitor" --validate-config "$HOME/Library/Application Support/VPSMonitor/config.json" && open "$app"
```

### 4. Orca · optional VPS steward

Create a dedicated `vps-steward` bot first. The following preserves existing files. Merge any starter content manually.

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

Confirm the SSH account can only run the intended reads. Use the [automation recipes](docs/05-orca-agent-ops-playbook.md) to schedule the weekly audit and daily expiry precheck in Home Chat. A quiet expiry check launches no model. A failed SSH check also skips the run, so review skipped runs independently.

## Verification

Use Python 3, Node.js for the dashboard tests and Ruby with Psych YAML support. Run the privacy scan before sharing changes.

```sh
python3 -I -B -X utf8 -m unittest discover -s server/tests -p 'test_*.py' -v
ruby -ryaml -e 'YAML.safe_load(File.read("clients/clash-verge.example.yaml"))'
./scripts/privacy-check.sh
```

On a supported Mac, run the offline diagnostics and verify a fresh ad-hoc signed build.

```sh
./mac-monitor/build.sh --test-only
./mac-monitor/build.sh --output-dir "$(mktemp -d)"
```

Offline checks cannot verify host routing, the live systemd sandbox, client handshakes or your SSH permissions. Test those separately before inviting members.

## Documentation

| Guide | Use it to |
| --- | --- |
| [01 · VPS and Xray](docs/01-vps-init-and-xray-reality.md) | Harden SSH, prepare credentials and roll back a change. |
| [02 · Dual-stack tuning](docs/02-network-and-dualstack-tuning.md) | Size buffers and test ingress and egress separately. |
| [03 · Tailscale and Clash](docs/03-tailscale-and-clash-coexistence.md) | Trace MagicDNS and verify remote desktop traffic stays off the VPS. |
| [04 · Observability and expiry](docs/04-observability-and-expiry.md) | Validate the sandbox, diagnose failures, forecast usage and renew access. |
| [05 · Orca operations](docs/05-orca-agent-ops-playbook.md) | Reproduce the audit workflow and read the two-incident postmortem. |
| [Orca demo](orca-ops-demo/) | Copy the persona, memory, prompts and review workflow. |

## Responsible use

For education and administration of systems and networks you are authorized to operate. Follow applicable laws, provider terms and organizational policies. Obtain consent for usage monitoring and protect member records. Distributed under the [MIT license](LICENSE).

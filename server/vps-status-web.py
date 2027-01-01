#!/usr/bin/python3
"""Loopback-only, read-only VPS snapshot viewer."""
import base64
import hashlib
import http.server
import json
import os
import socketserver
import time
from datetime import date
import calendar
import copy
import datetime as dt
import math
import re
import stat
from zoneinfo import ZoneInfo


# Each entry point must also work in isolation, without a sibling module.
DEFAULTS = json.loads(r'''{
  "server_title": "US-West Edge Server",
  "server_subtitle": "Dual-Stack VLESS-REALITY · CN2 GIA / CMIN2",
  "interface": "eth0",
  "server_timezone": "America/Los_Angeles",
  "display_timezone": "Asia/Shanghai",
  "billing": {
    "quota_gib": 1000,
    "reset_day_utc": 18,
    "alert_tiers_gib": [700, 850, 950],
    "initial_cycle_start": null,
    "initial_baseline_rx_bytes": 0,
    "initial_baseline_tx_bytes": 0,
    "known_historical_gaps": []
  },
  "xray": {
    "unit": "xray@main.service",
    "config_path": "/usr/local/etc/xray/main.json",
    "binary_path": "/usr/local/bin/xray",
    "api_addr": "127.0.0.1:10085",
    "group": "xray",
    "owner_id": "owner",
    "warn_days": 3
  },
  "paths": {
    "stats_dir": "/var/lib/xray-stats",
    "run_dir": "/run/xray-stats-collect",
    "public_dir": "/var/lib/vps-status",
    "public_snapshot": "/var/lib/vps-status/status.json",
    "expiry_dir": "/etc/xray-users",
    "keys_dir": "/root/vps-keys",
    "stats_bin": "/usr/local/sbin/xray-stats-collect.py",
    "web_group": "vps-web"
  },
  "dashboard": {
    "host": "127.0.0.1",
    "port": 18080,
    "allowed_hosts": ["status.1-1-1-1.sslip.io", "vps.status"]
  },
  "members": [
    {"id": "owner",   "member_id": 1, "label": "Owner"},
    {"id": "alice",   "member_id": 2, "label": "Alice"},
    {"id": "bob",     "member_id": 3, "label": "Bob"},
    {"id": "charlie", "member_id": 4, "label": "Charlie"}
  ]
}''')


def validated(config):
    if not isinstance(config, dict):
        raise ValueError("config_object")
    defaults = copy.deepcopy(DEFAULTS)
    cfg = {**defaults, **config}
    for key in ("billing", "paths", "xray", "dashboard"):
        if not isinstance(cfg[key], dict):
            raise ValueError("config_section")
        cfg[key] = {**defaults[key], **cfg[key]}
    b, x, paths, web = (cfg[k] for k in ("billing", "xray", "paths", "dashboard"))
    quota = b["quota_gib"]
    if not (type(quota) in (int, float) and math.isfinite(quota) and quota > 0
            and type(b["reset_day_utc"]) is int and 1 <= b["reset_day_utc"] <= 31):
        raise ValueError("billing")
    if "alert_tiers_gib" not in config.get("billing", {}):
        b["alert_tiers_gib"] = [round(quota * ratio, 1) for ratio in (0.70, 0.85, 0.95)]
    tiers = b["alert_tiers_gib"]
    if (not isinstance(tiers, list) or not tiers
            or not all(type(v) in (int, float) and math.isfinite(v) and 0 < v <= quota for v in tiers)
            or tiers != sorted(set(tiers))):
        raise ValueError("alert_tiers")
    if b["initial_cycle_start"] is not None:
        dt.date.fromisoformat(b["initial_cycle_start"])
    for name in ("initial_baseline_rx_bytes", "initial_baseline_tx_bytes"):
        if type(b[name]) is not int or b[name] < 0:
            raise ValueError("baseline")
    gaps = b["known_historical_gaps"]
    if not isinstance(gaps, list) or not all(re.fullmatch(r"[A-Za-z0-9_-]{1,64}", g) for g in gaps):
        raise ValueError("gaps")
    if not (re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", cfg["interface"])
            and re.fullmatch(r"[A-Za-z0-9@_.][A-Za-z0-9@_.-]*\.service", x["unit"])
            and re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", x["api_addr"])
            and 0 < int(x["api_addr"].split(":")[1]) <= 65535
            and type(x["warn_days"]) is int and 0 <= x["warn_days"] <= 36500
            and web["host"] == "127.0.0.1"
            and type(web["port"]) is int and 1 <= web["port"] <= 65535
            and isinstance(web["allowed_hosts"], list) and web["allowed_hosts"]
            and all(re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", h) for h in web["allowed_hosts"])):
        raise ValueError("network_settings")
    for path in [paths[k] for k in DEFAULTS["paths"] if k != "web_group"] + [x["config_path"], x["binary_path"]]:
        if not os.path.isabs(path) or path == "/" or ".." in path.split("/") or "\0" in path:
            raise ValueError("config_path")
    if os.path.dirname(paths["public_snapshot"]) != paths["public_dir"]:
        raise ValueError("snapshot_path")
    for tz in ("server_timezone", "display_timezone"):
        ZoneInfo(cfg[tz])
    members = cfg["members"]
    if not isinstance(members, list) or not 1 <= len(members) <= 64:
        raise ValueError("members")
    names, ids = set(), set()
    for member in members:
        mid, name = member["member_id"], member["id"]
        if (type(mid) is not int or not 1 <= mid <= 64 or mid in ids or name in names
                or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,29}", name)
                or re.fullmatch(r"[a-fA-F0-9]{8,}", name)):
            raise ValueError("member_id")
        names.add(name)
        ids.add(mid)
    if x["owner_id"] not in names:
        raise ValueError("owner_id")
    for label in [cfg["server_title"], cfg["server_subtitle"], *(m["label"] for m in members)]:
        if not isinstance(label, str) or not 1 <= len(label) <= 128 or not label.isprintable():
            raise ValueError("label")
    return cfg


def load_config(path=None):
    path = path or os.environ.get("VPS_OPS_CONFIG") or "/etc/vps-ops/config.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return validated({})
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_size > 32768 or info.st_mode & 0o022
                or ((os.geteuid() == 0 or path == "/etc/vps-ops/config.json") and info.st_uid != 0)):
            raise PermissionError("unsafe_config")
        raw = os.read(fd, 32769)
        if len(raw) != info.st_size:
            raise ValueError("config_length")
    finally:
        os.close(fd)
    return validated(json.loads(raw))


CONFIG = load_config()
HOST = CONFIG["dashboard"]["host"]
PORT = CONFIG["dashboard"]["port"]
ALLOWED_HOSTS = set(CONFIG["dashboard"]["allowed_hosts"])
SNAPSHOT = CONFIG["paths"]["public_snapshot"]
MAX_SIZE = 65536
HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="VPS监控">
<title>VPS 服务器监控</title>
<style>
  :root {
    --bg: #0b1120;
    --card: #131c31;
    --subcard: #1a2640;
    --border: rgba(148, 163, 184, 0.14);
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --green: #22c55e;
    --orange: #f59e0b;
    --red: #ef4444;
    --barbg: rgba(148, 163, 184, 0.14);
  }
  @media (prefers-color-scheme: light) {
    :root {
      --bg: #f1f5f9;
      --card: #ffffff;
      --subcard: #f8fafc;
      --border: rgba(15, 23, 42, 0.08);
      --text: #0f172a;
      --muted: #64748b;
      --accent: #0284c7;
      --barbg: rgba(15, 23, 42, 0.08);
    }
  }
  * { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "PingFang SC", sans-serif;
    padding: calc(env(safe-area-inset-top, 16px) + 14px) 16px calc(env(safe-area-inset-bottom, 20px) + 20px);
    max-width: 520px;
    margin-left: auto;
    margin-right: auto;
  }
  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 14px;
  }
  .title-wrap { display: flex; align-items: center; gap: 10px; }
  .dot {
    width: 11px; height: 11px; border-radius: 50%;
    background: var(--green);
    box-shadow: 0 0 10px rgba(34, 197, 94, 0.65);
    flex-shrink: 0;
  }
  .dot.warn { background: var(--orange); box-shadow: 0 0 10px rgba(245, 158, 11, 0.65); }
  .dot.err { background: var(--red); box-shadow: 0 0 10px rgba(239, 68, 68, 0.65); }
  h1 { margin: 0; font-size: 18px; font-weight: 700; letter-spacing: -0.2px; }
  .subtitle { font-size: 11.5px; color: var(--muted); font-family: ui-monospace, SFMono-Regular, monospace; margin-top: 2px; }
  .btn {
    border: 1px solid var(--border);
    background: var(--card);
    color: var(--text);
    border-radius: 10px;
    padding: 8px 12px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .btn:active { opacity: 0.7; transform: scale(0.97); }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 16px;
    padding: 15px;
    margin-bottom: 12px;
  }
  .card-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    font-size: 12px;
    color: var(--muted);
    margin-bottom: 10px;
    font-weight: 500;
  }
  .big-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    margin-bottom: 10px;
  }
  .big-num { font-size: 30px; font-weight: 800; font-variant-numeric: tabular-nums; letter-spacing: -0.5px; }
  .big-unit { font-size: 13px; color: var(--muted); margin-left: 4px; font-weight: 500; }
  .pill {
    font-size: 12.5px; font-weight: 700; font-variant-numeric: tabular-nums;
    padding: 4px 10px; border-radius: 999px;
    background: rgba(56, 189, 248, 0.16); color: var(--accent);
  }
  .pill.ok { background: rgba(34,197,94,.14); color: #4ade80; }
  .link-grid { display: grid; grid-template-columns: 1fr 1.25fr 1fr; gap: 8px; }
  .link-grid .sub { padding: 9px 6px; text-align: center; min-width: 0; overflow-wrap: anywhere; }
  .link-grid .h-val { font-size: 14px; line-height: 1.35; }
  .link-banner { margin-top: 9px; padding: 8px 10px; border-radius: 9px; font-size: 12px; line-height: 1.55; }
  .link-banner.warn { color: #fdba74; background: rgba(245,158,11,.12); }
  .link-banner.err { color: #fda4af; background: rgba(239,68,68,.12); }
  .pill.warn { background: rgba(245, 158, 11, 0.18); color: var(--orange); }
  .pill.err { background: rgba(239, 68, 68, 0.18); color: var(--red); }
  .bar { height: 9px; border-radius: 999px; background: var(--barbg); overflow: hidden; margin-bottom: 8px; }
  .bar-fill {
    height: 100%; border-radius: 999px;
    background: linear-gradient(90deg, #0ea5e9, #38bdf8);
    transition: width 0.35s ease;
  }
  .bar-fill.warn { background: linear-gradient(90deg, #f59e0b, #fbbf24); }
  .bar-fill.err { background: linear-gradient(90deg, #dc2626, #f87171); }
  .meta-row { display: flex; justify-content: space-between; font-size: 11.5px; color: var(--muted); margin-bottom: 12px; font-variant-numeric: tabular-nums; }
  .proj-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .sub {
    background: var(--subcard);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 10px 11px;
  }
  .sub-label { font-size: 11px; color: var(--muted); }
  .sub-val { font-size: 17px; font-weight: 700; margin: 3px 0 2px; font-variant-numeric: tabular-nums; }
  .sub-note { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }
  .health-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 12px; }
  .h-tile {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 11px;
  }
  .h-lbl { font-size: 11px; color: var(--muted); margin-bottom: 5px; }
  .h-val { font-size: 16px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .h-sub { font-size: 10.5px; color: var(--muted); margin-top: 5px; font-variant-numeric: tabular-nums; }
  .mini-bar { height: 4px; border-radius: 999px; background: var(--barbg); overflow: hidden; margin-top: 6px; }
  .mini-fill { height: 100%; border-radius: 999px; }
  .u-row { margin-bottom: 12px; }
  .u-row:last-child { margin-bottom: 0; }
  .u-top { display: flex; align-items: center; gap: 7px; margin-bottom: 6px; font-size: 13.5px; }
  .u-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
  .u-name { font-weight: 600; }
  .u-spacer { flex: 1; }
  .u-today {
    font-size: 11.5px; font-variant-numeric: tabular-nums;
    padding: 2px 8px; border-radius: 999px;
    background: var(--subcard); color: var(--muted);
  }
  .u-today.active { color: var(--text); }
  .u-exp {
    font-size: 10.5px; font-weight: 600; font-variant-numeric: tabular-nums;
    padding: 2px 7px; border-radius: 999px;
    background: rgba(56, 189, 248, 0.14); color: var(--accent);
  }
  .u-exp.perm { background: rgba(148, 163, 184, 0.14); color: var(--muted); }
  .u-exp.soon { background: rgba(245, 158, 11, 0.18); color: var(--orange); }
  .u-exp.off { background: rgba(239, 68, 68, 0.18); color: var(--red); }
  .u-row.off { opacity: 0.58; }
  .exp-alert {
    font-size: 11.5px; font-weight: 600; color: var(--orange);
    background: rgba(245, 158, 11, 0.12); border-radius: 9px;
    padding: 7px 10px; margin-bottom: 10px; line-height: 1.45;
  }
  .u-cycle { font-size: 13.5px; font-weight: 700; font-variant-numeric: tabular-nums; min-width: 74px; text-align: right; }
  .u-bar { height: 6px; border-radius: 999px; background: var(--barbg); overflow: hidden; }
  .u-fill { height: 100%; border-radius: 999px; transition: width 0.35s ease; }
  .footer { text-align: center; font-size: 11.5px; color: var(--muted); margin-top: 8px; font-variant-numeric: tabular-nums; }
  .u-row,.u-bar,.u-fill { display: block; }
  .u-top { flex-wrap: wrap; }
  .u-cycle { min-width: 68px; }
  .card-head, .big-row, .meta-row { gap: 6px; flex-wrap: wrap; }
  .bar-fill,.mini-fill { width: 0; }
  #memBar { background: #38bdf8; }
  #diskBar { background: #a855f7; }
  .times { font-size: 12px; line-height: 1.65; font-variant-numeric:tabular-nums; }
  .times div { display:flex; justify-content:space-between; gap:4px; flex-wrap: wrap; }
  .times small { font-weight:normal; font-size:11px; color:var(--muted); }
  .times .card-head { margin-bottom: 4px; }
  .forecast, .warning { font-size: 12px; line-height:1.55; font-weight:600; }
  .forecast { color:var(--accent); margin-top:10px; }
  .forecast.warn,.warning { color:#fdba74; }
  .forecast.err { color:#fda4af; }
  #notice { margin:0 0 12px; }
  @media (prefers-color-scheme: light) {
    .pill.ok { color: #166534; }
    .link-banner.err, .pill.err { color: #991b1b; }
    .link-banner.warn, .pill.warn { color: #92400e; }
    .forecast.warn,.warning { color:#92400e; }
    .forecast.err { color:#b91c1c; }
  }
  @media (max-width:360px) {
    body { padding-left:10px; padding-right:10px; }
    .card { padding:12px; }
    .link-grid .sub { padding: 8px 3px; }
    .link-grid .h-val { font-size: 12px; }
    .link-grid, .health-grid, .proj-grid, .u-top { gap:5px; }
    .h-tile { padding:9px 6px; }
    .sub { padding:8px; }
    .sub-val, .h-val { font-size:14px; }
    .big-num { font-size:24px; }
    .btn { padding:9px; }
    h1 { font-size:16px; }
  }
</style>
</head>
<body>
  <div class="header">
    <div class="title-wrap">
      <div id="statusDot" class="dot warn"></div>
      <div>
        <h1 id="serverTitle">VPS</h1>
        <div class="subtitle" id="serverSubtitle"></div>
      </div>
    </div>
    <button class="btn" id="refreshBtn">↻ 刷新</button>
  </div>

  <div id="notice" class="warning" role="status" hidden></div>
  <section class="card" aria-label="连接与链路质量">
    <div class="card-head"><span>连接与链路质量</span><span id="linkPill" class="pill">采集中</span></div>
    <div class="link-grid">
      <div class="sub">
        <div class="h-lbl">看板往返</div>
        <div id="rttVal" class="h-val">—</div>
        <div id="rttNote" class="h-sub">等待响应</div>
      </div>
      <div class="sub">
        <div class="h-lbl">443 双栈</div>
        <div id="splitVal" class="h-val">—</div>
        <div id="splitNote" class="h-sub">—</div>
      </div>
      <div class="sub">
        <div class="h-lbl">服务端重传</div>
        <div id="retVal" class="h-val">—</div>
        <div id="retNote" class="h-sub">—</div>
      </div>
    </div>
    <div id="linkBanner" class="link-banner" role="status" hidden></div>
  </section>
  <div class="card">
    <div class="card-head">
      <span id="quotaHeader">双向流量</span>
      <span id="daysLeft">加载中…</span>
    </div>
    <div class="big-row">
      <div><span class="big-num" id="usedGib">--</span><span class="big-unit" id="quotaGib">/ — GiB</span></div>
      <span class="pill" id="pctPill">--%</span>
    </div>
    <div class="bar"><div class="bar-fill" id="quotaBar"></div></div>
    <div class="meta-row">
      <span id="remGib">剩余 -- GiB</span>
      <span id="cycleRange">--</span>
    </div>
    <div class="proj-grid">
      <div class="sub">
        <div class="sub-label">周期末预测（日均）</div>
        <div class="sub-val" id="projCycle">--</div>
        <div class="sub-note" id="projCycleSub">--</div>
      </div>
      <div class="sub">
        <div class="sub-label">近 3 天趋势预测</div>
        <div class="sub-val" id="projTrend">--</div>
        <div class="sub-note" id="projTrendSub">--</div>
      </div>
    </div>
    <div id="forecast" class="forecast" role="status">等待预测数据</div>
  </div>

  <div class="health-grid">
    <div class="h-tile">
      <div class="h-lbl" id="xrayLbl">Xray 状态</div>
      <div class="h-val" id="connsVal">--</div>
      <div class="h-sub" id="uptimeVal">运行 --</div>
    </div>
    <div class="h-tile">
      <div class="h-lbl">内存</div>
      <div class="h-val" id="memPct">--%</div>
      <div class="mini-bar"><div class="mini-fill" id="memBar"></div></div>
      <div class="h-sub" id="memSub">--</div>
    </div>
    <div class="h-tile">
      <div class="h-lbl">磁盘 / 负载</div>
      <div class="h-val" id="diskPct">--%</div>
      <div class="mini-bar"><div class="mini-fill" id="diskBar"></div></div>
      <div class="h-sub" id="loadSub">负载 --</div>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <span>成员用量与有效期 · 按本周期排名</span>
      <span id="todayAll">今日合计 --</span>
    </div>
    <div id="expAlert" class="exp-alert" role="status" hidden></div>
    <div id="usersList">加载中…</div>
  </div>

  <div class="card times">
    <div class="card-head"><span>数据时间 · <span id="timeZone"></span></span><small>代理约每分钟采集</small></div>
    <div>代理读取<span id="readTime">—</span></div>
    <div>计数落盘<span id="savedTime">—</span></div>
    <div>线路计量<span id="meterTime">—</span></div>
  </div>
  <div class="footer" id="footerTime">更新中…（每 30 秒自动刷新）</div>
<script>
"use strict";
const el = id => document.getElementById(id);
const put = (id, value) => { el(id).textContent = value; };
const colors = ["#38bdf8", "#22c55e", "#a855f7", "#f59e0b", "#ec4899"];
const valid = Number.isFinite;
const fixed = (v, digits = 0, suffix = "") => valid(v) ? v.toFixed(digits) + suffix : "—";
function bytes(v) {
  if (!valid(v)) return "—";
  let units = ["B","KiB","MiB","GiB","TiB"], i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return fixed(v, i ? 2 : 0, " " + units[i]);
}
function duration(s) {
  if (!valid(s)) return "—";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? d + "天" + h + "小时" : (h ? h + "小时" : "") + m + "分";
}
let timeZone = "Asia/Shanghai";
function cst(ts) {
  return valid(ts) ? new Date(ts * 1000).toLocaleString("sv-SE", {timeZone}).slice(5) : "—";
}
function showTime(id, t, state) {
  const status = {ok:"", stale:" · 已过期", clock:" · 时间异常", missing:" · 暂缺"};
  put(id, cst(t) + (status[state] || ""));
  el(id).className = state === "ok" ? "" : "warning";
}
function fill(id, pct) {
  el(id).style.width = (valid(pct) ? Math.max(0,Math.min(100,pct)) : 0) + "%";
}
function cell(parent, cls, label) {
  const x = document.createElement("span");
  x.className = cls;
  if (label !== undefined) x.textContent = label;
  parent.appendChild(x);
  return x;
}
function members(data) {
  const users = [...data.users].sort((a,b) => (b.cycle_bytes ?? -1) - (a.cycle_bytes ?? -1));
  const max = Math.max(1,users[0]?.cycle_bytes || 0);
  const all = data.today_bytes ?? (users.length && users.every(u => valid(u.today_bytes))
      ? users.reduce((sum,u) => sum + u.today_bytes,0) : null);
  put("todayAll", "今日合计 " + bytes(all));
  const list = el("usersList");
  list.textContent = users.length ? "" : "暂无成员用量";
  const expNotices = [];
  users.forEach((u,i) => {
    const name = data.meta?.member_labels?.[String(u.member_id)] || "其他成员";
    const off = u.expiry_state === "disabled";
    const row = cell(list,"u-row" + (off ? " off" : ""));
    const top = cell(row,"u-top");
    const color = off ? "#64748b" : colors[i % colors.length];
    cell(top,"u-dot").style.backgroundColor = color;
    cell(top,"u-name",name);
    if (u.expiry_state === "permanent") {
      cell(top,"u-exp perm","永久");
    } else if (u.expiry_state === "disabled") {
      cell(top,"u-exp off","已停用");
      expNotices.push(name + "已到期停用");
    } else if (u.expiry_state === "expiring_soon") {
      const txt = u.expiry_days_left === 0 ? "今日到期" : "剩 " + u.expiry_days_left + " 天";
      const badge = cell(top,"u-exp soon",txt);
      if (u.expires_date) badge.title = u.expires_date + " 23:59 到期";
      expNotices.push(name + (u.expiry_days_left === 0 ? "今日到期" : "剩余 " + u.expiry_days_left + " 天") + (u.expires_date ? "（" + u.expires_date + "）" : ""));
    } else if (u.expiry_state === "active" && valid(u.expiry_days_left)) {
      const badge = cell(top,"u-exp","剩 " + u.expiry_days_left + " 天");
      if (u.expires_date) badge.title = u.expires_date + " 23:59 到期";
    }
    cell(top,"u-spacer");
    cell(top,"u-today" + (u.today_bytes > 0 ? " active" : ""), "今日 " + bytes(u.today_bytes));
    cell(top,"u-cycle",bytes(u.cycle_bytes));
    const bar = cell(cell(row,"u-bar"),"u-fill");
    bar.style.width = (u.cycle_bytes > 0 ? Math.max(1,u.cycle_bytes/max*100) : 0) + "%";
    bar.style.backgroundColor = color;
  });
  put("expAlert", expNotices.length ? "有效期提示：" + expNotices.join(" · ") : "");
  el("expAlert").hidden = !expNotices.length;
}
function linkMessage(label, level, text = "") {
  put("linkPill",label);
  el("linkPill").className = "pill " + level;
  put("linkBanner",text);
  el("linkBanner").className = "link-banner " + level;
  el("linkBanner").hidden = !text;
}
function renderLink(h, fresh, ms) {
  const state = h.link_state, ret = h.tcp_retrans_pct, net = h.net_rx_mib_5m;
  const split = valid(h.conns_443_v6) && valid(h.conns_443_v4);
  const total = split ? h.conns_443_v6 + h.conns_443_v4 : h.conns_443;
  const windowLabel = h.link_window_secs ? "近 " + Math.max(1,Math.round(h.link_window_secs/60)) + " 分钟" : "";
  put("rttVal",ms + " ms");
  put("rttNote",ms < 600 ? "顺畅" : ms <= 1800 ? "偏慢" : "高延迟");
  put("splitVal",split ? "v6 " + h.conns_443_v6 + " · v4 " + h.conns_443_v4 : fixed(total,0," 连接"));
  put("splitNote",!valid(total) ? "—" : total ? "共 " + total + " 活跃" : "当前空闲");
  put("retVal",valid(ret) ? fixed(ret,2,"%") : state === "warming_up" ? "采集中" : state ? "空闲" : "—");
  put("retNote",(windowLabel || "—") + (net >= 10 ? " · 净入 +" + fixed(net,1,"M") : ""));
  if (!fresh) return linkMessage("快照过期","warn","服务端数据已过期，当前链路状态待确认");
  if (h.xray_active === false) return linkMessage("连接受阻","err","Xray 服务异常，请检查服务状态");
  const serviceNote = h.xray_active === true ? " —— Xray 服务在线，非服务器宕机" : "";
  const loss = valid(ret) ? windowLabel + "重传 " + fixed(ret,2,"%") : "";
  const inbound = valid(net) ? "净入站 +" + fixed(net,1," MiB / 5 分钟") +
      (valid(h.rx_tx_ratio) ? " · " + fixed(h.rx_tx_ratio,1,"x") : "") : "";
  const details = [loss,inbound].filter(Boolean).join(" · ");
  if (state === "attack_suspected")
    return linkMessage("疑似攻击/清洗","err","疑似 链路受攻击或流量清洗" + (details ? "（"+details+"）" : "") + serviceNote);
  if (state === "degraded")
    return linkMessage("链路降级","warn","跨境链路丢包/重传偏高" + (loss ? "（"+loss+"）" : "") + serviceNote);
  if (state === "inbound_anomaly")
    return linkMessage("入站异常","warn","检测到单向入站流量偏高" + (inbound ? "（"+inbound+"）" : "") + serviceNote);
  if (ms >= 600) return linkMessage("响应偏慢","warn",ms < 1200 ? "" :
      "当前看板访问延迟偏高（" + ms + " ms），可能存在本地或跨境网络抖动" + serviceNote);
  if (state === "normal" && h.xray_active === true) return linkMessage("链路顺畅","ok");
  linkMessage(state === "warming_up" ? "采集中" : "待确认","");
}
function render(d, ms) {
  const meta = d.meta || {};
  timeZone = meta.timezone || "Asia/Shanghai";
  put("timeZone",timeZone);
  document.title = meta.title || "VPS";
  put("serverTitle", document.title);
  put("serverSubtitle", meta.subtitle || "");
  put("quotaHeader", meta.reset_label || "双向流量");
  const h = d.health, q = d.quota, a = q.alert_gib;
  showTime("readTime",d.collected_at,d.collection);
  showTime("savedTime",d.persisted_at,d.persistence);
  showTime("meterTime",q.metered_at,d.meter);
  const fresh = d.collection === "ok";
  renderLink(h, fresh, ms);
  const notices = [];
  if (!fresh) notices.push("代理数据未及时更新，仅供参考");
  if (d.persistence !== "ok") notices.push("计数落盘时间异常或缺失");
  if (d.meter !== "ok") notices.push("线路计量未及时更新");
  if (d.gap || q.complete === false) notices.push("统计有缺口，数值可能偏低");
  if (q.complete == null) notices.push("计量完整性未知");
  const currentAlert = notices.length > 0 || /\b(warn|err)\b/.test(el("linkPill").className);
  if (d.historical_gap) notices.push("有历史采集缺口，成员累计用量可能偏低");
  put("notice",notices.join(" · "));
  el("notice").hidden = !notices.length;
  const tier = q.alert_level === 3 ? " err" : a > 0 ? " warn" : "";
  el("statusDot").className = "dot" + (fresh && h.xray_active === false ? " err" :
      (h.xray_active !== true || currentAlert ? " warn" : tier));
  const label = q.alert_level === 3 ? "接近配额" : q.alert_level === 2 ? "用量偏高" : "留意用量";
  const missing = !valid(q.proj_cycle_gib) || !valid(q.proj_trend_gib);
  const estimate = valid(q.proj_high_gib) ?
      (missing ? "可用预测 " : "较高预测 ") + fixed(q.proj_high_gib,1," GiB") : "周期末预测暂缺";
  put("forecast",estimate + (a ? " · 已达 " + a + " GiB · " + label : ""));
  el("forecast").className = "forecast" + tier;
  put("daysLeft",valid(q.days_left) ? "距重置 " + q.days_left + " 天" : "重置时间待更新");
  put("usedGib",fixed(q.used_gib,2));
  put("quotaGib","/ " + fixed(q.quota_gib,0," GiB"));
  put("pctPill",fixed(q.pct,2,"%"));
  const usage = q.pct >= 85 ? " err" : q.pct >= 65 ? " warn" : "";
  el("pctPill").className = "pill" + usage;
  el("quotaBar").className = "bar-fill" + usage;
  fill("quotaBar",q.pct);
  put("remGib","剩余 " + fixed(q.remaining_gib,2," GiB"));
  put("cycleRange",q.cycle_start && q.cycle_end ? q.cycle_start.slice(5) + " → " + q.cycle_end.slice(5) : "—");
  put("projCycle",fixed(q.proj_cycle_gib,1," GiB"));
  put("projTrend",fixed(q.proj_trend_gib,1," GiB"));
  put("projCycleSub",fixed(q.proj_pct,1,"%") + " · " + fixed(q.avg_daily_gib,2," GiB/天"));
  put("projTrendSub",fixed(q.proj_trend_pct,1,"%") + " · " + fixed(q.trend_daily_gib,2," GiB/天"));
  put("xrayLbl",!fresh || h.xray_active === null ? "Xray 待确认" : (h.xray_active ? "Xray 在线" : "Xray 异常"));
  put("connsVal",fixed(h.conns_443,0," 连接"));
  put("uptimeVal","运行 " + duration(h.uptime_secs));
  const mem = h.mem_total_mb > 0 && valid(h.mem_used_mb) ? 100*h.mem_used_mb/h.mem_total_mb : null;
  fill("memBar",mem);
  put("memPct",fixed(mem,0,"%"));
  put("memSub",fixed(h.mem_used_mb) + "/" + fixed(h.mem_total_mb,0," MiB"));
  put("diskPct",fixed(h.disk_pct,0,"%"));
  fill("diskBar",h.disk_pct);
  put("loadSub","负载 " + fixed(h.load1,2));
  members(d);
}
let busy = false, hasSnapshot = false;
async function loadData() {
  if (busy) return;
  busy = true;
  const ctrl = new AbortController();
  const timeout = setTimeout(() => ctrl.abort(),8000);
  el("refreshBtn").disabled = true;
  put("refreshBtn","刷新中");
  try {
    const start = performance.now();
    const r = await fetch("/api/status",{cache:"no-store",credentials:"omit",signal:ctrl.signal});
    if (!r.ok) throw Error();
    const data = await r.json();
    render(data,Math.round(performance.now() - start));
    hasSnapshot = true;
    put("footerTime","每 30 秒读取最新快照 · 计数每 15 分钟落盘");
  } catch (_) {
    put("rttVal","超时");
    put("rttNote","超时/中断");
    linkMessage("连接受阻","err","未能通过代理读取最新快照（请检查本地网络、代理开关或跨境链路）" +
                (hasSnapshot ? "；下方为上次缓存数据" : "；暂无缓存数据"));
    el("statusDot").className = "dot warn";
    put("xrayLbl","Xray 待确认");
    put("footerTime","请检查代理连接，稍后重试");
  } finally {
    clearTimeout(timeout);
    el("refreshBtn").disabled = false;
    put("refreshBtn","↻ 刷新");
    busy = false;
  }
}
el("refreshBtn").addEventListener("click",loadData);
document.addEventListener("visibilitychange",() => { if (!document.hidden) loadData(); });
loadData();
setInterval(() => { if (!document.hidden) loadData(); },30000);
</script>
</body>
</html>
""".encode("utf-8")


def content_hash(tag):
    blob = HTML.split(b"<" + tag + b">", 1)[1].split(b"</" + tag + b">", 1)[0]
    return "'sha256-" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii") + "'"


CSP = ("default-src 'none'; base-uri 'none'; object-src 'none'; "
       "form-action 'none'; frame-ancestors 'none'; connect-src 'self'; "
       "style-src " + content_hash(b"style") + "; script-src " + content_hash(b"script"))


def number(v, maximum=10**15):
    if type(v) in (int, float) and 0 <= v <= maximum and math.isfinite(v):
        return v
    return None


def iso_date(v):
    if isinstance(v, str) and len(v) == 10:
        try:
            return date.fromisoformat(v).isoformat()
        except ValueError:
            pass
    return None


def timestamp(v):
    return int(v) if number(v, 4102444800) is not None and v >= 1577836800 else None


def age_status(stamp, now, ttl):
    if stamp is None:
        return "missing"
    if stamp > now + 60:
        return "clock"
    return "stale" if now - stamp > ttl else "ok"


def project(s, now, cfg=None):
    """Construct a new response, never echo snapshot objects or free text."""
    if not isinstance(s, dict) or not any(k in s for k in ("collected_at", "quota", "health")):
        raise ValueError("no data")
    cfg = CONFIG if cfg is None else validated(cfg)
    billing = cfg["billing"]
    zone = cfg["display_timezone"]
    local = dt.datetime.fromtimestamp(now, dt.timezone.utc).replace(
        hour=0, minute=0, second=0).astimezone(ZoneInfo(zone))
    reset = (f"每月 {billing['reset_day_utc']} 日 {local:%H:%M}" if local.date() ==
             dt.datetime.fromtimestamp(now, dt.timezone.utc).date()
             else f"每月 {billing['reset_day_utc']} 日 00:00 UTC")
    meta = {"title": cfg["server_title"], "subtitle": cfg["server_subtitle"],
            "timezone": zone, "reset_label": f"双向流量 · {reset} 重置",
            "member_labels": {str(m["member_id"]): m["label"] for m in cfg["members"]}}
    col = timestamp(s.get("collected_at"))
    saved = timestamp(s.get("persisted_at"))
    h = s.get("health") if isinstance(s.get("health"), dict) else {}
    health = {k: number(h.get(k)) for k in
              ("load1", "uptime_secs", "mem_used_mb", "mem_total_mb", "disk_pct", "conns_443")}
    health["xray_active"] = h.get("xray_active") if type(h.get("xray_active")) is bool else None
    for key, low, high in (("conns_443_v4", 0, 100000), ("conns_443_v6", 0, 100000),
                           ("link_window_secs", 1, 3600), ("tcp_out_segs", 0, 10**12)):
        v = h.get(key)
        health[key] = v if type(v) is int and low <= v <= high else None
    health["tcp_retrans_pct"] = number(h.get("tcp_retrans_pct"), 100)
    health["net_rx_mib_5m"] = number(h.get("net_rx_mib_5m"), 10**7)
    health["rx_tx_ratio"] = number(h.get("rx_tx_ratio"), 10000)
    state = h.get("link_state")
    health["link_state"] = state if state in (
        "warming_up", "normal", "degraded", "inbound_anomaly", "attack_suspected") else None
    src = s.get("quota") if isinstance(s.get("quota"), dict) else {}
    metered = timestamp(src.get("metered_at"))
    quota = {k: number(src.get(k)) for k in
             ("days_left", "quota_gib", "used_gib", "remaining_gib", "pct",
              "avg_daily_gib", "trend_daily_gib", "proj_cycle_gib", "proj_trend_gib",
              "proj_pct", "proj_trend_pct")}
    for k in ("cycle_start", "cycle_end"):
        quota[k] = iso_date(src.get(k))
    quota["metered_at"] = metered
    quota["complete"] = src.get("complete") if type(src.get("complete")) is bool else None
    forecasts = [v for v in (quota["proj_cycle_gib"], quota["proj_trend_gib"],
                              number(src.get("proj_high_gib"))) if v is not None]
    high = max(forecasts, default=None)
    quota["proj_high_gib"] = high
    tiers = billing["alert_tiers_gib"]
    peak = max((v for v in (high, quota["used_gib"]) if v is not None), default=None)
    alert = next((n for n in reversed(tiers) if peak is not None and peak >= n), 0)
    quota["alert_gib"] = alert if peak is not None else None
    quota["alert_level"] = min(3, tiers.index(alert) + 1) if alert else 0
    users = []
    raw = s.get("users")
    if isinstance(raw, list):
        for u in raw[:64]:
            if not isinstance(u, dict):
                continue
            mid = u.get("member_id")
            emode = u.get("expiry_mode")
            estate = u.get("expiry_state")
            edays = u.get("expiry_days_left")
            users.append({
                "member_id": mid if type(mid) is int and 1 <= mid <= 64 else None,
                "today_bytes": number(u.get("today_bytes")),
                "cycle_bytes": number(u.get("cycle_bytes")),
                "expiry_mode": emode if emode in ("permanent", "expires") else None,
                "expires_date": iso_date(u.get("expires_date")),
                "expiry_days_left": edays if type(edays) is int and 0 <= edays <= 36500 else None,
                "expiry_state": estate if estate in ("permanent", "active", "expiring_soon", "disabled") else None,
            })
    gaps = s.get("gaps")
    known = billing["known_historical_gaps"]
    prior = isinstance(gaps, list) and any(g in known for g in gaps)
    current = any(g not in known for g in gaps) if isinstance(gaps, list) else bool(gaps)
    return {"meta": meta, "collected_at": col, "persisted_at": saved,
            "collection": age_status(col, now, 180),
            "persistence": age_status(saved, now, 1200),
            "meter": age_status(metered, now, 900),
            "historical_gap": prior,
            "gap": bool(current or (s.get("gap") and not prior) or s.get("stale")),
            "today_bytes": number(s.get("today_bytes")), "health": health,
            "quota": quota, "users": users}


def read_snapshot(path=SNAPSHOT):
    # A single open file descriptor survives atomic replacement by the producer.
    folder = os.path.dirname(path)
    parent = os.stat(folder, follow_symlinks=False)
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or
            parent.st_gid != os.getegid() or stat.S_IMODE(parent.st_mode) != 0o750):
        raise PermissionError("invalid directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != os.getegid()
                or stat.S_IMODE(info.st_mode) != 0o640 or info.st_nlink != 1
                or not 0 < info.st_size <= MAX_SIZE):
            raise PermissionError("invalid snapshot")
        body = os.read(fd, MAX_SIZE + 1)
    finally:
        os.close(fd)
    if len(body) != info.st_size:
        raise ValueError("invalid length")
    return project(json.loads(body), time.time())


class Viewer(http.server.BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def respond(self, status, body=b"", mime="text/plain"):
        self.close_connection = True
        self.send_response_only(status)
        for k, v in (
            ("Content-Type", mime + "; charset=utf-8"),
            ("Content-Length", str(len(body))),
            ("Connection", "close"),
            ("Cache-Control", "no-store, max-age=0"),
            ("Content-Security-Policy", CSP),
            ("Referrer-Policy", "no-referrer"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        ):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        self.respond(code)

    def allowed(self):
        # Xray enforces the owner identity. Host / origin checks do not authenticate local clients.
        if self.client_address[0] != HOST:
            return False
        if any(len(self.headers.get_all(h, [])) > 1 for h in
               ("Host", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Dest")):
            return False
        name = self.headers.get("Host", "").strip().lower().removesuffix(":80")
        if name not in ALLOWED_HOSTS:
            return False
        origin = self.headers.get("Origin")
        if origin and origin.lower() not in ("http://" + name, "http://" + name + ":80"):
            return False
        return (self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin") and
                self.headers.get("Sec-Fetch-Dest", "empty") in ("empty", "document"))

    def do_GET(self):
        if not self.allowed():
            return self.respond(403)
        path = self.path.partition("?")[0]
        if path == "/":
            return self.respond(200, HTML, "text/html")
        if path != "/api/status":
            return self.respond(404)
        try:
            data = json.dumps(read_snapshot(), allow_nan=False, separators=(",", ":")).encode()
        except (OSError, ValueError, RecursionError, OverflowError):
            return self.respond(503, b'{"error":"snapshot_unavailable"}', "application/json")
        return self.respond(200, data, "application/json")

    do_HEAD = do_GET


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 12

    def server_bind(self):
        # No getfqdn() or NSS dependency inside the sandbox.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def handle_error(self, request, client_address):
        pass


def check_sandbox():
    # Invalid descriptor, no destination. EPERM instead of EBADF proves the connect
    # syscall filter is active without opening a socket or contacting a service.
    import ctypes
    import errno
    libc = ctypes.CDLL(None, use_errno=True)
    denied = libc.connect(-1, None, 0) == -1 and ctypes.get_errno() == errno.EPERM
    hidden = not any(os.path.exists(path) for path in
                     ("/usr/local/etc/xray", "/etc/vps-local-tls", "/run/systemd/private",
                      "/etc/ssh", "/root/vps-keys", "/etc/xray-users",
                      "/usr/local/sbin/xray-expiry-ctl.py", "/usr/local/sbin/xray-stats-collect.py"))
    if not (denied and hidden and os.geteuid() > 0 and os.getegid() > 0):
        raise SystemExit("dashboard sandbox validation failed")


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--check-sandbox"]:
        check_sandbox()
    else:
        with Server((HOST, PORT), Viewer) as server:
            server.serve_forever()

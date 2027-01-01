#!/usr/bin/env python3
"""VPS aggregate accounting. Reads cumulative counters and never clears Xray."""
import argparse
import contextlib
import copy
import fcntl
import grp
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import calendar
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
                or (os.geteuid() == 0 and info.st_uid != 0)):
            raise PermissionError("unsafe_config")
        raw = os.read(fd, 32769)
        if len(raw) != info.st_size:
            raise ValueError("config_length")
    finally:
        os.close(fd)
    return validated(json.loads(raw))


CONFIG = load_config()
BILLING = CONFIG["billing"]
XRAY = CONFIG["xray"]
PATHS = CONFIG["paths"]
CST = ZoneInfo(CONFIG["display_timezone"])
UTC = dt.timezone.utc
PST = ZoneInfo(CONFIG["server_timezone"])
DIR = PATHS["stats_dir"]
DATA = DIR + "/usage.json"
LOCK = DIR + "/usage.lock"
RUNDIR = PATHS["run_dir"]
LINK_FILE = RUNDIR + "/link.json"
MARKER = RUNDIR + "/generation"
PUBDIR = PATHS["public_dir"]
PUBLIC = PATHS["public_snapshot"]
EXPIRY = PATHS["expiry_dir"] + "/expiry.json"
API_ADDR = XRAY["api_addr"]
USER_LABELS = {m["id"]: m["label"] for m in CONFIG["members"]}
MEMBERS = {m["id"]: m["member_id"] for m in CONFIG["members"]}
GIB = 1 << 30
QUOTA = BILLING["quota_gib"]
RESET_DAY = BILLING["reset_day_utc"]


def check(condition, code):
    if not condition:
        raise ValueError(code)

def number(x):
    check(type(x) is int and x >= 0, "bad_count")
    return x

def stamp(t):
    return dt.datetime.fromtimestamp(t, CST).strftime("%Y-%m-%d %H:%M:%S %Z")

def fmt_bytes(b):
    for u in ("B","KiB","MiB","GiB","TiB"):
        if b < 1024 or u == "TiB":
            return ("%d B" % b) if u == "B" else "%.2f %s" % (b,u)
        b /= 1024

def bounds(now, reset_day=None):
    day = RESET_DAY if reset_day is None else reset_day
    check(type(day) is int and 1 <= day <= 31, "reset_day")
    today = dt.datetime.fromtimestamp(now, UTC).date()

    def boundary(month):
        return month.replace(day=min(day, calendar.monthrange(month.year, month.month)[1]))

    current = boundary(today)
    if current > today:
        return boundary(today.replace(day=1) - dt.timedelta(days=1)), current
    return current, boundary(today.replace(day=1) + dt.timedelta(days=32))


def midnight(day):
    return int(dt.datetime.combine(day,dt.time(),tzinfo=UTC).timestamp())

def run(args, timeout=5):
    p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    check(p.returncode==0, "source_failed")
    return p.stdout

def forecast(used, elapsed, left, recent):
    rate = used/elapsed if elapsed > 0 else None
    p = used + rate*left if rate is not None else None
    q = used + recent*left if recent is not None else None
    good = [x for x in (p,q) if x is not None]
    high = max(good) if good else None
    level = max((t for t in BILLING["alert_tiers_gib"] if max([used]+good) >= t),default=0)
    if len(good)<2 and level==0:
        level=None
    def rnd(x,digits=1):
        return None if x is None else round(x,digits)
    return dict(avg_daily_gib=rnd(rate,2), proj_cycle_gib=rnd(p),
                proj_pct=rnd(p*100/QUOTA if p is not None else None),
                trend_daily_gib=rnd(recent,2), proj_trend_gib=rnd(q),
                proj_trend_pct=rnd(q*100/QUOTA if q is not None else None),
                proj_high_gib=rnd(high),alert_gib=level,warning=bool(level))

def localtime(item):
    wall=dt.datetime(**item["date"], **item.get("time",{}))
    a,b=(wall.replace(tzinfo=PST,fold=f).astimezone(UTC) for f in (0,1))
    check(a==b,"meter_dst_ambiguous")
    return int(a.timestamp())

def meter(iface, now, cp):
    # vnStat 2.9 stores wall-clock hours in the server's local zone.
    check(iface["name"]==CONFIG["interface"],"interface")
    at=localtime(iface["updated"])
    check(-60<=now-at<=900,"meter_stale")
    start,end=bounds(now)
    start_ts=midnight(start)
    check(start_ts < at <= now+5,"meter_outside_cycle")
    prev=cp.get("meter",{})
    check(at>=prev.get("at",0),"meter_backwards")
    tr=iface["traffic"]
    total=[number(tr["total"][key]) for key in ("rx","tx")]
    check(all(n>=old for n,old in zip(total,prev.get("total",[]))),"meter_decrease")
    hours={}
    for item in tr["hour"]:
        try:
            ts=localtime(item)
        except ValueError:
            continue
        check(ts%3600==0 and ts not in hours,"meter_duplicate")
        hours[ts]=[number(item[k]) for k in ("rx","tx")]
    edge=at//3600*3600
    # Exclude the current partial hour. Do not fill a missing hour with zero.
    recent=[hours.get(t) for t in range(edge-72*3600,edge,3600)]
    trend=sum(map(sum,recent))/3/GIB if all(x is not None for x in recent) else None
    partial = False
    base = (0, 0)
    if BILLING["initial_cycle_start"] == str(start):
        anchor = [0, 0]
        base = (BILLING["initial_baseline_rx_bytes"], BILLING["initial_baseline_tx_bytes"])
    elif localtime(iface["created"]) > start_ts:
        check(localtime(iface["created"]) <= at, "meter_creation")
        partial = True
        anchor = [0, 0]
        gaps = cp.setdefault("gaps", [])
        if "vnstat_mid_cycle_init" not in gaps:
            gaps.append("vnstat_mid_cycle_init")
    elif prev.get("cycle") == str(start):
        anchor = prev["anchor"]
    else:
        required=range(start_ts,edge+(1 if at>edge else 0),3600)
        check(all(t in hours for t in required),"meter_start_gap")
        # A DB write exactly on the hour may also contain the new partial bucket.
        chosen=[v for t,v in hours.items() if start_ts<=t<=edge]
        check(bool(chosen),"meter_empty")
        anchor=[number(total[i]-sum(v[i] for v in chosen)) for i in (0,1)]
        base=(0,0)
    rx,tx=(number(x-y) for x,y in zip(total,anchor))
    elapsed=(at-start_ts)/86400
    left=(midnight(end)-at)/86400
    used=(rx+tx+sum(base))/GIB
    q=dict(cycle_start=str(start),cycle_end=str(end),days_left=math.ceil(left),
           vn_rx_bytes=rx,vn_tx_bytes=tx,baseline_bytes=sum(base),
           rx_bytes=rx+base[0],tx_bytes=tx+base[1],used_gib=round(used,2),
           quota_gib=float(QUOTA),remaining_gib=round(max(0,QUOTA-used),2),
           pct=round(used*100/QUOTA,2),metered_at=at,trend_end=edge,
           complete=trend is not None and not partial)
    q.update(forecast(used,elapsed,left,trend))
    cp["meter"]=dict(cycle=str(start),at=at,anchor=anchor,total=total)
    return q

def quota(now,cp):
    raw=json.loads(run(["/usr/bin/vnstat","-i",CONFIG["interface"],"--json","h","0"]))
    return meter(raw["interfaces"][0],now,cp)

def validate_name(u):
    # No IDs, addresses or unbounded labels in accounting data.
    check(isinstance(u,str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,29}",u)
          and not re.fullmatch(r"[a-fA-F0-9]{8,}",u),"unsafe_counter_name")
    return u

def parse(raw):
    stats=json.loads(raw).get("stat")
    check(isinstance(stats,list),"no_counters")
    result={}
    for item in stats:
        parts=item["name"].split(">>>")
        check(len(parts)==4 and parts[0]=="user" and parts[2]=="traffic","bad_counter")
        user=validate_name(parts[1])
        direction={"uplink":"up","downlink":"down"}[parts[3]]
        values=result.setdefault(user,{})
        check(direction not in values,"duplicate_counter")
        val=item["value"]
        if isinstance(val,str) and val.isdecimal():
            val=int(val)
        values[direction]=number(val)
    check(bool(result),"no_counters")
    return result

def process():
    pid=int(run(["systemctl","show",XRAY["unit"],"--property=MainPID","--value"],2))
    check(pid>0,"xray_inactive")
    with open("/proc/%d/stat"%pid) as f:
        ticks=int(f.read().rsplit(")",1)[1].split()[19])
    return [pid,ticks]

def sample():
    proc=process()
    raw=run([XRAY["binary_path"],"api","statsquery","--server="+API_ADDR,
             "-pattern","user>>>"],5)
    counters=parse(raw)
    check(process()==proc,"xray_changed")
    return int(time.time()),int(time.clock_gettime(time.CLOCK_BOOTTIME)),proc,counters

def add(bucket,user,k,n):
    target=bucket.setdefault(user,{"up":0,"down":0})
    target[k]=number(target[k])+number(n)

def sumb(bucket):
    return sum(number(c["up"])+number(c["down"]) for c in bucket.values())

def verify(d):
    for kind,levels in [("daily",d["daily"]),("monthly",d["monthly"])]:
        totals={}
        for key,users in levels.items():
            dt.datetime.strptime(key,"%Y-%m-%d" if kind=="daily" else "%Y-%m")
            for u,values in users.items():
                validate_name(u)
                for k in ("up","down"):
                    add(totals,u,k,values[k])
        check(totals==d["total"],"ledger_mismatch")
    check(isinstance(d.get("updated_at_cst"),str),"invalid_state")

def due(cp,at,mono,proc,generation):
    return (not cp or cp["generation"]!=generation or cp["proc"]!=proc or
            at//900>cp["at"]//900 or mono-cp["mono"]>=900)

def advance(d,obs,generation,final=False):
    # The sole durable high-water mark lives in the same replacement as the ledger.
    at,mono,proc,values=obs
    old=d.get("_capture")
    prev=old["at"] if old else at
    check(at>=prev,"clock_backwards")
    day=dt.datetime.fromtimestamp(at,CST).date().isoformat()
    start=str(bounds(at)[0])
    should_save=final or due(old,at,mono,proc,generation)
    gaps=set()
    if old and old["cycle"]==start:
        gaps.update(old["gaps"])
    if start == BILLING["initial_cycle_start"]:
        gaps.update(BILLING["known_historical_gaps"])
    if at-prev>1020:
        gaps.add("long_interval")
    if bounds(prev)[0]!=bounds(at)[0] and prev<midnight(bounds(at)[0])<at:
        gaps.add("billing_boundary_estimate")
    if old and old["generation"]==generation and abs((at-prev)-(mono-old["mono"]))>10:
        gaps.add("clock_step")
    if old and old["generation"]!=generation and old["proc"]==proc and mono>=old["mono"]:
        raise ValueError("ambiguous_process")
    changed=old and (old["generation"]!=generation or old["proc"]!=proc)
    if changed and not old["final"]:
        gaps.add("unobserved_tail")
    if changed and old["generation"]!=generation:
        gaps.add("host_restart")
    # Start at the first cumulative sample. Existing traffic predates this ledger.
    if not old:
        check(not d["total"], "unanchored_ledger")
        baseline = copy.deepcopy(values)
    else:
        baseline = {} if changed else copy.deepcopy(old["raw"])
    if old and not changed:
        check(mono>=old["mono"],"uptime_reversed")
        if any(k not in values.get(u,{}) for u,v in baseline.items() for k in v):
            raise ValueError("missing_counter")
    for u,counts in values.items():
        for k,v in counts.items():
            previous=baseline.setdefault(u,{}).get(k,0)
            check(v>=previous,"counter_decreased")
            delta=v-previous
            if delta:
                add(d["daily"].setdefault(day,{}),u,k,delta)
                add(d["monthly"].setdefault(day[:7],{}),u,k,delta)
                add(d["total"],u,k,delta)
                add(d["billing"].setdefault(start,{}),u,k,delta)
            baseline[u][k]=v
    cp=dict(version=2,at=at,mono=mono,proc=proc,generation=generation,raw=baseline,
            cycle=start,gaps=sorted(gaps),final=final)
    if old and "meter" in old:
        cp["meter"]=old["meter"]
    d["_capture"]=cp
    d["updated_at_cst"]=stamp(at)
    return should_save,prev


def conns_443_split():
    v4 = v6 = 0
    for line in run(["ss", "-tnH", "state", "established", "( sport = :443 )"], 2).splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        host = parts[-1].rsplit(":", 1)[0].strip("[]").split("%", 1)[0].lower()
        if ":" not in host or host.startswith("::ffff:"):
            v4 += 1
        else:
            v6 += 1
    return v4, v6


def kernel_counters():
    with open("/proc/net/snmp") as f:
        keys, values = [row.split()[1:] for row in f if row.startswith("Tcp:")]
    tcp = dict(zip(keys, values))
    with open("/proc/net/dev") as f:
        for line in f:
            iface, _, body = line.partition(":")
            if iface.strip() == CONFIG["interface"]:
                fields = body.split()
                return dict(out_segs=number(int(tcp["OutSegs"])),
                            retrans_segs=number(int(tcp["RetransSegs"])),
                            rx_bytes=number(int(fields[0])), tx_bytes=number(int(fields[8])))
    raise ValueError("no_interface")


def link_state(out, ret, pct, net, ratio):
    ratio = ratio or 0
    elevated = pct is not None and ((out >= 400 and pct >= 3) or
                                    (out >= 100 and ret >= 15 and pct >= 8))
    degraded = pct is not None and ((out >= 400 and pct >= 5) or
                                    (out >= 100 and ret >= 20 and pct >= 10))
    severe = pct is not None and ((out >= 400 and pct >= 12) or
                                  (out >= 100 and ret >= 40 and pct >= 20))
    if ((net >= 20 and ratio >= 2.2 and elevated) or
            (net >= 80 and ratio >= 3.5) or (severe and net >= 10 and ratio >= 1.8)):
        return "attack_suspected"
    if degraded:
        return "degraded"
    if net >= 25 and ratio >= 2.5:
        return "inbound_anomaly"
    return "normal"


def link_samples(mono, counters):
    # Keep only a continuous monotonic suffix. A reset against the most recent
    # sample invalidates older baselines even if their counts are smaller.
    try:
        doc = read(LINK_FILE)
        if (not isinstance(doc, dict) or doc.get("version") != 1 or
                not isinstance(doc.get("samples"), list)):
            return []
        samples = []
        newer = dict(mono=mono, **counters)
        for sample in reversed(doc["samples"][-25:]):
            if (not isinstance(sample, dict) or sample.keys() != newer.keys() or
                    any(type(n) is not int or n < 0 or n > newer[k] for k, n in sample.items())
                    or mono - sample["mono"] > 1200):
                break
            samples.append(sample)
            newer = sample
        return samples[::-1]
    except (OSError, ValueError, RecursionError):
        return []


def link_metrics(at, mono, write=False):
    warming = dict(link_state="warming_up", link_window_secs=None, tcp_out_segs=None,
                   tcp_retrans_pct=None, net_rx_mib_5m=None, rx_tx_ratio=None)
    try:
        counters = kernel_counters()
    except (OSError, ValueError, KeyError, IndexError):
        return warming
    samples = link_samples(mono, counters)
    if write and (not samples or mono - samples[-1]["mono"] >= 20):
        os.makedirs(RUNDIR, mode=0o700, exist_ok=True)
        current = dict(mono=mono, **counters)
        atomic(LINK_FILE, dict(version=1, samples=samples[-24:] + [current]),
               mode=0o600, durable=False)
    eligible = [s for s in samples if 60 <= mono - s["mono"] <= 900]
    if not eligible:
        return warming
    mature = [s for s in eligible if mono - s["mono"] >= 180]
    ref = min(mature or eligible, key=lambda s: abs(mono - s["mono"] - 300))
    win = mono - ref["mono"]
    out, ret, rx, tx = (counters[k] - ref[k] for k in
                        ("out_segs", "retrans_segs", "rx_bytes", "tx_bytes"))
    pct = round(min(100., ret * 100. / out), 2) if out >= 50 else None
    mib = 1 << 20
    net = round(max(0., (rx - tx) / mib * (300. / win)), 1)
    ratio = round(rx / max(tx, mib), 2) if rx * 300 >= 5 * mib * win else None
    return dict(link_state=link_state(out, ret, pct, net, ratio), link_window_secs=win,
                tcp_out_segs=out, tcp_retrans_pct=pct, net_rx_mib_5m=net, rx_tx_ratio=ratio)


def health():
    with open("/proc/uptime") as f:
        uptime=int(float(f.read().split()[0]))
    with open("/proc/meminfo") as f:
        info={l.split(":")[0]:int(l.split()[1]) for l in f if l.startswith(("MemTotal:","MemAvailable:"))}
    du=shutil.disk_usage("/")
    v4, v6 = conns_443_split()
    return dict(xray_active=True,load1=round(os.getloadavg()[0],2),uptime_secs=uptime,
                mem_used_mb=(info["MemTotal"]-info["MemAvailable"])//1024,
                mem_total_mb=info["MemTotal"]//1024,
                disk_pct=round(du.used*100/du.total,1),conns_443=v4 + v6,
                conns_443_v4=v4, conns_443_v6=v6)

def expiry_map(at):
    try:
        with open(EXPIRY,"r",encoding="utf8") as f:
            raw=json.load(f)
    except OSError:
        return {}
    if not isinstance(raw,dict):
        return {}
    warn_days=int(raw.get("warn_days",XRAY["warn_days"]))
    users=raw.get("users")
    if not isinstance(users,dict):
        return {}
    now_dt=dt.datetime.fromtimestamp(at,CST)
    out={}
    for name,rec in users.items():
        if not isinstance(rec,dict):
            continue
        mode="permanent" if name==XRAY["owner_id"] else rec.get("mode","permanent")
        status=rec.get("status","active")
        if mode=="permanent":
            out[name]=dict(expiry_mode="permanent",expires_date=None,expiry_days_left=None,
                           expiry_state="permanent" if status!="disabled" else "disabled")
            continue
        exp_raw=rec.get("expires_at")
        if not isinstance(exp_raw,str):
            continue
        try:
            exp_dt=dt.datetime.fromisoformat(exp_raw)
            if exp_dt.tzinfo is None:
                exp_dt=exp_dt.replace(tzinfo=CST)
            exp_dt=exp_dt.astimezone(CST)
        except ValueError:
            continue
        expired=now_dt>=exp_dt
        days_left=0 if expired else max(0,(exp_dt.date()-now_dt.date()).days)
        if status=="disabled":
            state="disabled"
        elif expired or days_left<=warn_days:
            state="expiring_soon"
        else:
            state="active"
        out[name]=dict(expiry_mode="expires",expires_date=exp_dt.date().isoformat(),
                       expiry_days_left=days_left,expiry_state=state)
    return out

def payload(d,q,h,persisted,public):
    cp=d["_capture"]
    at=cp["at"]
    today=d["daily"].get(stamp(at)[:10],{})
    cycle=d["billing"].get(cp["cycle"],{})
    gaps=list(cp["gaps"])
    if not q["complete"]:
        gaps.append("meter_history_incomplete")
    if not public and any(g in BILLING["known_historical_gaps"] for g in gaps):
        gaps = [g for g in gaps if g not in BILLING["known_historical_gaps"]] + ["historical_gap"]
    r=dict(collected_at=at,persisted_at=persisted,updated_at_cst=stamp(at),
           gap=bool(gaps),gaps=gaps,today_bytes=sumb(today),cycle_bytes=sumb(cycle),
           health=h,quota=q,users=[])
    exp=expiry_map(at)
    names=list(MEMBERS) if public else list(dict.fromkeys([*USER_LABELS,*MEMBERS,*sorted(cycle.keys()|today.keys()|exp.keys())]))
    for u in names:
        c=cycle.get(u,{"up":0,"down":0})
        t=today.get(u,{"up":0,"down":0})
        tb,cb=t["up"]+t["down"],c["up"]+c["down"]
        entry=dict(today_bytes=tb,cycle_bytes=cb)
        if public:
            entry["member_id"]=MEMBERS[u]
        else:
            entry.update(id=u,label=USER_LABELS.get(u,u),today_fmt=fmt_bytes(tb),cycle_fmt=fmt_bytes(cb),
                         cycle_up_fmt=fmt_bytes(c["up"]),cycle_down_fmt=fmt_bytes(c["down"]))
        if u in exp:
            entry.update(exp[u])
        r["users"].append(entry)
    return r

def atomic(path,obj,mode=0o600,gid=None,durable=True):
    parent=os.path.dirname(path)
    fd,tmp=tempfile.mkstemp(prefix=".pending-",dir=parent)
    try:
        with os.fdopen(fd,"w",encoding="utf8") as out:
            json.dump(obj,out,ensure_ascii=False,allow_nan=False,separators=(",",":"))
            out.write("\n")
            out.flush()
            if gid is not None:
                os.fchown(out.fileno(),0,gid)
            os.fchmod(out.fileno(),mode)
            if durable:
                os.fsync(out.fileno())
        os.replace(tmp,path)
        if durable:
            directory=os.open(parent,os.O_DIRECTORY|os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)

def read(path):
    with open(path,"r",encoding="utf8") as f:
        return json.load(f)

def generation(cp):
    try:
        marker=number(read(MARKER))
        check(not cp or marker>=cp["generation"],"runtime_marker")
        return marker
    except FileNotFoundError:
        return (cp["generation"] if cp else 0)+1

def write_public(obj):
    gid=grp.getgrnam(PATHS["web_group"]).gr_gid
    meta=os.lstat(PUBDIR)
    check(stat.S_ISDIR(meta.st_mode) and meta.st_uid==0 and meta.st_gid==gid
          and stat.S_IMODE(meta.st_mode)==0o750,"unsafe_snapshot_path")
    atomic(PUBLIC,obj,0o640,gid,False)

def collect(mode):
    write=mode in ("tick","final","force")
    final=mode=="final"
    if write:
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        lockfile = os.fdopen(fd, "r+b")
    else:
        lockfile = open(LOCK, "rb")
    with lockfile as lock:
        fcntl.flock(lock, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
        fresh = write and not os.path.exists(DATA)
        d = {} if fresh else read(DATA)
        if not fresh:
            verify(d)
        cp=d.get("_capture")
        if cp:
            check(cp["version"]==2 and stamp(cp["at"])==d["updated_at_cst"],"state_version")
        gen=generation(cp)
        if not final and (not cp or gen!=cp["generation"]):
            check(run(["timedatectl","show","--value","-p","NTPSynchronized"],3).strip()=="yes","clock_unsynced")
        obs=sample()
        if fresh:
            d = dict(daily={}, monthly={}, total={}, billing={}, updated_at_cst=stamp(obs[0]))
        persist,previous=advance(d,obs,gen,final)
        at=obs[0]
        verify(d)
        # Commit Xray independently if another data source is stale or fails.
        # Publication requires success from all sources.
        problem=None
        if not final:
            try:
                q=quota(at,d["_capture"])
                h=health()
                h.update(link_metrics(at, obs[1], write=write and not final))
            except Exception as exc:
                problem=exc
        saved=previous
        if write and (persist or mode=="force"):
            if not os.path.exists(MARKER):
                os.makedirs(RUNDIR,mode=0o700,exist_ok=True)
                atomic(MARKER,gen)
            atomic(DATA,d)
            saved=at
        if final:
            return
        if problem is not None:
            raise problem
        if write:
            write_public(payload(d,q,h,saved,True))
        else:
            return payload(d,q,h,saved,False),d

def table(title,bucket):
    print("=== %s ==="%title)
    if not bucket:
        print("  (no traffic recorded)")
        return
    for u,v in sorted(bucket.items())+[("ALL",{k:sum(w[k] for w in bucket.values()) for k in ("up","down")})]:
        print("  %-12s up=%-12s down=%-12s total=%s"%(u,fmt_bytes(v["up"]),fmt_bytes(v["down"]),fmt_bytes(v["up"]+v["down"])))

def report(r,d,days):
    q=r["quota"]
    print("Updated: %s"%r["updated_at_cst"])
    recent={}
    today=dt.datetime.fromtimestamp(r["collected_at"],CST).date()
    for i in range(days):
        for u,m in d["daily"].get(str(today-dt.timedelta(days=i)),{}).items():
            for k in ("up","down"):
                add(recent,u,k,m[k])
    table("Last %d Days per User (%s)" % (days, CONFIG["display_timezone"]), recent)
    table("Current Billing Cycle {cycle_start}~{cycle_end} per User".format(**q),d["billing"].get(q["cycle_start"],{}))
    print("=== VPS Monthly Quota Estimate (Bidirectional RX+TX) ===")
    print("  Cycle: {cycle_start} ~ {cycle_end} (UTC, resets at 00:00 UTC, {days_left} days left)".format(**q))
    print("  vnstat(" + CONFIG["interface"] + "): rx=%s  tx=%s  baseline=%s"%tuple(fmt_bytes(q[k]) for k in ("vn_rx_bytes","vn_tx_bytes","baseline_bytes")))
    print("  Estimated Used: {used_gib:.2f} GiB / {quota_gib:.0f} GiB ({pct:.2f}%) | Remaining: {remaining_gib:.2f} GiB".format(**q))
    print("  Cycle-End Projection ({cycle_end}): ~{proj_cycle_gib:.1f} GiB ({proj_pct:.1f}%, avg {avg_daily_gib:.2f} GiB/day)".format(**q))
    if q["proj_trend_gib"] is not None:
        print("  Recent-3d Trend: ~{proj_trend_gib:.1f} GiB ({proj_trend_pct:.1f}%, {trend_daily_gib:.2f} GiB/day)".format(**q))
    else:
        print("  Recent-3d Trend: insufficient hourly history")
    print("  Metered at %s | persisted at %s | gaps %s"%(stamp(q["metered_at"]),stamp(r["persisted_at"]),",".join(r["gaps"]) or "none"))
    if q["warning"]:
        print("  WARNING: %s GiB"%q["alert_gib"])
    if any("expiry_state" in u for u in r["users"]):
        print("=== User Expiry Status (" + CONFIG["display_timezone"] + ") ===")
        for u in r["users"]:
            st=u.get("expiry_state")
            if st=="permanent":
                desc="永久有效"
            elif st=="disabled":
                desc="已停用 (%s 到期)"%(u.get("expires_date") or "-")
            elif st in ("active","expiring_soon"):
                dl=u.get("expiry_days_left")
                flag=" [即将到期]" if st=="expiring_soon" else ""
                desc=("今日到期" if dl==0 else "剩余 %s 天"%dl)+" (%s 23:59 到期)"%(u.get("expires_date") or "-")+flag
            else:
                desc="未设置"
            print("  %-12s %-6s %s"%(u["id"],u["label"],desc))

    h = r["health"]
    print("=== Link & Dual-Stack Health ===")
    print("  443 conns (total / v6 / v4): {conns_443} / {conns_443_v6} / {conns_443_v4} | {link_state}".format(**h))
    pct, net = h["tcp_retrans_pct"], h["net_rx_mib_5m"]
    print("  TCP retrans: %s | net inbound / 5m: %s" %
          ("-" if pct is None else "%.2f%%" % pct, "-" if net is None else "%.1f MiB" % net))

def main():
    p=argparse.ArgumentParser()
    flags=p.add_mutually_exclusive_group()
    for name in ("json","report","final","force"):
        flags.add_argument("--"+name,action="store_true")
    p.add_argument("--days",type=int,default=7)
    a=p.parse_args()
    mode=next((k for k in ("json","report","final","force") if getattr(a,k)),"tick")
    result=collect(mode)
    if mode=="json":
        print(json.dumps(result[0],ensure_ascii=False,allow_nan=False))
    if mode=="report":
        report(*result,a.days)

if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        # Never echo subprocess output, counter names or raw data.
        reason=str(exc)
        if not (isinstance(exc,ValueError) and re.fullmatch("[a-z_]{2,42}",reason)):
            reason=type(exc).__name__
        print("statistics unavailable (%s)"%reason,file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""Server-side Xray user expiry manager (zero secrets exposed in metadata/logs)."""
import argparse
import contextlib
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
                or (os.geteuid() == 0 and info.st_uid != 0)):
            raise PermissionError("unsafe_config")
        raw = os.read(fd, 32769)
        if len(raw) != info.st_size:
            raise ValueError("config_length")
    finally:
        os.close(fd)
    return validated(json.loads(raw))


CONFIG = load_config()
CST = ZoneInfo(CONFIG["display_timezone"])
XRAY = CONFIG["xray"]
OWNER = XRAY["owner_id"]
EXPIRY_DIR = CONFIG["paths"]["expiry_dir"]
EXPIRY_FILE = EXPIRY_DIR + "/expiry.json"
EXPIRY_LOCK = EXPIRY_DIR + "/expiry.lock"
XRAY_CFG = XRAY["config_path"]
XRAY_BIN = XRAY["binary_path"]
KEYS_DIR = CONFIG["paths"]["keys_dir"]
DISABLED_ARCHIVE = KEYS_DIR + "/disabled-users.json"
STATS_BIN = CONFIG["paths"]["stats_bin"]
DEFAULT_WARN_DAYS = XRAY["warn_days"]
USER_LABELS = {m["id"]: m["label"] for m in CONFIG["members"]}


def emit(*args, **kwargs):
    # Operator notes, reasons and command diagnostics may contain pasted IDs.
    print(*(re.sub(r"(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",
                            "[redacted]", str(a)) for a in args), **kwargs)


def now_cst():
    return dt.datetime.now(CST)


def valid_user(name):
    if not (isinstance(name, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,29}", name)
            and not re.fullmatch(r"[a-fA-F0-9]{8,}", name)):
        raise ValueError("invalid username")
    return name


def parse_dt(value):
    if not value:
        return None
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        d = dt.date.fromisoformat(value)
        return dt.datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=CST)
    parsed = dt.datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=CST)
    return parsed.astimezone(CST)


def add_months(d, months):
    total = (d.year * 12 + (d.month - 1)) + months
    y, m0 = divmod(total, 12)
    m = m0 + 1
    day = min(d.day, calendar.monthrange(y, m)[1])
    return dt.date(y, m, day)


def atomic_json(path, obj, mode=0o600, gid=None):
    parent = os.path.dirname(path)
    os.makedirs(parent, mode=0o750 if parent == EXPIRY_DIR else 0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            if gid is not None:
                os.fchown(f.fileno(), 0, gid)
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)


def load_json(path, default=None):
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def ensure_dirs():
    os.makedirs(EXPIRY_DIR, mode=0o750, exist_ok=True)
    os.chmod(EXPIRY_DIR, 0o750)


@contextlib.contextmanager
def hold_lock(exclusive=True):
    ensure_dirs()
    fd = os.open(EXPIRY_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


def load_policy():
    data = load_json(EXPIRY_FILE)
    if data is None and not os.path.exists(EXPIRY_FILE):
        return {"version": 1, "warn_days": DEFAULT_WARN_DAYS, "users": {}}
    if not isinstance(data, dict) or not isinstance(data.get("users"), dict):
        raise ValueError("invalid expiry policy")
    for name in data.get("users", {}):
        valid_user(name)
    data.setdefault("version", 1)
    data.setdefault("warn_days", DEFAULT_WARN_DAYS)
    data.setdefault("users", {})
    return data


def get_xray_users(cfg):
    for ib in cfg.get("inbounds", []):
        if ib.get("protocol") == "vless":
            settings = ib.setdefault("settings", {})
            if "users" in settings:
                return settings["users"]
            if "clients" in settings:
                return settings["clients"]
            settings["users"] = []
            return settings["users"]
    raise RuntimeError("no vless inbound found in Xray config")


def refresh():
    if os.path.exists(STATS_BIN):
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run([STATS_BIN, "--force"], capture_output=True, timeout=25)


def private_file(path, flags):
    return os.open(path, flags | os.O_NOFOLLOW, 0o600)


def save_xray_and_reload(cfg, tag="expiry", archive=None):
    os.makedirs(KEYS_DIR, mode=0o700, exist_ok=True)
    ts = now_cst().strftime("%Y%m%d-%H%M%S-%f")
    backup = f"{KEYS_DIR}/xray.json.bak.{tag}.{ts}"
    xray_gid = grp.getgrnam(XRAY["group"]).gr_gid
    with open(XRAY_CFG, "rb") as src, open(backup, "xb", opener=private_file) as dst:
        shutil.copyfileobj(src, dst)
        dst.flush()
        os.fsync(dst.fileno())

    # Test in the destination directory before replacing the live file. A failed
    # test (including a timeout) leaves the original inode and permissions intact.
    fd, candidate = tempfile.mkstemp(suffix=".json", dir=os.path.dirname(XRAY_CFG))
    os.close(fd)
    restarted = False
    try:
        atomic_json(candidate, cfg, mode=0o640, gid=xray_gid)
        tested = subprocess.run([XRAY_BIN, "run", "-test", "-config", candidate],
                                capture_output=True, timeout=15)
        if tested.returncode != 0:
            raise RuntimeError("invalid Xray configuration")
        if os.path.exists(STATS_BIN):
            subprocess.run([STATS_BIN, "--final"], capture_output=True, timeout=25)
        # Archive only a validated removal and do so before the live swap.
        if archive is not None:
            atomic_json(DISABLED_ARCHIVE, archive, mode=0o600)
        os.replace(candidate, XRAY_CFG)
        restarted = True
        subprocess.run(["systemctl", "restart", XRAY["unit"]], capture_output=True,
                       timeout=45, check=True)
        subprocess.run(["systemctl", "is-active", "--quiet", XRAY["unit"]],
                       capture_output=True, timeout=5, check=True)
        for _ in range(10):
            listen = subprocess.run(["ss", "-tlnH", "sport = :443"],
                                    capture_output=True, timeout=5, check=True)
            if listen.stdout.strip():
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("listener unavailable")
    except Exception:
        if restarted:
            atomic_json(XRAY_CFG, load_json(backup), mode=0o640, gid=xray_gid)
            subprocess.run(["systemctl", "restart", XRAY["unit"]],
                           capture_output=True, timeout=45, check=True)
        raise RuntimeError("Xray update failed, original configuration retained") from None
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(candidate)
    return backup


def evaluate_user(name, rec, in_xray, warn_days, now):
    valid_user(name)
    mode = rec.get("mode", "permanent")
    if name == OWNER:
        mode = "permanent"
    exp_raw = rec.get("expires_at")
    exp_dt = parse_dt(exp_raw) if mode == "expires" and exp_raw else None
    exp_date = exp_dt.date().isoformat() if exp_dt else None
    status = rec.get("status", "active")

    if mode == "permanent":
        state = "permanent" if in_xray else "disabled"
        days_left = None
        expired = False
    elif exp_dt is None:
        state = "active" if in_xray else "disabled"
        days_left = None
        expired = False
    else:
        expired = now >= exp_dt
        days_left = 0 if expired else max(0, (exp_dt.date() - now.date()).days)
        if status == "disabled" or not in_xray:
            state = "disabled"
        elif expired:
            state = "expired_pending"
        elif days_left <= warn_days:
            state = "expiring_soon"
        else:
            state = "active"

    return {
        "id": name,
        "label": USER_LABELS.get(name, name),
        "mode": mode,
        "expires_at": exp_dt.isoformat() if exp_dt else None,
        "expires_date": exp_date,
        "days_left": days_left,
        "state": state,
        "enabled": bool(in_xray and state != "disabled"),
        "in_xray": bool(in_xray),
        "expired": bool(expired),
        "disabled_at": rec.get("disabled_at"),
        "disabled_reason": rec.get("disabled_reason"),
        "note": rec.get("note", ""),
    }


def compute_alerts(policy, cfg, now):
    warn_days = int(policy.get("warn_days", DEFAULT_WARN_DAYS))
    xray_emails = {u.get("email") for u in get_xray_users(cfg)}
    alerts = []
    for name, rec in sorted(policy.get("users", {}).items()):
        if name == OWNER:
            continue
        ev = evaluate_user(name, rec, name in xray_emails, warn_days, now)
        if ev["state"] == "expiring_soon" and rec.get("warn_notified_for") != ev["expires_date"]:
            alerts.append({
                "type": "expiring_soon",
                "id": name,
                "label": ev["label"],
                "expires_date": ev["expires_date"],
                "expires_at": ev["expires_at"],
                "days_left": ev["days_left"],
            })
        elif ev["state"] == "disabled" and rec.get("disabled_reason") == "expired" and not rec.get("disabled_notified", False):
            alerts.append({
                "type": "expired_disabled",
                "id": name,
                "label": ev["label"],
                "expires_date": ev["expires_date"],
                "disabled_at": rec.get("disabled_at"),
            })
        elif ev["state"] == "expired_pending":
            alerts.append({
                "type": "expired_pending",
                "id": name,
                "label": ev["label"],
                "expires_date": ev["expires_date"],
                "expires_at": ev["expires_at"],
            })
    return alerts


def cmd_status(args):
    with hold_lock(exclusive=False):
        policy = load_policy()
        cfg = load_json(XRAY_CFG, {})
        now = now_cst()
        warn_days = int(policy.get("warn_days", DEFAULT_WARN_DAYS))
        xray_emails = [u.get("email") for u in get_xray_users(cfg) if u.get("email")]
        xray_set = set(xray_emails)
        all_names = list(dict.fromkeys([*USER_LABELS.keys(), *xray_emails, *sorted(policy.get("users", {}).keys())]))
        rows = []
        for name in all_names:
            rec = policy.get("users", {}).get(name, {"mode": "permanent", "status": "active"})
            rows.append(evaluate_user(name, rec, name in xray_set, warn_days, now))
        alerts = compute_alerts(policy, cfg, now)
        out = {
            "checked_at_cst": now.strftime("%Y-%m-%d %H:%M:%S %Z"),
            "warn_days": warn_days,
            "users": rows,
            "alerts": alerts,
        }
        if args.json:
            emit(json.dumps(out, ensure_ascii=False))
            return
        emit(f"Checked: {out['checked_at_cst']} (warn threshold: {warn_days} days)")
        for r in rows:
            exp_d = r["expires_date"] or "-"
            if r["mode"] == "permanent":
                desc = "永久有效" if r["in_xray"] else "已停用(永久)"
            elif r["state"] == "disabled":
                desc = f"已停用 ({exp_d} 到期)"
            elif r["days_left"] == 0:
                desc = f"今日到期 ({exp_d})"
            else:
                desc = f"剩余 {r['days_left']} 天 ({exp_d} 23:59 到期)"
            flag = " [即将到期]" if r["state"] == "expiring_soon" else ""
            emit(f"  {r['id']:<12} {r['label']:<6} in_xray={str(r['in_xray']):<5} {desc}{flag}")


def cmd_check(args):
    with hold_lock(exclusive=True):
        policy = load_policy()
        cfg = load_json(XRAY_CFG)
        now = now_cst()
        if now.year < 2020:
            emit("clock sanity check failed; skipping expiry enforcement", file=sys.stderr)
            sys.exit(1)

        users_list = get_xray_users(cfg)
        to_disable = []
        policy_changed = False

        for name, rec in sorted(policy.get("users", {}).items()):
            if name == OWNER:
                continue
            if rec.get("mode") != "expires" or not rec.get("expires_at"):
                continue
            exp_dt = parse_dt(rec["expires_at"])
            if now >= exp_dt:
                present = any(u.get("email") == name for u in users_list)
                if present:
                    to_disable.append(name)
                elif rec.get("status") != "disabled":
                    rec["status"] = "disabled"
                    rec.setdefault("disabled_at", now.isoformat(timespec="seconds"))
                    rec.setdefault("disabled_reason", "expired")
                    rec.setdefault("disabled_notified", False)
                    policy_changed = True

        if not to_disable:
            if policy_changed and not args.dry_run:
                atomic_json(EXPIRY_FILE, policy, mode=0o600)
            if args.verbose:
                ts = now.strftime("%Y-%m-%d %H:%M:%S %Z")
                emit(f"[{ts}] no expired users")
            return

        if args.dry_run:
            emit("DRY-RUN would disable:", ", ".join(to_disable))
            return

        archive = load_json(DISABLED_ARCHIVE, {"users": {}})
        archive.setdefault("users", {})
        kept = []
        removed_names = []
        for u in users_list:
            email = u.get("email")
            if email in to_disable and email != OWNER:
                archive["users"][email] = {
                    "archived_at": now.isoformat(timespec="seconds"),
                    "reason": "expired",
                    "xray_user": u,
                }
                removed_names.append(email)
            else:
                kept.append(u)

        users_list[:] = kept
        backup = save_xray_and_reload(cfg, tag="expiry", archive=archive)

        for name in removed_names:
            rec = policy["users"][name]
            rec["status"] = "disabled"
            rec["disabled_at"] = now.isoformat(timespec="seconds")
            rec["disabled_reason"] = "expired"
            rec["disabled_notified"] = False
        atomic_json(EXPIRY_FILE, policy, mode=0o600)
        ts = now.strftime("%Y-%m-%d %H:%M:%S %Z")
        refresh()
        emit(f"[{ts}] auto-disabled expired users: {', '.join(removed_names)} (backup: {backup})")


def restore_user_if_needed(name, cfg, archive):
    users_list = get_xray_users(cfg)
    if any(u.get("email") == name for u in users_list):
        return False
    archived = archive.get("users", {}).get(name)
    if not archived or "xray_user" not in archived:
        raise RuntimeError(f"user {name} is not in Xray config and has no archived credentials in {DISABLED_ARCHIVE}")
    if archived["xray_user"].get("email") != name:
        raise ValueError("invalid archive")
    users_list.append(archived["xray_user"])
    del archive["users"][name]
    return True


def cmd_set(args):
    name = valid_user(args.user)
    if name == OWNER and not args.permanent:
        raise ValueError("owner is permanently exempt and cannot be given an expiry date")
    with hold_lock(exclusive=True):
        policy = load_policy()
        cfg = load_json(XRAY_CFG)
        now = now_cst()
        rec = policy["users"].setdefault(name, {"start_date": now.date().isoformat()})
        if args.permanent:
            rec["mode"] = "permanent"
            rec["expires_at"] = None
            rec["warn_notified_for"] = None
        else:
            exp_dt = parse_dt(args.expires)
            rec["mode"] = "expires"
            rec["expires_at"] = exp_dt.isoformat()
            rec["warn_notified_for"] = None
        if args.note is not None:
            rec["note"] = args.note

        restored = False
        backup = None
        should_be_active = rec["mode"] == "permanent" or parse_dt(rec["expires_at"]) > now
        if should_be_active and not any(u.get("email") == name for u in get_xray_users(cfg)):
            archive = load_json(DISABLED_ARCHIVE, {"users": {}})
            if name in archive.get("users", {}):
                restored = restore_user_if_needed(name, cfg, archive)
                if restored:
                    backup = save_xray_and_reload(cfg, tag="restore")
                    atomic_json(DISABLED_ARCHIVE, archive, mode=0o600)
                    rec["status"] = "active"
                    rec["disabled_at"] = None
                    rec["disabled_reason"] = None
                    rec["disabled_notified"] = False
        if should_be_active and any(u.get("email") == name for u in get_xray_users(cfg)):
            rec["status"] = "active"
            rec["disabled_at"] = None
            rec["disabled_reason"] = None
            rec["disabled_notified"] = False

        atomic_json(EXPIRY_FILE, policy, mode=0o600)
        refresh()
        extra = f" backup={backup}" if backup else ""
        emit(f"updated {name}: mode={rec['mode']} expires_at={rec['expires_at']} restored={restored}{extra}")


def cmd_renew(args):
    name = valid_user(args.user)
    if name == OWNER:
        raise ValueError("owner is permanently exempt")
    if (args.days or args.months or args.years or 0) <= 0:
        raise ValueError("invalid renewal interval")
    with hold_lock(exclusive=True):
        policy = load_policy()
        cfg = load_json(XRAY_CFG)
        now = now_cst()
        rec = policy["users"].setdefault(name, {"mode": "expires", "start_date": now.date().isoformat()})
        cur = parse_dt(rec.get("expires_at"))
        base = cur if (cur and cur > now) else now
        if args.years:
            new_date = add_months(base.date(), args.years * 12)
        elif args.months:
            new_date = add_months(base.date(), args.months)
        else:
            new_date = base.date() + dt.timedelta(days=args.days)
        new_dt = dt.datetime(new_date.year, new_date.month, new_date.day, 23, 59, 59, tzinfo=CST)
        rec["mode"] = "expires"
        rec["expires_at"] = new_dt.isoformat()
        rec["warn_notified_for"] = None
        if args.note is not None:
            rec["note"] = args.note

        restored = False
        backup = None
        if not any(u.get("email") == name for u in get_xray_users(cfg)):
            archive = load_json(DISABLED_ARCHIVE, {"users": {}})
            restored = restore_user_if_needed(name, cfg, archive)
            if restored:
                backup = save_xray_and_reload(cfg, tag="renew")
                atomic_json(DISABLED_ARCHIVE, archive, mode=0o600)
        rec["status"] = "active"
        rec["disabled_at"] = None
        rec["disabled_reason"] = None
        rec["disabled_notified"] = False
        atomic_json(EXPIRY_FILE, policy, mode=0o600)
        refresh()
        extra = f" backup={backup}" if backup else ""
        emit(f"renewed {name}: expires_at={rec['expires_at']} restored={restored}{extra}")


def cmd_disable(args):
    name = valid_user(args.user)
    if name == OWNER:
        raise ValueError("refusing to disable owner")
    with hold_lock(exclusive=True):
        policy = load_policy()
        cfg = load_json(XRAY_CFG)
        now = now_cst()
        users_list = get_xray_users(cfg)
        target = [u for u in users_list if u.get("email") == name]
        if not target:
            emit(f"{name} is already absent from Xray config")
            return
        archive = load_json(DISABLED_ARCHIVE, {"users": {}})
        archive.setdefault("users", {})
        archive["users"][name] = {
            "archived_at": now.isoformat(timespec="seconds"),
            "reason": args.reason,
            "xray_user": target[0],
        }
        users_list[:] = [u for u in users_list if u.get("email") != name]
        backup = save_xray_and_reload(cfg, tag="disable", archive=archive)
        rec = policy["users"].setdefault(name, {"mode": "permanent"})
        rec["status"] = "disabled"
        rec["disabled_at"] = now.isoformat(timespec="seconds")
        rec["disabled_reason"] = args.reason
        rec["disabled_notified"] = True
        atomic_json(EXPIRY_FILE, policy, mode=0o600)
        refresh()
        emit(f"disabled {name} (reason={args.reason}, backup={backup})")


def cmd_enable(args):
    name = valid_user(args.user)
    with hold_lock(exclusive=True):
        policy = load_policy()
        cfg = load_json(XRAY_CFG)
        archive = load_json(DISABLED_ARCHIVE, {"users": {}})
        restored = restore_user_if_needed(name, cfg, archive)
        backup = None
        if restored:
            backup = save_xray_and_reload(cfg, tag="enable")
            atomic_json(DISABLED_ARCHIVE, archive, mode=0o600)
        rec = policy["users"].setdefault(name, {"mode": "permanent"})
        rec["status"] = "active"
        rec["disabled_at"] = None
        rec["disabled_reason"] = None
        rec["disabled_notified"] = False
        atomic_json(EXPIRY_FILE, policy, mode=0o600)
        refresh()
        extra = f", backup={backup}" if backup else ""
        emit(f"enabled {name} (restored={restored}{extra})")


def cmd_purge(args):
    name = valid_user(args.user)
    if name == OWNER:
        raise ValueError("refusing to purge owner")
    with hold_lock(exclusive=True):
        archive = load_json(DISABLED_ARCHIVE, {"users": {}})
        removed = name in archive.get("users", {})
        if removed:
            del archive["users"][name]
            atomic_json(DISABLED_ARCHIVE, archive, mode=0o600)
        emit(f"purged archive for {name}: removed={removed}")


def cmd_alerts(args):
    with hold_lock(exclusive=False):
        policy = load_policy()
        cfg = load_json(XRAY_CFG, {})
        now = now_cst()
        alerts = compute_alerts(policy, cfg, now)
        if args.has_only:
            sys.exit(0 if alerts else 1)
        out = {"checked_at_cst": now.strftime("%Y-%m-%d %H:%M:%S %Z"), "alerts": alerts}
        if args.json:
            emit(json.dumps(out, ensure_ascii=False))
        else:
            if not alerts:
                emit("No pending expiry alerts.")
            for a in alerts:
                emit(json.dumps(a, ensure_ascii=False))


def cmd_ack_alerts(args):
    with hold_lock(exclusive=True):
        policy = load_policy()
        cfg = load_json(XRAY_CFG, {})
        now = now_cst()
        alerts = compute_alerts(policy, cfg, now)
        acked = 0
        for a in alerts:
            rec = policy["users"].get(a["id"])
            if not rec:
                continue
            if a["type"] == "expiring_soon":
                rec["warn_notified_for"] = a["expires_date"]
                acked += 1
            elif a["type"] == "expired_disabled":
                rec["disabled_notified"] = True
                acked += 1
        if acked:
            atomic_json(EXPIRY_FILE, policy, mode=0o600)
        emit(f"acknowledged {acked} alert(s)")


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        emit("invalid expiry arguments", file=sys.stderr)
        self.exit(2)


def main():
    p = SafeParser(description="Xray user expiry manager")
    sub = p.add_subparsers(dest="cmd", required=True)

    s_status = sub.add_parser("status")
    s_status.add_argument("--json", action="store_true")
    s_status.set_defaults(func=cmd_status)

    s_check = sub.add_parser("check")
    s_check.add_argument("--dry-run", action="store_true")
    s_check.add_argument("--verbose", action="store_true")
    s_check.set_defaults(func=cmd_check)

    s_set = sub.add_parser("set")
    s_set.add_argument("user")
    g_set = s_set.add_mutually_exclusive_group(required=True)
    g_set.add_argument("--permanent", action="store_true")
    g_set.add_argument("--expires", help="YYYY-MM-DD or ISO-8601 timestamp")
    s_set.add_argument("--note", default=None)
    s_set.set_defaults(func=cmd_set)

    s_renew = sub.add_parser("renew")
    s_renew.add_argument("user")
    g_ren = s_renew.add_mutually_exclusive_group(required=True)
    g_ren.add_argument("--days", type=int)
    g_ren.add_argument("--months", type=int)
    g_ren.add_argument("--years", type=int)
    s_renew.add_argument("--note", default=None)
    s_renew.set_defaults(func=cmd_renew)

    s_dis = sub.add_parser("disable")
    s_dis.add_argument("user")
    s_dis.add_argument("--reason", default="manual")
    s_dis.set_defaults(func=cmd_disable)

    s_en = sub.add_parser("enable")
    s_en.add_argument("user")
    s_en.set_defaults(func=cmd_enable)

    s_purge = sub.add_parser("purge")
    s_purge.add_argument("user")
    s_purge.set_defaults(func=cmd_purge)

    s_al = sub.add_parser("alerts")
    s_al.add_argument("--json", action="store_true")
    s_al.set_defaults(func=cmd_alerts, has_only=False)

    s_has = sub.add_parser("has-alerts")
    s_has.set_defaults(func=cmd_alerts, has_only=True, json=False)

    s_ack = sub.add_parser("ack-alerts")
    s_ack.set_defaults(func=cmd_ack_alerts)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        emit(f"expiry operation failed ({type(exc).__name__})", file=sys.stderr)
        sys.exit(2)

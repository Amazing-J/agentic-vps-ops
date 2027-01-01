#!/bin/sh
# Usage: privacy-check.sh [--blocklist-file /outside/repo/patterns]
# One case-insensitive literal per line. Prefix a regular expression with re:.
# Do not print matching values or blocklist contents, including on failure.
set -eu
cd "$(dirname "$0")/.."
exec python3 -I -B -S -X utf8 - "$@" <<'PY'
import argparse
import html
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

parser = argparse.ArgumentParser(description="Audit publishable files, index and all Git refs.")
parser.add_argument("--blocklist-file", type=Path)
args = parser.parse_args()
patterns = []
if args.blocklist_file:
    source = args.blocklist_file.resolve()
    if not source.is_file() or source.is_relative_to(Path.cwd()):
        parser.error("use a regular blocklist file outside this repository")
    try:
        for line in source.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(re.compile(line[3:] if line.startswith("re:") else re.escape(line), re.I))
    except (OSError, UnicodeError, re.error):
        parser.error("cannot read blocklist or invalid pattern")
    if not patterns:
        parser.error("empty blocklist")

def networks(text):
    return [ipaddress.ip_network(net) for net in text.split()]

doc4 = networks("192.0.2.0/24 198.51.100.0/24 203.0.113.0/24")
allowed4 = doc4 + networks("""
    127.0.0.0/8 0.0.0.0 255.255.255.255 198.18.0.0/15 100.64.0.0/10 169.254.0.0/16
    10.0.0.0 172.16.0.0 192.168.0.0 192.168.1.1 1.1.1.1 1.0.0.1 1.12.12.12
    8.8.8.8 8.8.4.4 9.9.9.9 119.29.29.29 223.5.5.5
""")
allowed6 = networks("""
    2001:db8::/32 :: ::1 fe80::/10 fc00::/7 fd7a:115c:a1e0::/48
    2606:4700:4700::1111 2001:4860:4860::8888 2400:3200::1
""")
v4 = re.compile(r"(?<!\d)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\d)")
v6 = re.compile(r"(?i)(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,8}(?:[0-9]{1,3}\.){3}[0-9]{1,3}|"
                r"(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,8}[0-9a-f]{0,4}(?![0-9a-f:])")
uuid = re.compile(r"(?i)[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")
placeholder = re.compile(r"00000000-0000-4000-8000-00000000000[0-9]|00000000-0000-0000-0000-000000000000")
artifact = re.compile(r"(?i)(?:\.(?:pem|key|bak|sock|tsv|pyc)|\.bak\..*|(?:^|/)(?:config|disabled-users|usage|expiry|status|main)\.json)$|\.app/")
rules = {
    "private key": r"BEGIN [A-Z0-9 ]*PRIVATE KEY",
    "SSH key": r"(?:ssh-(?:rsa|ed25519|ecdsa)|ecdsa-sha2-\S+)\s+AAAA[\w+/=]+|SHA256:[A-Za-z0-9+/]{43}",
    "token": r"(?:sk-|ghp_|github_pat_|AIza)[a-zA-Z0-9_-]{12,}",
    "personal path": r"(?-i:/Users)/(?!(?:<username>|alice|example)(?:/|$))[^/\s]+",
    "tailnet": r"tail[0-9a-f]{3,}\.ts\.net",
    "bundle identifier": r"(?<![\w.])com\.(?!apple\.|example\.vpsmonitor(?:\.plist(?:\.example)?|/|[^\w.-]|$))[\w-]+\.[\w-]+",
}
rules = {key:re.compile(value, re.I) for key,value in rules.items()}
key_field = re.compile(r"""(?i)\b(private[-_]?key|public[-_]?key|pbk|short[-_]?ids?|sid)["']?\s*[:=]\s*(\[[^\]]*\]|["']?[^"'\s,&#}\]]+)""")
keys = {"REPLACE_WITH_REALITY_PUBLIC_KEY", "REPLACE_WITH_REALITY_PRIVATE_KEY"}
shorts = {"0123456789abcdef", "REPLACE_WITH_SHORT_ID"}
failures = 0

def scan(raw, label):
    global failures
    decoded = raw.decode("utf-8", "replace")
    text = html.unescape(decoded)
    def report(kind, pos):
        global failures
        failures += 1
        if failures <= 40:
            print(f"{label}:{text.count(chr(10),0,pos)+1}: {kind}", file=sys.stderr)
    for regex in patterns:
        found = regex.search(decoded) or regex.search(text)
        if found:
            report("external blocklist", found.start())
    for kind, regex in rules.items():
        found = regex.search(text)
        if found:
            report(kind, found.start())
    for match in uuid.finditer(text):
        if not placeholder.fullmatch(match[0]):
            report("UUID", match.start())
    for match in v4.finditer(text):
        parts = [int(s) for s in match[0].split(".")]
        if max(parts) <= 255 and not any(ipaddress.IPv4Address(bytes(parts)) in n for n in allowed4):
            report("IPv4", match.start())
    for match in v6.finditer(text):
        try:
            addr = ipaddress.IPv6Address(match[0])
        except ValueError:
            continue
        if match[0] == "2000" + "::" and text[match.end():].startswith("/3") and not text[match.end()+2:match.end()+3].isdigit():
            continue
        if addr.ipv4_mapped and any(addr.ipv4_mapped in net for net in doc4):
            continue
        if not any(addr in net for net in allowed6):
            report("IPv6", match.start())
    for match in key_field.finditer(text):
        field, raw_value = match.groups()
        allowed = shorts if field.lower().startswith("s") else keys
        values = raw_value.strip("[]").split(",")
        if any(value.strip().strip("\"'") not in allowed for value in values):
            report("REALITY field", match.start())

def git(*args):
    return subprocess.check_output(["git", *args])

def filename(name, label):
    global failures
    if artifact.search(name):
        failures += 1
        print(f"{label}: forbidden artifact", file=sys.stderr)
    scan(os.fsencode(name), label)

def safe_label(name):
    if any(p.search(name) for p in patterns):
        return "redacted file"
    return ascii(name)

files = git("ls-files", "-z", "--cached", "--others", "--exclude-standard").split(b"\0")
for raw in sorted(set(files) - {b""}):
    name = os.fsdecode(raw)
    label = safe_label(name)
    filename(name, label)
    path = Path(name)
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        continue  # Local deletion; the index is checked below.
    if stat.S_ISLNK(mode):
        scan(os.fsencode(os.readlink(path)), label)
    elif stat.S_ISREG(mode):
        scan(path.read_bytes(), label)
    else:
        sys.exit("cannot audit special file or nested repository")

objects = set()
def blob(oid):
    if oid not in objects:
        objects.add(oid)
        scan(git("cat-file", "blob", oid), "blob " + oid[:10])

for entry in git("ls-files", "--stage", "-z").split(b"\0"):
    if entry:
        meta, name = entry.split(b"\t",1)
        blob(meta.split()[1].decode())

commits = git("rev-list", "--all").splitlines()
if commits:
    # Audit commit messages and both sides of patches. Raw blobs additionally
    # catch multiline arrays, merge-only changes, and binary-classified files.
    patches = git("log", "--all", "--no-ext-diff", "--no-textconv", "--no-color", "-p")
    # Strip a single diff marker so multiline array values retain their syntax.
    scan(re.sub(rb"(?m)^[+-]", b"", patches), "history")
    scan(git("log", "--all", "--format=%an%n%ae%n%cn%n%ce%n%B"), "metadata")
    metadata = git("log", "--all", "--format=%ae%n%ce").decode().splitlines()
    if any(not re.fullmatch(r"[^@\s]+@(?:users\.noreply\.github\.com|example\.(?:com|org|net))", mail, re.I)
           for mail in metadata):
        failures += 1
        print("history: private author or committer email", file=sys.stderr)
    trees = set(git("log", "--all", "--format=%T").splitlines())
    names = set()
    for tree in trees:
        for entry in git("ls-tree", "-r", "-z", tree).split(b"\0"):
            if entry:
                meta, name = entry.split(b"\t", 1)
                if name not in names:
                    filename(os.fsdecode(name), "historical filename")
                    names.add(name)
                blob(meta.split()[2].decode())
if failures:
    sys.exit(f"FAIL privacy check: {failures} findings")
print(f"PASS privacy check: 0 findings ({len(files)-1} files, {len(commits)} commits, {len(patterns)} external patterns)")
PY

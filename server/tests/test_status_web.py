"""Offline, synthetic fixtures only. Run with unittest discover -s server/tests."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import patch


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / (name + ".py"))
    obj = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, {"VPS_OPS_CONFIG": "/nonexistent/config.json"}):
        spec.loader.exec_module(obj)
    return obj


web = module("vps-status-web")
NOW = 1798752000


class WebTests(unittest.TestCase):
    def project(self, **fields):
        return web.project(dict(health=fields), NOW)["health"]

    def test_legacy(self):
        h = self.project(conns_443=3, xray_active=True)
        self.assertEqual(h["conns_443"], 3)
        self.assertIsNone(h["link_state"])
        self.assertIsNone(h["tcp_retrans_pct"])

    def test_bounds(self):
        for k, hi in dict(conns_443_v4=100000, conns_443_v6=100000, tcp_out_segs=10**12,
                          link_window_secs=3600, tcp_retrans_pct=100, net_rx_mib_5m=10**7, rx_tx_ratio=10000).items():
            self.assertEqual(self.project(**{k:hi})[k], hi)
            for bad in (True, False, -1, hi+1, float("nan"), float("inf"), "3", {}, []):
                self.assertIsNone(self.project(**{k:bad})[k])
        self.assertIsNone(self.project(link_window_secs=0)["link_window_secs"])
        self.assertIsNone(self.project(conns_443_v4=1.)["conns_443_v4"])

    def test_enum(self):
        for state in ("normal","degraded","inbound_anomaly","attack_suspected","warming_up"):
            self.assertEqual(self.project(link_state=state)["link_state"], state)
        for bad in ("invalid", [], {}, True):
            h = self.project(link_state=bad, injected="malicious")
            self.assertIsNone(h["link_state"])
            self.assertNotIn("injected", h)

    def test_csp(self):
        for tag in (b"style", b"script"):
            blocks = re.findall(b"<"+tag+b">(.*?)</"+tag+b">", web.HTML, re.S)
            self.assertEqual(len(blocks), 1)
            expected = "'sha256-" + base64.b64encode(hashlib.sha256(blocks[0]).digest()).decode() + "'"
            self.assertEqual(expected, web.content_hash(tag))
            self.assertIn(expected, web.CSP)
        self.assertIsNone(re.search(rb"(?i)\s(?:style|on\w+)\s*=", web.HTML))
        self.assertLess(web.HTML.index("连接与链路质量".encode()), web.HTML.index(b'id="daysLeft"'))

    def test_js(self):
        script = web.HTML.split(b"<script>")[1].split(b"</script>")[0]
        subprocess.run(["node", "--check"], input=script, check=True)
        harness = """
const assert = require("node:assert/strict");
const elements = {};
const elem = () => ({style:{},children:[],appendChild(x) {this.children.push(x);}});
global.document = {getElementById: id => elements[id] ??= elem(),createElement:elem};
"""
        tests = """
const h = {xray_active:true, link_state:"normal", conns_443_v6:0, conns_443_v4:2};
for (const ms of [599,600,1199,1200,1800,1801]) {
  renderLink(h,true,ms);
  assert.equal(el("linkBanner").hidden,ms<1200);
  assert.equal(el("rttNote").textContent,ms<600?"顺畅":ms<=1800?"偏慢":"高延迟");
}
for (const state of ["degraded","inbound_anomaly","attack_suspected"]) {
  h.link_state = state;
  renderLink(h,true,150);
  assert.match(el("linkBanner").textContent,/—— Xray 服务在线，非服务器宕机/);
  renderLink(h,false,150);
  assert.doesNotMatch(el("linkBanner").textContent,/在线/);
  renderLink({...h,xray_active:false},true,150);
  assert.doesNotMatch(el("linkBanner").textContent,/在线/);
}
const data = {collection:"ok", health:h, quota:{}, users:[{member_id:64,cycle_bytes:42}],
              meta:{title:"Edge <1>",subtitle:"demo",reset_label:"reset",member_labels:{"64":"Alice"}}};
render(data,50);
assert.equal(document.title,"Edge <1>");
assert.equal(el("serverTitle").textContent,"Edge <1>");
assert.equal(el("serverSubtitle").textContent,"demo");
assert.equal(el("quotaHeader").textContent,"reset");
assert.equal(el("usersList").children[0].children[0].children[1].textContent,"Alice");
global.fetch = async () => { throw Error(); };
hasSnapshot = true;
loadData().then(() => {
  assert.equal(el("linkPill").textContent,"连接受阻");
  assert.match(el("linkBanner").textContent,/缓存/);
});
"""
        subprocess.run(["node"], input=harness + script.decode().split('el("refreshBtn").addEventListener')[0] + tests,
                       text=True, check=True)



    def test_trusted_meta(self):
        cfg = {"server_title":"Custom","server_subtitle":"Example","billing":{"reset_day_utc":31},
               "members":[{"member_id":64,"id":"owner","label":"Root"}]}
        out = web.project({"health":{},"meta":{"title":"untrusted"},"users":[{"member_id":64,"label":"untrusted"}]}, NOW, cfg)
        self.assertEqual(out["meta"]["title"],"Custom")
        self.assertEqual(out["meta"]["member_labels"],{"64":"Root"})
        self.assertIn("31 日 08:00",out["meta"]["reset_label"])
        self.assertNotIn("untrusted", json.dumps(out))
        self.assertNotIn(b"Custom", web.HTML)

    def test_member_ids(self):
        ids = [1, 4, 64, 65, 0, True, False, "1", 1.0]
        out = web.project({"quota":{}, "users":[{"member_id":i} for i in ids]}, NOW)
        self.assertEqual([u["member_id"] for u in out["users"]], [1,4,64]+[None]*6)

    def test_quota_projection(self):
        cfg = {"billing":{"quota_gib":500}}
        out = web.project({"quota":{"proj_high_gib":480,"used_gib":True,"complete":"true"}}, NOW, cfg)
        self.assertEqual(out["quota"]["alert_gib"],475)
        self.assertIsNone(out["quota"]["complete"])
        self.assertIsNone(out["quota"]["used_gib"])

    def test_hosts(self):
        from email.message import Message
        from types import SimpleNamespace
        req = SimpleNamespace(client_address=("127.0.0.1",1234), headers=Message())
        req.headers["Host"] = "vps.status"
        self.assertTrue(web.Viewer.allowed(req))
        req.headers["Origin"] = "http://example.com"
        self.assertFalse(web.Viewer.allowed(req))
        del req.headers["Origin"]
        req.headers["Host"] = "vps.status"
        self.assertFalse(web.Viewer.allowed(req))

    def test_sandbox(self):
        import errno
        with patch("ctypes.CDLL") as libc, patch("ctypes.get_errno",return_value=errno.EPERM), \
             patch("os.geteuid",return_value=1), patch("os.getegid",return_value=1), \
             patch("os.path.exists",return_value=False) as present:
            libc.return_value.connect.return_value = -1
            web.check_sandbox()
            self.assertIn("/etc/xray-users", [c.args[0] for c in present.call_args_list])
            present.return_value = True
            with self.assertRaises(SystemExit):
                web.check_sandbox()

    def test_shared_defaults_and_validation(self):
        template = json.loads((Path(web.__file__).parent / "config.example.json").read_text())
        for name in ("vps-status-web","xray-expiry-ctl","xray-stats-collect"):
            script = module(name)
            self.assertEqual(script.CONFIG,template)
            with self.assertRaises(ValueError):
                script.validated({"dashboard":{"host":"0.0.0.0"}})
            with self.assertRaises(ValueError):
                script.validated({"members":[{"id":"owner","member_id":True,"label":"Owner"}]})

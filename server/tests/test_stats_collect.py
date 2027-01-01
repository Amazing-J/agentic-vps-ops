"""Offline, synthetic fixtures only. Run with unittest discover -s server/tests."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / (name + ".py"))
    obj = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, {"VPS_OPS_CONFIG": "/nonexistent/config.json"}):
        spec.loader.exec_module(obj)
    return obj


collector = module("xray-stats-collect")
M = 1 << 20
NOW = 1798752000


def counters(out=1000, ret=0, rx=1, tx=1):
    return dict(out_segs=out, retrans_segs=ret, rx_bytes=int(rx*M), tx_bytes=int(tx*M))


class CollectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.link = self.root / "run/link.json"
        files = dict(LINK_FILE=self.link, RUNDIR=self.link.parent, MARKER=self.root/"run/generation",
                     LOCK=self.root/"usage.lock", DATA=self.root/"usage.json",
                     PUBLIC=self.root/"web/status.json", PUBDIR=self.root/"web", DIR=self.root,
                     EXPIRY=self.root/"missing")
        mocks = patch.multiple(collector, **files)
        mocks.start()
        self.addCleanup(mocks.stop)

    def metrics(self, mono, current, write=False):
        with patch.object(collector, "kernel_counters", return_value=current):
            return collector.link_metrics(NOW, mono, write)

    def baseline(self, mono=1000):
        self.metrics(mono, counters(0, 0, 0, 0), True)

    def test_split(self):
        raw = "\n".join("0 1 *:443 " + x for x in
                        ("192.0.2.2:10", "[::ffff:192.0.2.3]:10", "[2001:db8::4]:20",
                         "[fe80::1%eth0]:20", "[::FFFF:c000:204]:30"))
        with patch.object(collector, "run", return_value=raw + "\n\ninvalid") as run:
            self.assertEqual(collector.conns_443_split(), (3, 2))
            run.assert_called_once_with(["ss", "-tnH", "state", "established", "( sport = :443 )"], 2)

    def test_no_connections(self):
        with patch.object(collector, "run", return_value=""):
            self.assertEqual(collector.conns_443_split(), (0, 0))

    def test_health_sum(self):
        proc = {"/proc/uptime":"234.0 10", "/proc/meminfo":"MemTotal: 4096 kB\nMemAvailable: 2048 kB"}
        with patch("builtins.open", side_effect=lambda p: io.StringIO(proc[p])), \
                patch.object(collector, "conns_443_split", return_value=(7, 3)):
            h = collector.health()
            self.assertEqual((h["conns_443"], h["conns_443_v6"], h["conns_443_v4"]), (10, 3, 7))

    def test_proc(self):
        proc = {"/proc/net/snmp":"Ip: x\nTcp: Other RetransSegs OutSegs\nTcp: -1 12 100\n",
                "/proc/net/dev":" lo: 1\n eth0: 1048576 2 3 4 5 6 7 8 2097152 10\n"}
        with patch("builtins.open", side_effect=lambda p: io.StringIO(proc[p])):
            self.assertEqual(collector.kernel_counters(), counters(100, 12, 1, 2))

    def test_missing_proc(self):
        with patch.object(collector, "kernel_counters", side_effect=OSError):
            self.assertEqual(collector.link_metrics(NOW, 1, True)["link_state"], "warming_up")
        self.assertFalse(self.link.exists())

    def test_warmup(self):
        self.baseline()
        v = self.metrics(1059, counters())
        self.assertEqual(v.pop("link_state"), "warming_up")
        self.assertEqual(list(v.values()), [None]*5)

    def test_early(self):
        self.baseline()
        self.assertEqual(self.metrics(1060, counters())["link_window_secs"], 60)
        self.baseline(1060)
        self.assertEqual(self.metrics(1179, counters())["link_window_secs"], 179)

    def test_mature(self):
        for mono in (800, 994, 1020, 1180):
            self.baseline(mono)
        self.assertEqual(self.metrics(1300, counters())["link_window_secs"], 306)
        self.assertEqual(self.metrics(2081, counters())["link_state"], "warming_up")

    def test_bounds(self):
        self.baseline()
        self.baseline(1019)
        self.assertEqual(len(collector.read(self.link)["samples"]), 1)
        for mono in range(1020, 2101, 20):
            self.baseline(mono)
        self.assertEqual(len(collector.read(self.link)["samples"]), 25)
        self.assertEqual(stat.S_IMODE(self.link.stat().st_mode), 0o600)
        self.baseline(3400)
        self.assertEqual(len(collector.read(self.link)["samples"]), 1)

    def test_same_second_no_rewrite(self):
        self.baseline()
        with patch.object(collector, "atomic", side_effect=AssertionError):
            self.assertEqual(self.metrics(1000, counters(), True)["link_state"], "warming_up")

    def test_capped_pct_and_ratio_floor(self):
        self.baseline()
        h = self.metrics(1300, counters(50, 75, 4.99, 0))
        self.assertEqual(h["tcp_retrans_pct"], 100.)
        self.assertIsNone(h["rx_tx_ratio"])
        self.assertEqual(self.metrics(1300, counters(50, 2, 5, 0))["rx_tx_ratio"], 5.)

    def test_reboot(self):
        self.baseline()
        self.assertEqual(self.metrics(3, counters(), True)["link_state"], "warming_up")
        self.assertEqual(collector.read(self.link)["samples"][0]["mono"], 3)

    def test_reset(self):
        self.baseline()
        self.metrics(1060, counters(300, 5, 10, 15), True)
        for k in counters():
            cur = counters(400, 6, 50, 30)
            cur[k] = 0
            self.assertEqual(self.metrics(1300, cur)["link_state"], "warming_up")

    def test_corrupt(self):
        self.baseline()
        for text in ("bad", "null", "[]", '{"version":1,"samples":[null]}',
                     '{"version":1,"samples":[{"mono":[]}]}' ):
            self.link.write_text(text)
            self.assertEqual(self.metrics(1300, counters())["link_state"], "warming_up")

    def case(self, state, *args, age=300):
        self.baseline()
        h = self.metrics(1000 + age, counters(*args))
        self.assertEqual(h["link_state"], state)
        return h

    def test_idle(self):
        h = self.case("normal", 30, 3)
        self.assertIsNone(h["tcp_retrans_pct"])
        self.assertIsNone(h["rx_tx_ratio"])

    def test_large_download(self):
        self.case("normal", 100000, 100, 500, 505)

    def test_large_upload(self):
        self.case("normal", 100000, 100, 302, 300)

    def test_loss(self):
        self.assertEqual(self.case("degraded", 2000, 150)["tcp_retrans_pct"], 7.5)

    def test_starved(self):
        self.case("degraded", 150, 45)

    def test_inbound(self):
        self.case("inbound_anomaly", 1000, 2, 35, 5)

    def test_attack(self):
        h = self.case("attack_suspected", 1000, 80, 33.1, 6.1)
        self.assertEqual(h["net_rx_mib_5m"], 27.)
        self.assertEqual(h["rx_tx_ratio"], 5.43)

    def test_normalization(self):
        h = self.case("attack_suspected", 400, 12, 6, 2, age=60)
        self.assertEqual(h["net_rx_mib_5m"], 20.)
        self.assertEqual(h["rx_tx_ratio"], 3.)

    def test_boundaries(self):
        for args, target in [
                ((400, 12, 3, 20, 2.2), "attack_suspected"), ((400, 11, 2.75, 20, 2.2), "normal"),
                ((100, 15, 15, 20, 2.2), "attack_suspected"), ((100, 14, 14, 20, 2.2), "normal"),
                ((400, 20, 5, 0, None), "degraded"), ((399, 20, 5.01, 0, None), "normal"),
                ((100, 20, 20, 0, None), "degraded"), ((99, 20, 20.2, 0, None), "normal"),
                ((400, 48, 12, 10, 1.8), "attack_suspected"), ((100, 40, 40, 10, 1.8), "attack_suspected"),
                ((100, 39, 39, 10, 1.8), "degraded"), ((30, 0, None, 80, 3.5), "attack_suspected"),
                ((30, 0, None, 25, 2.5), "inbound_anomaly"), ((30, 0, None, 25, 2.49), "normal")]:
            self.assertEqual(collector.link_state(*args), target, args)

    def test_cli_read_only_and_final(self):
        self.baseline()
        (self.root/"usage.lock").touch()
        (self.root/"run/generation").write_text("1")
        start = str(collector.bounds(NOW)[0])
        ledger = dict(daily={}, monthly={}, total={}, billing={}, updated_at_cst=collector.stamp(NOW-60),
                      _capture=dict(version=2, at=NOW-60, mono=1240, generation=1, cycle=start,
                                    gaps=[], proc=[1, 1], raw={}, final=False))
        (self.root/"usage.json").write_text(json.dumps(ledger))
        quota = dict(complete=True, cycle_start=start, cycle_end="2027-01-18", days_left=17,
                     vn_rx_bytes=0, vn_tx_bytes=0, baseline_bytes=0, used_gib=0, quota_gib=1000,
                     pct=0, remaining_gib=1000, metered_at=NOW, **collector.forecast(0, 1, 17, 0))
        history = self.link.stat().st_mtime_ns
        with patch.object(collector, "sample", return_value=(NOW, 1300, [1, 1], {})), \
             patch.object(collector, "quota", return_value=quota), \
             patch.object(collector, "health", return_value=dict(conns_443=3, conns_443_v4=1, conns_443_v6=2)), \
             patch.object(collector, "kernel_counters", return_value=counters()) as kernel:
            original_open = open
            def read_only(path, mode="r", *args, **kwargs):
                self.assertIn(mode, ("r", "rb"))
                return original_open(path, mode, *args, **kwargs)
            with patch("builtins.open", side_effect=read_only), \
                 patch.object(os, "makedirs", side_effect=AssertionError), \
                 patch.object(collector, "atomic", side_effect=AssertionError), \
                 patch.object(collector, "write_public", side_effect=AssertionError):
                for mode in ("--json", "--report"):
                    with patch.object(sys, "argv", ["collector", mode]), contextlib.redirect_stdout(io.StringIO()) as buf:
                        collector.main()
                    if mode == "--json":
                        self.assertEqual(json.loads(buf.getvalue())["health"]["link_state"], "normal")
                    else:
                        self.assertIn("=== Link & Dual-Stack Health ===", buf.getvalue())
                        self.assertIn("3 / 2 / 1", buf.getvalue())
            collector.collect("final")
            self.assertEqual(kernel.call_count, 2)
            self.assertEqual(history, self.link.stat().st_mtime_ns)
            with patch.object(collector, "write_public") as publish:
                collector.collect("tick")
                self.assertEqual(publish.call_args.args[0]["health"]["link_state"], "normal")
                self.assertEqual(collector.read(self.link)["samples"][-1]["mono"], 1300)




    def test_billing_calendar(self):
        for date, reset, start, end in [
                ("2027-01-01", 1, "2027-01-01", "2027-02-01"),
                ("2027-02-27", 31, "2027-01-31", "2027-02-28"),
                ("2027-02-28", 31, "2027-02-28", "2027-03-31"),
                ("2028-02-29", 30, "2028-02-29", "2028-03-30"),
                ("2027-04-29", 31, "2027-03-31", "2027-04-30"),
                ("2027-01-01", 18, "2026-12-18", "2027-01-18")]:
            ts = collector.midnight(collector.dt.date.fromisoformat(date))
            self.assertEqual(tuple(map(str,collector.bounds(ts,reset))), (start,end))
        for day in [True, 32, 0]:
            with self.assertRaises(ValueError):
                collector.bounds(NOW,day)

    def test_all_month_ends(self):
        for day in range(1, 32):
            for year in (2027, 2028):
                for month in range(1, 13):
                    ts = collector.midnight(collector.dt.date(year, month, 1))
                    a, b = collector.bounds(ts, day)
                    self.assertTrue(collector.midnight(a) <= ts < collector.midnight(b))
                    self.assertEqual(collector.bounds(collector.midnight(b), day)[0], b)

    def test_zero_writes_before_first_sample(self):
        with patch.object(os,"makedirs",side_effect=AssertionError), patch.object(collector,"atomic",side_effect=AssertionError):
            for mode in ("json","report"):
                with self.assertRaises(FileNotFoundError):
                    collector.collect(mode)
        self.assertFalse(list(self.root.iterdir()))

    def test_initial_anchor_and_final(self):
        with patch.object(collector,"sample",side_effect=[(NOW, 60, [1,2], {"alice":{"up":100}}),
                                                           (NOW+60, 120, [1,2], {"alice":{"up":130}})]):
            collector.collect("final")
            ledger = collector.read(collector.DATA)
            self.assertEqual(ledger["total"], {})
            self.assertEqual(ledger["_capture"]["raw"]["alice"]["up"], 100)
            self.assertEqual(ledger["_capture"]["version"],2)
            self.assertEqual(stat.S_IMODE(collector.LOCK.stat().st_mode),0o600)
            collector.collect("final")
            self.assertEqual(collector.read(collector.DATA)["total"]["alice"]["up"], 30)

    def test_tick_and_force_on_fresh_install(self):
        for mode in ("tick", "force"):
            with patch.object(collector,"run",return_value="yes"), patch.object(collector,"sample",return_value=(NOW, 60, [1,2], {})), \
                 patch.object(collector,"health",return_value={}), patch.object(collector,"kernel_counters",return_value=counters()), \
                 patch.object(collector,"quota",return_value={"complete":False}), patch.object(collector,"write_public") as publish:
                collector.collect(mode)
                self.assertEqual(collector.read(collector.DATA)["total"],{})
                public = publish.call_args.args[0]
                self.assertIn("meter_history_incomplete",public["gaps"])
                self.assertNotIn("id",public["users"][0])
                collector.DATA.unlink()

    def test_dynamic_quota(self):
        billing = collector.validated({"billing":{"quota_gib":200}})["billing"]
        self.assertEqual(billing["alert_tiers_gib"], [140,170,190])
        with patch.multiple(collector, BILLING=billing, QUOTA=200):
            q = collector.forecast(85,1,1,10)
            self.assertEqual(q["alert_gib"],170)
            self.assertEqual(q["proj_pct"],85)
            self.assertEqual(q["proj_trend_pct"],47.5)
            billing["alert_tiers_gib"] = [100,155]
            self.assertEqual(collector.forecast(85,1,1,10)["alert_gib"],155)

    def meter_fixture(self, now, created):
        def wall(ts):
            t = collector.dt.datetime.fromtimestamp(ts,collector.PST)
            return dict(date=dict(year=t.year,month=t.month,day=t.day), time=dict(hour=t.hour,minute=t.minute))
        return dict(name="eth0",created=wall(created),updated=wall(now),
                    traffic=dict(total=dict(rx=500,tx=400),hour=[dict(**wall((now//3600-1)*3600),rx=10,tx=20)]))

    def test_mid_cycle_to_exact(self):
        first = collector.midnight(collector.dt.date(2027,1,18))
        cp = {}
        q = collector.meter(self.meter_fixture(first+3600, first+60),first+3600,cp)
        self.assertEqual(q["rx_bytes"],500)
        self.assertIn("vnstat_mid_cycle_init",cp["gaps"])
        self.assertFalse(q["complete"])
        next_hour = collector.midnight(collector.dt.date(2027,2,18))+3600
        cp["gaps"] = []
        q = collector.meter(self.meter_fixture(next_hour, first+60),next_hour,cp)
        self.assertEqual((q["rx_bytes"],q["tx_bytes"]), (10,20))
        self.assertFalse(cp["gaps"])

    def test_configured_baseline(self):
        with patch.dict(collector.BILLING,initial_cycle_start=str(collector.bounds(NOW)[0]),
                        initial_baseline_rx_bytes=35,initial_baseline_tx_bytes=60):
            q = collector.meter(self.meter_fixture(NOW,NOW-3600),NOW,{})
            self.assertEqual((q["rx_bytes"],q["tx_bytes"]),(535,460))

    def test_missing_hour_rejected(self):
        with self.assertRaisesRegex(ValueError,"meter_start_gap"):
            collector.meter(self.meter_fixture(NOW,NOW-40*86400),NOW,{})

    def test_config_files(self):
        f = self.root / "settings"
        f.write_text('{"billing":{"quota_gib":500},"interface":"ens3"}')
        with patch.dict(os.environ,VPS_OPS_CONFIG=str(f)):
            self.assertEqual(collector.load_config()["billing"]["alert_tiers_gib"],[350,425,475])
            self.assertEqual(collector.load_config(self.root/"absent")["interface"],"eth0")
        f.chmod(0o666)
        with self.assertRaises(PermissionError):
            collector.load_config(f)
        f.chmod(0o600)
        alias = self.root / "link"
        alias.symlink_to(f)
        with self.assertRaises(OSError):
            collector.load_config(alias)
        f.write_bytes(b" "*32769)
        with self.assertRaises(PermissionError):
            collector.load_config(f)

    def test_bad_config(self):
        for fields in [{"billing":{"reset_day_utc":True}},{"billing":{"quota_gib":0}},
                       {"billing":{"alert_tiers_gib":[20,10]}},{"interface":"eth0; bad"},
                       {"xray":{"unit":"-test.service"}},{"dashboard":{"host":"0.0.0.0"}}]:
            with self.assertRaises(ValueError):
                collector.validated(fields)

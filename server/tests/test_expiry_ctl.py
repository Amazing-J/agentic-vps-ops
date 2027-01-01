"""Exercise policy, archive, and restart paths using synthetic local files only."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SERVER = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("expiry", SERVER / "xray-expiry-ctl.py")
ctl = importlib.util.module_from_spec(spec)
with patch.dict(os.environ, {"VPS_OPS_CONFIG": "/nonexistent/config.json"}):
    spec.loader.exec_module(ctl)


class ExpiryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.config = root / "main.json"
        self.config.write_bytes((SERVER / "xray-config.example.json").read_bytes())
        self.original = self.config.read_bytes()
        self.policy = root / "policy/expiry.json"
        self.archive = root / "keys/disabled-users.json"
        self.users = self.read_users()
        self.secret = self.users["alice"]
        now = ctl.parse_dt("2027-01-31T12:00:00")
        def mock(patcher):
            self.addCleanup(patcher.stop)
            return patcher.start()
        mock(patch.multiple(ctl, EXPIRY_DIR=str(self.policy.parent), EXPIRY_FILE=str(self.policy),
                            EXPIRY_LOCK=str(root / "policy/expiry.lock"), XRAY_CFG=str(self.config),
                            KEYS_DIR=str(self.archive.parent), DISABLED_ARCHIVE=str(self.archive),
                            STATS_BIN=str(root / "missing"), now_cst=lambda: now))
        mock(patch.object(ctl.grp,"getgrnam"))
        mock(patch.object(ctl.os,"fchown"))
        self.run_command = mock(patch.object(subprocess,"run",return_value=subprocess.CompletedProcess([],0,b"active")))

    def read_users(self):
        return {u["email"]:u["id"] for u in ctl.get_xray_users(json.loads(self.config.read_text()))}

    def cli(self,*args):
        output = io.StringIO()
        with patch.object(sys,"argv",["expiry",*args]), contextlib.redirect_stdout(output):
            ctl.main()
        for credential in self.users.values():
            self.assertNotIn(credential,output.getvalue())
        return output.getvalue()

    def test_status_redacts(self):
        self.cli("set","alice","--permanent","--note",self.secret)
        self.assertEqual(len(json.loads(self.cli("status","--json"))["users"]),4)
        self.cli("disable","alice","--reason",self.secret)
        self.cli("status","--json")

    def test_owner_exemption(self):
        for args in [("set","owner","--expires","2027-02-01"),("disable","owner"),("renew","owner","--days","2")]:
            with self.assertRaises(ValueError):
                self.cli(*args)
        self.assertEqual(self.config.read_bytes(),self.original)

    def test_configurable_owner(self):
        with patch.object(ctl,"OWNER","alice"):
            with self.assertRaises(ValueError):
                self.cli("disable","alice")
            self.cli("disable","owner")
            self.assertIn("alice",self.read_users())

    def test_enforce_and_restore(self):
        self.cli("set","alice","--expires","2027-01-30")
        self.cli("check","--dry-run")
        self.assertEqual(self.read_users(),self.users)
        self.cli("check")
        self.assertNotIn("alice",self.read_users())
        self.assertEqual(self.archive.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.config.stat().st_mode & 0o777,0o640)
        self.assertEqual(json.loads(self.cli("alerts","--json"))["alerts"][0]["type"],"expired_disabled")
        self.cli("ack-alerts")
        self.assertFalse(json.loads(self.cli("alerts","--json"))["alerts"])
        self.cli("renew","alice","--months","1")
        self.assertEqual(self.read_users(),self.users)
        self.assertNotIn("alice",json.loads(self.archive.read_text())["users"])
        self.assertIn("2027-02-28",self.cli("status"))

    def test_extend_from_future(self):
        self.cli("set","alice","--expires","2028-02-29")
        self.assertIn("2029-02-28",self.cli("renew","alice","--years","1"))
        self.run_command.assert_not_called()

    def test_invalid_renewals(self):
        for arg in ("0","-1"):
            with self.assertRaises(ValueError):
                self.cli("renew","alice","--days",arg)

    def test_alert_ack(self):
        self.cli("set","alice","--expires","2027-02-02")
        self.assertIn("expiring_soon",self.cli("alerts"))
        for code in [0,1]:
            with self.assertRaises(SystemExit) as raised:
                self.cli("has-alerts")
            self.assertEqual(raised.exception.code,code)
            self.cli("ack-alerts")

    def test_disable_idempotent(self):
        self.cli("disable","alice")
        self.run_command.reset_mock()
        self.cli("disable","alice")
        self.run_command.assert_not_called()
        self.cli("set","alice","--permanent")
        self.assertEqual(self.read_users(),self.users)

    def test_failed_test(self):
        self.run_command.side_effect = subprocess.CalledProcessError(1,["xray"],stderr=self.secret)
        with self.assertRaises(RuntimeError) as exc:
            self.cli("disable","alice")
        self.assertNotIn(self.secret,str(exc.exception))
        self.assertEqual(self.config.read_bytes(),self.original)
        self.assertFalse(self.policy.exists())
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.run_command.call_count,1)
        self.assertEqual(self.run_command.call_args.args[0][1:3],["run","-test"])
        self.assertEqual(next(self.archive.parent.glob("*.bak.*")).read_bytes(), self.original)

    def test_restart_failure(self):
        ok = subprocess.CompletedProcess([],0,b"active")
        self.run_command.side_effect = [ok,subprocess.TimeoutExpired(["systemctl"],45),ok]
        with self.assertRaises(RuntimeError):
            self.cli("disable","alice")
        self.assertEqual(self.read_users(), self.users)
        self.assertEqual(self.run_command.call_args.args[0],["systemctl","restart","xray@main.service"])

    def test_no_credential_as_username(self):
        with self.assertRaises(ValueError) as err:
            self.cli("disable",self.secret)
        self.assertNotIn(self.secret,str(err.exception))

    def test_unsupported_config(self):
        with self.assertRaises(RuntimeError):
            ctl.get_xray_users({})

    def test_initial_failure_leaves_archive_untouched(self):
        self.run_command.return_value = subprocess.CompletedProcess([],1,b"")
        with self.assertRaises(RuntimeError):
            self.cli("disable","alice")
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.config.read_bytes(),self.original)

    def test_corrupt_policy_fails_closed(self):
        self.policy.parent.mkdir()
        self.policy.write_text("null")
        with self.assertRaises(ValueError):
            self.cli("disable","alice")
        self.run_command.assert_not_called()

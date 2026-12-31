import copy
import configparser
import io
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, call, patch


def install_import_stubs():
    if "requests" not in sys.modules:
        requests = ModuleType("requests")
        requests.exceptions = SimpleNamespace(
            RequestException=type("RequestException", (OSError,), {})
        )
        sys.modules["requests"] = requests

    if "aiohttp" not in sys.modules:
        aiohttp = ModuleType("aiohttp")
        aiohttp.ClientTimeout = lambda *args, **kwargs: None
        aiohttp.ClientSession = lambda *args, **kwargs: None
        sys.modules["aiohttp"] = aiohttp

    if "multidict" not in sys.modules:
        multidict = ModuleType("multidict")
        multidict.CIMultiDictProxy = type("CIMultiDictProxy", (), {})
        sys.modules["multidict"] = multidict

    if "selenium" not in sys.modules:
        selenium = ModuleType("selenium")
        webdriver = ModuleType("webdriver")
        webdriver.ChromeOptions = lambda: SimpleNamespace(add_argument=lambda *_: None)
        webdriver.Chrome = lambda *args, **kwargs: None
        selenium.webdriver = webdriver
        sys.modules["selenium"] = selenium
        sys.modules["selenium.webdriver"] = webdriver


install_import_stubs()
import run  # noqa: E402


class CertificateMonitoringTests(unittest.TestCase):
    def test_should_run_certificate_check_once_per_utc_day(self):
        self.assertFalse(
            run.should_run_certificate_check(
                {"certificate_last_checked_date": "2026-06-06"}, "2026-06-06"
            )
        )
        self.assertTrue(
            run.should_run_certificate_check(
                {"certificate_last_checked_date": "2026-06-05"}, "2026-06-06"
            )
        )
        self.assertTrue(run.should_run_certificate_check({}, "2026-06-06"))

    def test_certificate_alert_threshold_is_ten_days_or_less(self):
        now = datetime(2026, 6, 6, 12, 0, 0, tzinfo=timezone.utc)

        self.assertFalse(run.certificate_needs_alert(now + timedelta(days=11), now))
        self.assertTrue(run.certificate_needs_alert(now + timedelta(days=10), now))
        self.assertTrue(run.certificate_needs_alert(now + timedelta(days=1), now))
        self.assertTrue(run.certificate_needs_alert(now, now))
        self.assertTrue(run.certificate_needs_alert(now - timedelta(days=1), now))

    def test_certificate_days_remaining_rounds_up_partial_days(self):
        now = datetime(2026, 6, 6, 12, 0, 0, tzinfo=timezone.utc)

        self.assertEqual(11, run.certificate_days_remaining(now + timedelta(days=10, seconds=1), now))
        self.assertEqual(10, run.certificate_days_remaining(now + timedelta(days=10), now))
        self.assertEqual(1, run.certificate_days_remaining(now + timedelta(seconds=1), now))
        self.assertEqual(0, run.certificate_days_remaining(now, now))
        self.assertEqual(0, run.certificate_days_remaining(now - timedelta(seconds=1), now))
        self.assertEqual(-1, run.certificate_days_remaining(now - timedelta(days=1), now))

    def test_update_certificate_tracking_preserves_incident_state(self):
        original_state = {
            "incident_active": True,
            "incident_start": "2026-06-06T10:00:00+00:00",
            "incident_last_seen": "2026-06-06T10:05:00+00:00",
            "incident_duration": "5m 0s",
            "failures_total": 3,
        }
        saved_state = {}

        self.patch_tracking_io(original_state, saved_state)

        pending = {"html": "warning", "count": 1}
        run.update_certificate_tracking("2026-06-06", pending)

        for key, value in original_state.items():
            self.assertEqual(value, saved_state[key])
        self.assertEqual("2026-06-06", saved_state["certificate_last_checked_date"])
        self.assertEqual(pending, saved_state["certificate_pending_alert"])
        self.assertNotIn("certificate_last_alerted_date", saved_state)

    def patch_tracking_io(self, original_state, saved_state):
        self.addCleanup(setattr, run, "load_tracking", run.load_tracking)
        self.addCleanup(setattr, run, "save_tracking", run.save_tracking)
        run.load_tracking = lambda: copy.deepcopy(original_state)
        run.save_tracking = lambda data: saved_state.update(copy.deepcopy(data))


class SiteSchemeTests(unittest.TestCase):
    def setUp(self):
        self.original_print = run.print if hasattr(run, "print") else print
        run.print = lambda *args, **kwargs: None
        self.addCleanup(setattr, run, "print", self.original_print)

    def test_site_scheme_defaults_to_https(self):
        sites = {
            "sites": {
                "example.com": {
                    "check": True,
                    "endpoints": {"/": {"status": 200, "dom_contains": ""}},
                }
            }
        }

        self.assertEqual("https", run.get_site_scheme(sites["sites"]["example.com"]))
        self.assertEqual("https://example.com/", run.build_endpoint_url(sites, "example.com", "/"))

    def test_site_scheme_supports_http(self):
        sites = {
            "sites": {
                "localhost:8000": {
                    "check": True,
                    "scheme": "http",
                    "endpoints": {"/": {"status": 200, "dom_contains": ""}},
                }
            }
        }

        self.assertEqual("http", run.get_site_scheme(sites["sites"]["localhost:8000"]))
        self.assertEqual("http://localhost:8000/", run.build_endpoint_url(sites, "localhost:8000", "/"))

    def test_site_scheme_rejects_unknown_values(self):
        with self.assertRaises(ValueError):
            run.get_site_scheme({"scheme": "ftp"})

    def test_certificate_checks_skip_http_sites(self):
        sites = {
            "sites": {
                "localhost:8000": {
                    "check": True,
                    "scheme": "http",
                    "endpoints": {"/": {"status": 200, "dom_contains": ""}},
                }
            }
        }
        original_get_certificate_expiry = run.get_certificate_expiry
        run.get_certificate_expiry = lambda *_args, **_kwargs: self.fail(
            "HTTP sites should not fetch HTTPS certificates"
        )
        self.addCleanup(setattr, run, "get_certificate_expiry", original_get_certificate_expiry)

        self.assertEqual([], run.do_certificate_checks(sites))


class DnsBaselineTests(unittest.TestCase):
    def setUp(self):
        self.original_print = run.print if hasattr(run, "print") else print
        run.print = lambda *args, **kwargs: None
        self.addCleanup(setattr, run, "print", self.original_print)

    def make_sites(self, records=None, check=True):
        site_config = {
            "check": check,
            "endpoints": {"/": {"status": 200, "dom_contains": ""}},
        }
        if records is not None:
            site_config["dns_records"] = records

        return {
            "sites": {
                "example.com": site_config
            }
        }

    def test_parse_args_supports_dns_subcommands(self):
        self.assertEqual("monitor", run.parse_args([]).command)
        self.assertEqual("dns-scan", run.parse_args(["dns-scan"]).command)
        self.assertEqual("dns-baseline", run.parse_args(["dns-baseline"]).command)

    def test_dns_normalization_supports_common_record_types(self):
        mx_value = SimpleNamespace(preference=10, exchange="Mail.Example.COM")
        txt_value = SimpleNamespace(strings=[b"v=spf1 ", b"include:_spf.example.com"])

        self.assertEqual(
            "example.com.", run.normalize_dns_record_value("CNAME", "Example.COM")
        )
        self.assertEqual("ns1.example.com.", run.normalize_dns_record_value("NS", "NS1.Example.COM."))
        self.assertEqual("192.0.2.1", run.normalize_dns_record_value("A", "192.0.2.1"))
        self.assertEqual("2001:db8::1", run.normalize_dns_record_value("AAAA", "2001:db8::1"))
        self.assertEqual("10 mail.example.com.", run.normalize_dns_record_value("MX", mx_value))
        self.assertEqual(
            "v=spf1 include:_spf.example.com",
            run.normalize_dns_record_value("TXT", txt_value),
        )

    def test_build_dns_scan_document_resolves_enabled_configured_records(self):
        def resolver(name, record_type, lifetime=5):
            self.assertEqual("example.com", name)
            self.assertEqual("A", record_type)
            self.assertEqual(5, lifetime)
            return ["192.0.2.1"]

        scan = run.build_dns_scan_document(
            self.make_sites([{"name": "example.com", "type": "A"}]),
            resolver,
            "2026-06-06T12:00:00+00:00",
        )

        self.assertEqual("2026-06-06T12:00:00+00:00", scan["generated_at"])
        self.assertEqual(
            [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "A",
                    "values": ["192.0.2.1"],
                    "error": None,
                }
            ],
            scan["records"],
        )

    def test_configured_dns_records_inherit_from_parent_site_domain(self):
        records = run.get_configured_dns_records(self.make_sites())

        self.assertEqual(
            [
                {"site": "example.com", "name": "example.com", "type": "A"},
                {"site": "example.com", "name": "example.com", "type": "AAAA"},
                {"site": "example.com", "name": "example.com", "type": "MX"},
                {"site": "example.com", "name": "example.com", "type": "TXT"},
                {"site": "example.com", "name": "example.com", "type": "NS"},
            ],
            records,
        )

    def test_configured_dns_record_name_defaults_to_parent_site_domain(self):
        records = run.get_configured_dns_records(
            self.make_sites([{"type": "TXT"}])
        )

        self.assertEqual(
            [{"site": "example.com", "name": "example.com", "type": "TXT"}],
            records,
        )

    def test_build_dns_scan_document_skips_disabled_sites(self):
        scan = run.build_dns_scan_document(
            self.make_sites(check=False), lambda *_args, **_kwargs: self.fail()
        )

        self.assertEqual([], scan["records"])

    def test_build_dns_scan_document_treats_no_answer_as_empty_values(self):
        class FakeNoAnswer(Exception):
            pass

        original_dns_resolver = run.dns_resolver
        run.dns_resolver = SimpleNamespace(NoAnswer=FakeNoAnswer)
        self.addCleanup(setattr, run, "dns_resolver", original_dns_resolver)

        def resolver(_name, _record_type, lifetime=5):
            raise FakeNoAnswer("no AAAA")

        scan = run.build_dns_scan_document(
            self.make_sites([{"name": "example.com", "type": "AAAA"}]),
            resolver,
            "2026-06-06T12:00:00+00:00",
        )

        self.assertEqual([], scan["records"][0]["values"])
        self.assertIsNone(scan["records"][0]["error"])

    def test_compare_dns_scan_to_baseline_detects_no_drift(self):
        baseline = {
            "records": [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "A",
                    "values": ["192.0.2.1"],
                    "error": None,
                }
            ]
        }
        current = copy.deepcopy(baseline)

        self.assertEqual([], run.compare_dns_scan_to_baseline(current, baseline))

    def test_compare_dns_scan_to_baseline_detects_missing_baseline(self):
        variances = run.compare_dns_scan_to_baseline({"records": []}, None)

        self.assertEqual("missing_baseline", variances[0]["kind"])

    def test_compare_dns_scan_to_baseline_detects_missing_and_new_records(self):
        baseline = {
            "records": [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "A",
                    "values": ["192.0.2.1"],
                    "error": None,
                }
            ]
        }
        current = {
            "records": [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "MX",
                    "values": ["10 mail.example.com."],
                    "error": None,
                }
            ]
        }

        kinds = [
            variance["kind"]
            for variance in run.compare_dns_scan_to_baseline(current, baseline)
        ]

        self.assertEqual(["missing_record", "new_record"], kinds)

    def test_compare_dns_scan_to_baseline_detects_changed_values(self):
        baseline = {
            "records": [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "A",
                    "values": ["192.0.2.1"],
                    "error": None,
                }
            ]
        }
        current = {
            "records": [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "A",
                    "values": ["192.0.2.2"],
                    "error": None,
                }
            ]
        }

        variances = run.compare_dns_scan_to_baseline(current, baseline)

        self.assertEqual("changed_values", variances[0]["kind"])
        self.assertEqual(["192.0.2.1"], variances[0]["missing_values"])
        self.assertEqual(["192.0.2.2"], variances[0]["new_values"])

    def test_compare_dns_scan_to_baseline_detects_resolver_errors(self):
        baseline = {
            "records": [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "A",
                    "values": ["192.0.2.1"],
                    "error": None,
                }
            ]
        }
        current = {
            "records": [
                {
                    "site": "example.com",
                    "name": "example.com",
                    "type": "A",
                    "values": [],
                    "error": "DNS timeout",
                }
            ]
        }

        variances = run.compare_dns_scan_to_baseline(current, baseline)

        self.assertEqual("resolver_error", variances[0]["kind"])
        self.assertEqual("DNS timeout", variances[0]["message"])

    def test_dns_baseline_command_does_not_write_on_empty_or_wrong_confirmation(self):
        writes = []

        wrong_exit = run.run_dns_baseline_command(
            self.make_sites([{"name": "example.com", "type": "A"}]),
            resolver=lambda *_args, **_kwargs: ["192.0.2.1"],
            input_func=lambda _prompt: "WRONG",
            confirmation_code="ABC123",
            save_func=writes.append,
        )
        empty_exit = run.run_dns_baseline_command(
            self.make_sites([{"name": "example.com", "type": "A"}]),
            resolver=lambda *_args, **_kwargs: ["192.0.2.1"],
            input_func=lambda _prompt: "",
            confirmation_code="ABC123",
            save_func=writes.append,
        )

        self.assertEqual(1, wrong_exit)
        self.assertEqual(1, empty_exit)
        self.assertEqual([], writes)

    def test_dns_baseline_command_writes_on_matching_confirmation(self):
        writes = []

        exit_code = run.run_dns_baseline_command(
            self.make_sites([{"name": "example.com", "type": "A"}]),
            resolver=lambda *_args, **_kwargs: ["192.0.2.1"],
            input_func=lambda _prompt: "ABC123",
            confirmation_code="ABC123",
            save_func=writes.append,
        )

        self.assertEqual(0, exit_code)
        self.assertEqual(1, len(writes))
        self.assertEqual(["192.0.2.1"], writes[0]["records"][0]["values"])


class IncidentTrackingTests(unittest.TestCase):
    def setUp(self):
        self.original_print = run.print if hasattr(run, "print") else print
        run.print = lambda *args, **kwargs: None
        self.addCleanup(setattr, run, "print", self.original_print)

    def test_update_incident_tracking_starts_new_incident(self):
        original_state = {
            "incident_active": False,
            "incident_start": None,
            "incident_last_seen": None,
            "incident_duration": "0s",
            "failures_total": 0,
            "certificate_last_checked_date": "2026-06-06",
        }
        saved_state = {}
        self.patch_tracking_io(original_state, saved_state)

        updated = run.update_incident_tracking(2)

        self.assertTrue(updated["incident_active"])
        self.assertEqual(2, updated["failures_total"])
        self.assertIsNotNone(updated["incident_start"])
        self.assertIsNotNone(updated["incident_last_seen"])
        self.assertEqual("2026-06-06", updated["certificate_last_checked_date"])
        self.assertEqual(updated, saved_state)

    def test_update_incident_tracking_increments_existing_incident(self):
        original_state = {
            "incident_active": True,
            "incident_start": "2026-06-06T10:00:00+00:00",
            "incident_last_seen": "2026-06-06T10:05:00+00:00",
            "incident_duration": "5m 0s",
            "failures_total": 3,
            "certificate_last_checked_date": "2026-06-06",
        }
        saved_state = {}
        self.patch_tracking_io(original_state, saved_state)

        updated = run.update_incident_tracking(2)

        self.assertTrue(updated["incident_active"])
        self.assertEqual(5, updated["failures_total"])
        self.assertEqual("2026-06-06T10:00:00+00:00", updated["incident_start"])
        self.assertEqual("2026-06-06", updated["certificate_last_checked_date"])
        self.assertEqual(updated, saved_state)

    def test_update_incident_tracking_resets_incident_but_preserves_certificate_state(self):
        original_state = {
            "incident_active": True,
            "incident_start": "2026-06-06T10:00:00+00:00",
            "incident_last_seen": "2026-06-06T10:05:00+00:00",
            "incident_duration": "5m 0s",
            "failures_total": 3,
            "certificate_last_checked_date": "2026-06-06",
            "certificate_last_alerted_date": "2026-06-06",
        }
        saved_state = {}
        self.patch_tracking_io(original_state, saved_state)

        updated = run.update_incident_tracking(0)

        self.assertFalse(updated["incident_active"])
        self.assertIsNone(updated["incident_start"])
        self.assertIsNone(updated["incident_last_seen"])
        self.assertEqual("0s", updated["incident_duration"])
        self.assertEqual(0, updated["failures_total"])
        self.assertEqual("2026-06-06", updated["certificate_last_checked_date"])
        self.assertEqual("2026-06-06", updated["certificate_last_alerted_date"])
        self.assertEqual(updated, saved_state)

    def patch_tracking_io(self, original_state, saved_state):
        self.addCleanup(setattr, run, "load_tracking", run.load_tracking)
        self.addCleanup(setattr, run, "save_tracking", run.save_tracking)
        run.load_tracking = lambda: copy.deepcopy(original_state)
        run.save_tracking = lambda data: saved_state.update(copy.deepcopy(data))


class DisabledSiteTrackingTests(unittest.TestCase):
    def setUp(self):
        self.original_print = run.print if hasattr(run, "print") else print
        run.print = lambda *args, **kwargs: None
        self.addCleanup(setattr, run, "print", self.original_print)
        self.now = datetime(2026, 6, 6, 12, 0, 0, tzinfo=timezone.utc)

    def test_update_disabled_site_tracking_starts_newly_disabled_site(self):
        saved_state = {}
        self.patch_tracking_io({"disabled_site_tracking": {}}, saved_state)

        _, reminders = run.update_disabled_site_tracking(
            self.make_sites({"example.com": False}), self.now
        )

        self.assertEqual([], reminders)
        self.assertEqual(
            "2026-06-06T12:00:00+00:00",
            saved_state["disabled_site_tracking"]["example.com"]["first_seen_disabled"],
        )

    def test_disabled_site_tracking_does_not_remind_before_six_hours(self):
        saved_state = {}
        self.patch_tracking_io(
            {
                "disabled_site_tracking": {
                    "example.com": {
                        "first_seen_disabled": "2026-06-06T06:01:00+00:00",
                        "last_seen_disabled": "2026-06-06T11:59:00+00:00",
                        "last_reminder_sent": None,
                    }
                }
            },
            saved_state,
        )

        _, reminders = run.update_disabled_site_tracking(
            self.make_sites({"example.com": False}), self.now
        )

        self.assertEqual([], reminders)
        self.assertIsNone(
            saved_state["disabled_site_tracking"]["example.com"]["last_reminder_sent"]
        )

    def test_disabled_site_tracking_reminds_at_six_hours(self):
        saved_state = {}
        self.patch_tracking_io(
            {
                "disabled_site_tracking": {
                    "example.com": {
                        "first_seen_disabled": "2026-06-06T06:00:00+00:00",
                        "last_seen_disabled": "2026-06-06T11:59:00+00:00",
                        "last_reminder_sent": None,
                    }
                }
            },
            saved_state,
        )

        _, reminders = run.update_disabled_site_tracking(
            self.make_sites({"example.com": False}), self.now
        )

        self.assertEqual(1, len(reminders))
        self.assertEqual("example.com", reminders[0]["site"])
        self.assertEqual(360, reminders[0]["disabled_minutes"])
        self.assertIsNone(
            saved_state["disabled_site_tracking"]["example.com"]["last_reminder_sent"],
        )

    def test_disabled_site_tracking_waits_six_hours_between_reminders(self):
        saved_state = {}
        self.patch_tracking_io(
            {
                "disabled_site_tracking": {
                    "example.com": {
                        "first_seen_disabled": "2026-06-06T00:00:00+00:00",
                        "last_seen_disabled": "2026-06-06T11:59:00+00:00",
                        "last_reminder_sent": "2026-06-06T06:01:00+00:00",
                    }
                }
            },
            saved_state,
        )

        _, reminders = run.update_disabled_site_tracking(
            self.make_sites({"example.com": False}), self.now
        )

        self.assertEqual([], reminders)
        self.assertEqual(
            "2026-06-06T06:01:00+00:00",
            saved_state["disabled_site_tracking"]["example.com"]["last_reminder_sent"],
        )

    def test_disabled_site_tracking_repeats_after_another_six_hours(self):
        saved_state = {}
        self.patch_tracking_io(
            {
                "disabled_site_tracking": {
                    "example.com": {
                        "first_seen_disabled": "2026-06-06T00:00:00+00:00",
                        "last_seen_disabled": "2026-06-06T11:59:00+00:00",
                        "last_reminder_sent": "2026-06-06T06:00:00+00:00",
                    }
                }
            },
            saved_state,
        )

        _, reminders = run.update_disabled_site_tracking(
            self.make_sites({"example.com": False}), self.now
        )

        self.assertEqual(1, len(reminders))
        self.assertEqual("example.com", reminders[0]["site"])
        self.assertEqual(
            "2026-06-06T06:00:00+00:00",
            saved_state["disabled_site_tracking"]["example.com"]["last_reminder_sent"],
        )

    def test_disabled_site_tracking_clears_reenabled_sites(self):
        saved_state = {}
        self.patch_tracking_io(
            {
                "disabled_site_tracking": {
                    "example.com": {
                        "first_seen_disabled": "2026-06-06T06:00:00+00:00",
                        "last_seen_disabled": "2026-06-06T11:59:00+00:00",
                        "last_reminder_sent": None,
                    }
                }
            },
            saved_state,
        )

        _, reminders = run.update_disabled_site_tracking(
            self.make_sites({"example.com": True}), self.now
        )

        self.assertEqual([], reminders)
        self.assertEqual({}, saved_state["disabled_site_tracking"])

    def test_disabled_site_tracking_removes_sites_no_longer_configured(self):
        saved_state = {}
        self.patch_tracking_io(
            {
                "disabled_site_tracking": {
                    "removed.example": {
                        "first_seen_disabled": "2026-06-06T06:00:00+00:00",
                        "last_seen_disabled": "2026-06-06T11:59:00+00:00",
                        "last_reminder_sent": None,
                    }
                }
            },
            saved_state,
        )

        _, reminders = run.update_disabled_site_tracking(
            self.make_sites({"example.com": True}), self.now
        )

        self.assertEqual([], reminders)
        self.assertEqual({}, saved_state["disabled_site_tracking"])

    def test_update_incident_tracking_reset_preserves_disabled_site_tracking(self):
        original_state = {
            "incident_active": True,
            "incident_start": "2026-06-06T10:00:00+00:00",
            "incident_last_seen": "2026-06-06T10:05:00+00:00",
            "incident_duration": "5m 0s",
            "failures_total": 3,
            "disabled_site_tracking": {
                "example.com": {
                    "first_seen_disabled": "2026-06-06T06:00:00+00:00",
                    "last_seen_disabled": "2026-06-06T11:59:00+00:00",
                    "last_reminder_sent": None,
                }
            },
        }
        saved_state = {}
        self.patch_tracking_io(original_state, saved_state)

        updated = run.update_incident_tracking(0)

        self.assertEqual(
            original_state["disabled_site_tracking"],
            updated["disabled_site_tracking"],
        )
        self.assertEqual(updated, saved_state)

    def make_sites(self, checks_by_site):
        return {
            "sites": {
                site: {
                    "check": should_check,
                    "endpoints": {"/": {"status": 200, "dom_contains": ""}},
                }
                for site, should_check in checks_by_site.items()
            }
        }

    def patch_tracking_io(self, original_state, saved_state):
        self.addCleanup(setattr, run, "load_tracking", run.load_tracking)
        self.addCleanup(setattr, run, "save_tracking", run.save_tracking)
        run.load_tracking = lambda: copy.deepcopy(original_state)
        run.save_tracking = lambda data: saved_state.update(copy.deepcopy(data))


class HeartbeatSnoozeTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)
        self.websites = {
            "sites": {
                site: {"check": True, "endpoints": {"/": {}, "/status": {}}}
                for site in ("a.example", "b.example")
            }
        }
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(run, "scriptdir", directory))
        self.clock = self.enterContext(patch.object(run, "datetime", wraps=datetime))
        self.clock.now.return_value = self.now
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {
            "ALERTS_EMAIL": "alerts@example.com",
            "ESCALATION_EMAIL": "escalation@example.com",
            "MAILGUN_DOMAIN": "mg.example.com",
            "MAILGUN_PRIVATE_KEY": "test-key",
            "MAILGUN_FROM": "monitor@example.com",
        }
        self.enterContext(patch.object(run, "PARSER", parser))
        self.enterContext(patch.object(parser, "read"))
        self.enterContext(patch.object(run, "ALERTS", []))
        self.render = self.enterContext(patch.object(run, "get_email_markup"))
        self.send = self.enterContext(patch.object(run, "send_urgent_email"))
        self.send.return_value = SimpleNamespace(status_code=200)
        self.post = self.enterContext(patch.object(run.requests, "post", create=True))
        self.post.return_value = SimpleNamespace(status_code=200)

    def alert(self, site, nonce, endpoint="/"):
        return {"alert": {"site": site, "nonce": nonce, "endpoint": endpoint}}

    def seed_incident(self, minutes, deadline, last_reminder_window=None):
        run.save_tracking(
            {
                "incident_active": True,
                "incident_start": (self.now - timedelta(minutes=minutes)).isoformat(),
                "failures_total": 10,
                "heartbeat_snoozes": (
                    {"a.example": deadline.isoformat()} if deadline else {}
                ),
                "heartbeat_last_reminder_window": last_reminder_window,
                "certificate_last_checked_date": "2026-12-26",
            }
        )

    def test_command_records_exactly_24_hours_and_preserves_other_state(self):
        self.seed_incident(30, self.now)
        args = run.parse_args(["--snooze", "a.example"])
        self.assertEqual(
            0, run.snooze_heartbeat_site(args.snooze, self.websites, args.hours)
        )
        tracking = run.load_tracking()
        self.assertEqual(
            (self.now, self.now + timedelta(hours=24)),
            run.read_heartbeat_snoozes(tracking)["a.example"],
        )
        self.assertEqual("2026-12-26", tracking["certificate_last_checked_date"])
        self.assertEqual(10, tracking["failures_total"])

    def test_confirmation_posts_after_saving_and_releasing_tracking_lock(self):
        deadline = self.now + timedelta(hours=48)

        def verify_confirmation(url, *, data, **kwargs):
            with run.tracking_lock(wait=False) as acquired:
                self.assertTrue(acquired)
                tracking = run.load_tracking()
                self.assertEqual(
                    deadline.isoformat(), tracking["heartbeat_snoozes"]["a.example"]
                )
            self.assertEqual("https://api.mailgun.net/v3/mg.example.com/messages", url)
            self.assertFalse(kwargs["allow_redirects"])
            self.assertEqual(["alerts@example.com"], data["to"])
            self.assertEqual("Heartbeat snooze applied for a.example", data["subject"])
            self.assertIn(deadline.isoformat(), data["text"])
            return SimpleNamespace(status_code=200)

        self.post.side_effect = verify_confirmation
        self.assertEqual(0, run.snooze_heartbeat_site("a.example", self.websites, 48))
        self.post.assert_called_once()

    def test_confirmation_failure_leaves_snooze_in_effect(self):
        for status in (503, None):
            with self.subTest(status=status):
                self.post.reset_mock(return_value=True, side_effect=True)
                if status is None:
                    self.post.side_effect = run.requests.exceptions.RequestException()
                else:
                    self.post.return_value = SimpleNamespace(status_code=status)
                with self.assertLogs(run.LOGGER, "WARNING") as logs:
                    self.assertEqual(0, run.snooze_heartbeat_site("a.example", self.websites))
                self.assertIn("Snooze saved", logs.output[0])
                self.assertIn("a.example", run.load_tracking()["heartbeat_snoozes"])
                self.post.assert_called_once()

    def test_failed_save_does_not_send_confirmation(self):
        with patch.object(run, "save_tracking", return_value=False):
            self.assertEqual(1, run.snooze_heartbeat_site("a.example", self.websites))
        self.post.assert_not_called()

    def test_custom_duration_controls_expiry_reminder(self):
        self.seed_incident(0, None)
        args = run.parse_args(["--snooze", "a.example", "--hours", "48"])
        self.assertEqual(
            0, run.snooze_heartbeat_site(args.snooze, self.websites, args.hours)
        )
        started_at = self.now
        deadline = started_at + timedelta(hours=48)
        self.assertEqual(
            (started_at, deadline),
            run.read_heartbeat_snoozes(run.load_tracking())["a.example"],
        )

        run.ALERTS.append(self.alert("a.example", "failing"))
        self.clock.now.return_value = started_at + timedelta(hours=24)
        run.handle_heartbeat_alerts(self.websites, self.clock.now.return_value)
        self.send.assert_not_called()

        self.clock.now.return_value = deadline
        run.handle_heartbeat_alerts(self.websites, deadline)
        self.send.assert_called_once()
        self.assertEqual({}, run.load_tracking()["heartbeat_snoozes"])

    def test_active_snoozes_keep_rollback_compatible_deadlines_after_upgrade(self):
        legacy_deadline = self.now + timedelta(hours=12)
        custom_start = self.now - timedelta(hours=1)
        custom_deadline = custom_start + timedelta(hours=48)
        self.seed_incident(20, legacy_deadline)
        tracking = run.load_tracking()
        tracking["heartbeat_snoozes"]["b.example"] = {
            "started_at": custom_start.isoformat(),
            "deadline": custom_deadline.isoformat(),
        }
        run.save_tracking(tracking)
        run.ALERTS.extend(
            [self.alert("a.example", "legacy"), self.alert("b.example", "custom")]
        )

        self.assertEqual(
            {"legacy", "custom"}, run.handle_heartbeat_alerts(self.websites, self.now)
        )
        self.send.assert_not_called()
        tracking = run.load_tracking()
        # The previous release parses the on-disk values directly with fromisoformat.
        rollback_deadlines = {
            site: datetime.fromisoformat(raw_deadline)
            for site, raw_deadline in tracking["heartbeat_snoozes"].items()
        }
        self.assertEqual(
            {"a.example": legacy_deadline, "b.example": custom_deadline},
            rollback_deadlines,
        )
        self.assertEqual(
            (custom_start, custom_deadline),
            run.read_heartbeat_snoozes(tracking)["b.example"],
        )

    def test_rollback_renewal_ignores_start_for_previous_deadline(self):
        self.assertEqual(0, run.snooze_heartbeat_site("a.example", self.websites, 48))
        tracking = run.load_tracking()
        # A rolled-back operator renews for 24 hours and only rewrites the deadline.
        renewed_start = self.now + timedelta(hours=1)
        renewed_deadline = renewed_start + timedelta(hours=24)
        tracking["heartbeat_snoozes"]["a.example"] = renewed_deadline.isoformat()
        run.save_tracking(tracking)

        self.clock.now.return_value = renewed_start
        run.handle_heartbeat_alerts(self.websites, self.now + timedelta(minutes=30))
        self.assertEqual(
            (renewed_start, renewed_deadline),
            run.read_heartbeat_snoozes(run.load_tracking())["a.example"],
        )

    def test_duration_that_overflows_expiry_leaves_state_intact(self):
        self.seed_incident(30, self.now)
        tracking = run.load_tracking()
        with self.assertLogs(run.LOGGER, "ERROR"):
            self.assertEqual(
                1, run.snooze_heartbeat_site("a.example", self.websites, 10**20)
            )
        self.assertEqual(tracking, run.load_tracking())

    def test_command_rejects_unknown_site_and_a_disabled_site(self):
        self.websites["sites"]["b.example"]["check"] = False
        for site in ("missing.example", "b.example"):
            with self.subTest(site=site), self.assertLogs(run.LOGGER, "ERROR"):
                self.assertEqual(1, run.snooze_heartbeat_site(site, self.websites))
        self.assertNotIn("heartbeat_snoozes", run.load_tracking())

    def test_snoozed_failures_still_count_but_are_excluded_from_email(self):
        self.seed_incident(10, self.now + timedelta(hours=1))
        other = self.alert("b.example", "other")
        run.ALERTS.extend(
            [
                self.alert("a.example", "first"),
                self.alert("a.example", "second", "/status"),
                other,
            ]
        )
        self.assertEqual(
            {"first", "second"}, run.handle_heartbeat_alerts(self.websites, self.now)
        )
        self.render.assert_called_once_with([other])
        self.assertEqual(1, self.send.call_args.args[1])
        self.assertEqual(
            {"first", "second"}, self.send.call_args.kwargs["excluded_attachment_nonces"]
        )
        self.assertEqual(13, run.load_tracking()["failures_total"])

    def test_force_email_respects_active_snooze(self):
        self.seed_incident(10, self.now + timedelta(hours=1))
        run.ALERTS.append(self.alert("a.example", "first"))
        with patch.object(run, "FORCE_EMAIL", True):
            run.handle_heartbeat_alerts(self.websites, self.now)
        self.send.assert_not_called()
        self.assertTrue(run.load_tracking()["incident_active"])

    def test_recovery_clears_snooze_even_when_another_site_is_failing(self):
        self.seed_incident(10, self.now + timedelta(hours=1))
        other = self.alert("b.example", "other")
        run.ALERTS.append(other)
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertEqual({}, run.load_tracking()["heartbeat_snoozes"])
        recurring = self.alert("a.example", "recurring")
        run.ALERTS.append(recurring)
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.render.assert_called_with([other, recurring])

    def test_pass_started_before_snooze_cannot_clear_it(self):
        check_started_at = self.now - timedelta(seconds=1)
        self.assertEqual(0, run.snooze_heartbeat_site("a.example", self.websites, 6))
        run.handle_heartbeat_alerts(self.websites, check_started_at)
        self.assertIn("a.example", run.load_tracking()["heartbeat_snoozes"])

        later_check = self.now + timedelta(seconds=1)
        run.handle_heartbeat_alerts(self.websites, later_check)
        self.assertEqual({}, run.load_tracking()["heartbeat_snoozes"])

    def test_invalid_snooze_deadline_does_not_block_other_alerts(self):
        self.seed_incident(10, self.now + timedelta(hours=1))
        state = run.load_tracking()
        # A partial custom window must be discarded without affecting a legacy snooze.
        state["heartbeat_snoozes"]["b.example"] = {"deadline": self.now.isoformat()}
        run.save_tracking(state)
        other = self.alert("b.example", "other")
        run.ALERTS.extend([self.alert("a.example", "snoozed"), other])

        with self.assertLogs(run.LOGGER, "WARNING") as logs:
            run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertIn("b.example", logs.output[0])
        self.render.assert_called_once_with([other])
        self.assertEqual(
            {"a.example": (self.now - timedelta(hours=23), self.now + timedelta(hours=1))},
            run.read_heartbeat_snoozes(run.load_tracking()),
        )

    def test_invalid_snooze_map_is_repaired_by_monitor_or_command(self):
        for use_command in (False, True):
            with self.subTest(use_command=use_command):
                run.save_tracking({"heartbeat_snoozes": None})
                with self.assertLogs(run.LOGGER, "WARNING"):
                    if use_command:
                        self.assertEqual(
                            0, run.snooze_heartbeat_site("a.example", self.websites)
                        )
                    else:
                        run.handle_heartbeat_alerts(self.websites, self.now)
                expected = (
                    {"a.example": (self.now, self.now + timedelta(hours=24))}
                    if use_command
                    else {}
                )
                tracking = run.load_tracking()
                self.assertIsInstance(tracking["heartbeat_snoozes"], dict)
                self.assertEqual(expected, run.read_heartbeat_snoozes(tracking))

    def test_expiry_sends_once_off_cadence_using_shared_escalation_age(self):
        self.seed_incident(1441, self.now, last_reminder_window=96)
        expired = self.alert("a.example", "expired")
        run.ALERTS.extend([expired, self.alert("b.example", "other")])
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.render.assert_called_once_with([expired])
        self.assertEqual("escalation@example.com", self.send.call_args.args[4])
        self.assertEqual({}, run.load_tracking()["heartbeat_snoozes"])
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.send.assert_called_once()

    def test_failed_expiry_send_retries_on_next_check(self):
        self.seed_incident(1441, self.now)
        run.ALERTS.append(self.alert("a.example", "expired"))
        self.send.return_value = SimpleNamespace(status_code=503)
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertIn("a.example", run.load_tracking()["heartbeat_snoozes"])
        self.send.return_value = SimpleNamespace(status_code=200)
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertEqual(2, self.send.call_count)
        self.assertEqual({}, run.load_tracking()["heartbeat_snoozes"])

    def test_transport_failure_keeps_expiry_pending(self):
        self.seed_incident(1441, self.now)
        run.ALERTS.append(self.alert("a.example", "expired"))
        self.send.side_effect = run.requests.exceptions.RequestException("timed out")
        with self.assertLogs(run.LOGGER, "ERROR"):
            run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertIn("a.example", run.load_tracking()["heartbeat_snoozes"])

        self.send.side_effect = None
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertEqual(2, self.send.call_count)
        self.assertEqual({}, run.load_tracking()["heartbeat_snoozes"])

    def test_successful_send_retries_if_acknowledgment_could_not_be_saved(self):
        self.seed_incident(1441, self.now, last_reminder_window=96)
        run.ALERTS.append(self.alert("a.example", "expired"))
        save = run.save_tracking

        def fail_acknowledgment(data):
            return save(data) if data["heartbeat_snoozes"] else False

        with patch.object(run, "save_tracking", side_effect=fail_acknowledgment):
            with self.assertLogs(run.LOGGER, "WARNING"):
                run.handle_heartbeat_alerts(self.websites, self.now)

        self.assertIn("a.example", run.load_tracking()["heartbeat_snoozes"])
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertEqual(2, self.send.call_count)
        self.assertEqual({}, run.load_tracking()["heartbeat_snoozes"])

    def test_expiry_send_does_not_block_or_clear_a_renewal(self):
        self.seed_incident(1441, self.now)
        run.ALERTS.append(self.alert("a.example", "expired"))

        def renew_while_sending(*args, **kwargs):
            self.assertEqual(0, run.snooze_heartbeat_site("a.example", self.websites))
            return SimpleNamespace(status_code=200)

        self.send.side_effect = renew_while_sending
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertEqual(
            (self.now, self.now + timedelta(hours=24)),
            run.read_heartbeat_snoozes(run.load_tracking())["a.example"],
        )

    def test_slow_passes_catch_up_once_per_reminder_window_and_escalate(self):
        self.seed_incident(0, None)
        run.ALERTS.append(self.alert("a.example", "failing"))
        # The slow-pass pattern from the review never lands on a 15-minute
        # boundary, including the first window after escalation.
        for minute in range(29, 306, 3):
            checked_at = self.now + timedelta(minutes=minute)
            self.clock.now.return_value = checked_at
            run.handle_heartbeat_alerts(self.websites, checked_at)

        calls = self.send.call_args_list
        self.assertEqual(
            [29, *range(32, 303, 15)],
            [int(call.args[2].split("m")[0]) for call in calls],
        )
        self.assertEqual("alerts@example.com", calls[-2].args[4])
        self.assertEqual("escalation@example.com", calls[-1].args[4])
        self.assertEqual(20, run.load_tracking()["heartbeat_last_reminder_window"])

    def test_rejected_regular_reminder_stays_due_in_the_same_window(self):
        self.seed_incident(46, None, last_reminder_window=2)
        run.ALERTS.append(self.alert("a.example", "failing"))
        self.send.side_effect = [
            SimpleNamespace(status_code=503),
            SimpleNamespace(status_code=200),
        ]
        for minutes in range(3):
            checked_at = self.now + timedelta(minutes=minutes)
            self.clock.now.return_value = checked_at
            run.handle_heartbeat_alerts(self.websites, checked_at)
        self.assertEqual(2, self.send.call_count)
        self.assertEqual(3, run.load_tracking()["heartbeat_last_reminder_window"])

    def test_recovery_forgets_the_previous_incident_reminder_window(self):
        self.seed_incident(301, None, last_reminder_window=20)
        run.handle_heartbeat_alerts(self.websites, self.now)
        self.assertNotIn("heartbeat_last_reminder_window", run.load_tracking())


class HeartbeatExecutionTests(unittest.TestCase):
    def test_heartbeat_creates_an_event_loop_on_each_run(self):
        sites = {
            "sites": {
                "enabled.example": {
                    "check": True,
                    "endpoints": {"/one": {}, "/two": {}},
                },
                "disabled.example": {"check": False, "endpoints": {"/skip": {}}},
            },
        }
        with patch.object(run, "do_endpoint_check", new_callable=AsyncMock) as check:
            run.do_heartbeat_check(sites)
            run.do_heartbeat_check(sites)

        expected_pass = [
            call(sites, "enabled.example", "/one"),
            call(sites, "enabled.example", "/two"),
        ]
        self.assertEqual(expected_pass * 2, check.await_args_list)


class MonitorOverlapTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(run, "scriptdir", directory))
        self.enterContext(patch.object(run, "SCREENSHOTS_ENABLED", False, create=True))
        parser = configparser.ConfigParser()
        parser["DEFAULT"]["ALERTS_EMAIL"] = "alerts@example.com"
        self.enterContext(patch.object(run, "PARSER", parser))
        self.heartbeat = self.enterContext(patch.object(run, "do_heartbeat_check"))
        self.certificates = self.enterContext(
            patch.object(run, "do_certificate_checks", return_value=[])
        )
        self.send = self.enterContext(
            patch.object(
                run, "send_urgent_email", return_value=SimpleNamespace(status_code=200)
            )
        )
        self.websites = {"sites": {"disabled.example": {"check": False}}}
        first_seen = datetime.now(timezone.utc) - timedelta(hours=7)
        run.save_tracking(
            {
                "incident_active": True,
                "disabled_site_tracking": {
                    "disabled.example": {"first_seen_disabled": first_seen.isoformat()}
                },
            }
        )

    def test_busy_heartbeat_still_runs_certificate_check_and_disabled_reminder(self):
        with run.tracking_lock("heartbeat.lock"):
            self.assertEqual(0, run.monitor_websites(self.websites))
        self.heartbeat.assert_not_called()
        self.certificates.assert_called_once_with(self.websites)
        self.send.assert_called_once()
        self.assertIn("MONITORING DISABLED REMINDER", self.send.call_args.kwargs["subject"])
        self.assertTrue(run.load_tracking()["incident_active"])

    def test_forced_certificate_check_can_run_while_heartbeat_is_busy(self):
        run.update_certificate_tracking(run.utc_today_str())
        with patch.object(run, "FORCE_CERTIFICATE_CHECK", True):
            with run.tracking_lock("heartbeat.lock"):
                self.assertEqual(0, run.monitor_websites(self.websites))
        self.heartbeat.assert_not_called()
        self.certificates.assert_called_once_with(self.websites)

    def test_busy_certificate_pass_does_not_duplicate_checks_or_block_reminder(self):
        with run.tracking_lock("certificate.lock"):
            self.assertEqual(0, run.monitor_websites(self.websites))
        self.heartbeat.assert_called_once_with(self.websites)
        self.certificates.assert_not_called()
        self.send.assert_called_once()
        self.assertIn("MONITORING DISABLED REMINDER", self.send.call_args.kwargs["subject"])


    def test_busy_disabled_reminder_does_not_duplicate_send_or_block_certificates(self):
        with run.tracking_lock("disabled-reminders.lock"):
            self.assertEqual(0, run.monitor_websites(self.websites))
        self.send.assert_not_called()
        self.certificates.assert_called_once_with(self.websites)

    def test_mailgun_failure_retries_disabled_reminder_without_blocking_certificates(self):
        self.send.side_effect = [
            run.requests.exceptions.RequestException("test connection failure"),
            SimpleNamespace(status_code=200),
        ]
        self.assertEqual(1, run.monitor_websites(self.websites))
        self.certificates.assert_called_once_with(self.websites)
        state = run.load_tracking()["disabled_site_tracking"]["disabled.example"]
        self.assertIsNone(state["last_reminder_sent"])

        self.assertEqual(0, run.monitor_websites(self.websites))
        state = run.load_tracking()["disabled_site_tracking"]["disabled.example"]
        self.assertTrue(state["last_reminder_sent"])
        self.assertEqual(0, run.monitor_websites(self.websites))
        self.assertEqual(2, self.send.call_count)

    def test_certificate_email_retries_without_rechecking_certificates(self):
        self.websites["sites"].clear()
        self.certificates.return_value = [
            {
                "domain": "certificate.example",
                "expires_at": datetime(2026, 6, 6, 12, tzinfo=timezone.utc),
                "days_remaining": 2,
                "exception": None,
            }
        ]
        self.send.side_effect = [
            SimpleNamespace(status_code=503),
            SimpleNamespace(status_code=302),
            SimpleNamespace(status_code=202),
        ]

        with patch.object(run, "utc_today_str", return_value="2026-06-04"):
            self.assertEqual(1, run.monitor_websites(self.websites))
            tracking = run.load_tracking()
            self.assertEqual("2026-06-04", tracking["certificate_last_checked_date"])
            self.assertIsNone(tracking.get("certificate_last_alerted_date"))
            self.assertEqual(1, tracking["certificate_pending_alert"]["count"])
            self.assertEqual(1, run.monitor_websites(self.websites))
            self.assertIn("certificate_pending_alert", run.load_tracking())
            self.assertEqual(0, run.monitor_websites(self.websites))
            self.assertEqual(0, run.monitor_websites(self.websites))

        self.certificates.assert_called_once_with(self.websites)
        self.assertEqual([self.send.call_args_list[0]] * 3, self.send.call_args_list)
        tracking = run.load_tracking()
        self.assertEqual("2026-06-04", tracking["certificate_last_alerted_date"])
        self.assertNotIn("certificate_pending_alert", tracking)

    def test_new_daily_result_clears_a_stale_certificate_warning(self):
        run.update_certificate_tracking(
            "2026-06-04",
            {"html": "warning", "count": 1, "observed_at": "2026-06-04T12:00:00+00:00"},
        )
        self.websites["sites"].clear()
        with patch.object(run, "utc_today_str", return_value="2026-06-05"):
            self.assertEqual(0, run.monitor_websites(self.websites))

        self.certificates.assert_called_once_with(self.websites)
        self.send.assert_not_called()
        tracking = run.load_tracking()
        self.assertEqual("2026-06-05", tracking["certificate_last_checked_date"])
        self.assertNotIn("certificate_pending_alert", tracking)

    def test_certificate_warning_is_attempted_when_daily_state_cannot_be_saved(self):
        self.websites["sites"].clear()
        self.certificates.return_value = [
            {"domain": "certificate.example", "expires_at": None, "exception": "TLS error"},
        ]
        save = run.save_tracking

        def save_without_certificate_state(tracking):
            if "certificate_pending_alert" in tracking:
                return False
            return save(tracking)

        with patch.object(run, "save_tracking", side_effect=save_without_certificate_state):
            self.assertEqual(1, run.monitor_websites(self.websites))

        self.send.assert_called_once()
        self.assertIn("CERTIFICATE EXPIRY WARNING", self.send.call_args.kwargs["subject"])
        self.assertIsNone(run.load_tracking().get("certificate_last_alerted_date"))

    def test_unsaved_new_disabled_site_reports_failure_before_reminder_is_due(self):
        run.save_tracking({"disabled_site_tracking": {}})
        save = run.save_tracking

        def save_without_disabled_site(tracking):
            if tracking.get("disabled_site_tracking"):
                return False
            return save(tracking)

        with patch.object(run, "save_tracking", side_effect=save_without_disabled_site):
            self.assertEqual(1, run.monitor_websites(self.websites))

        self.send.assert_not_called()
        self.certificates.assert_called_once_with(self.websites)
        self.assertEqual({}, run.load_tracking()["disabled_site_tracking"])

    def test_dry_run_leaves_due_reminders_unacknowledged(self):
        today = "2026-06-04"
        run.update_certificate_tracking(
            today,
            {"html": "warning", "count": 1, "observed_at": "2026-06-04T12:00:00+00:00"},
        )
        before = run.load_tracking()
        self.send.return_value = None
        with patch.object(run, "DRY_RUN", True), patch.object(
            run, "utc_today_str", return_value=today
        ):
            self.assertEqual(0, run.monitor_websites(self.websites))
        self.assertEqual(2, self.send.call_count)
        self.certificates.assert_not_called()
        self.assertEqual(before, run.load_tracking())


class AlertCadenceTests(unittest.TestCase):
    def test_alert_email_cadence_suppresses_short_incidents(self):
        self.assertFalse(run.should_send_alert_email(0))
        self.assertFalse(run.should_send_alert_email(4))

    def test_alert_email_cadence_sends_between_five_and_twenty_nine_minutes(self):
        self.assertTrue(run.should_send_alert_email(5))
        self.assertTrue(run.should_send_alert_email(29))

    def test_alert_email_cadence_sends_every_fifteen_minutes_after_thirty(self):
        self.assertTrue(run.should_send_alert_email(30))
        self.assertFalse(run.should_send_alert_email(31, last_reminder_window=2))
        self.assertTrue(run.should_send_alert_email(45, last_reminder_window=2))

    def test_force_email_overrides_cadence(self):
        self.assertTrue(run.should_send_alert_email(0, force_email=True))


class EscalationRoutingTests(unittest.TestCase):
    def make_parser(self, escalation_after_minutes=None):
        parser = configparser.ConfigParser()
        parser["DEFAULT"] = {
            "ALERTS_EMAIL": "alerts@example.com",
            "ESCALATION_EMAIL": "escalation@example.com",
        }
        if escalation_after_minutes is not None:
            parser["DEFAULT"]["ESCALATION_AFTER_MINUTES"] = str(escalation_after_minutes)
        return parser

    def test_escalation_threshold_defaults_to_five_hours(self):
        self.assertEqual(300, run.get_escalation_after_minutes(self.make_parser()))

    def test_escalation_threshold_can_be_configured(self):
        self.assertEqual(60, run.get_escalation_after_minutes(self.make_parser(60)))

    def test_invalid_escalation_threshold_uses_default(self):
        self.assertEqual(
            300, run.get_escalation_after_minutes(self.make_parser("not-a-number"))
        )

    def test_alerts_go_to_alerts_email_before_threshold(self):
        recipient, threshold = run.get_alert_recipient(self.make_parser(), 299)

        self.assertEqual("alerts@example.com", recipient)
        self.assertEqual(300, threshold)

    def test_alerts_go_to_escalation_email_at_threshold(self):
        recipient, threshold = run.get_alert_recipient(self.make_parser(), 300)

        self.assertEqual("escalation@example.com", recipient)
        self.assertEqual(300, threshold)

    def test_configured_threshold_controls_escalation_boundary(self):
        parser = self.make_parser(60)

        before_recipient, before_threshold = run.get_alert_recipient(parser, 59)
        at_recipient, at_threshold = run.get_alert_recipient(parser, 60)

        self.assertEqual("alerts@example.com", before_recipient)
        self.assertEqual(60, before_threshold)
        self.assertEqual("escalation@example.com", at_recipient)
        self.assertEqual(60, at_threshold)

    def test_force_email_uses_alerts_email_even_after_escalation_threshold(self):
        recipient, threshold = run.get_alert_recipient(
            self.make_parser(), 999, force_email=True
        )

        self.assertEqual("alerts@example.com", recipient)
        self.assertEqual(300, threshold)


class CliParsingTests(unittest.TestCase):
    def test_snooze_hours_rejects_invalid_uses(self):
        cases = (
            (["--hours", "48"], "--hours requires --snooze SITE"),
            (["--snooze", "a.example", "--hours", "0"], "positive whole number"),
            (["--snooze", "a.example", "--hours", "-1"], "positive whole number"),
            (["--snooze", "a.example", "--hours", "1.5"], "invalid int value"),
        )
        for argv, message in cases:
            with (
                self.subTest(argv=argv),
                patch("sys.stderr", new_callable=io.StringIO) as stderr,
            ):
                with self.assertRaises(SystemExit) as error:
                    run.parse_args(argv)
                self.assertEqual(2, error.exception.code)
                self.assertIn(message, stderr.getvalue())

    def test_parse_args_supports_safe_testing_flags(self):
        args = run.parse_args(
            ["--dry-run", "--force-email", "--force-certificate-check", "--log-level", "DEBUG"]
        )

        self.assertTrue(args.dry_run)
        self.assertTrue(args.force_email)
        self.assertTrue(args.force_certificate_check)
        self.assertEqual("DEBUG", args.log_level)

    def test_manual_text_documents_common_usage(self):
        manual = run.get_manual_text()

        self.assertIn("PythonMonitorScript manual", manual)
        self.assertIn("python run.py --dry-run --force-email", manual)
        self.assertIn("MAILGUN_PRIVATE_KEY", manual)
        self.assertIn("Forced heartbeat emails use ALERTS_EMAIL", manual)
        self.assertIn("Certificate behavior", manual)

    def test_missing_dependency_detection_includes_selenium_only_for_screenshots(self):
        original_requests = run.requests
        original_aiohttp = run.aiohttp
        original_proxy = run.CIMultiDictProxy
        original_webdriver = run.webdriver
        original_dns_resolver = run.dns_resolver
        run.requests = None
        run.aiohttp = None
        run.CIMultiDictProxy = ()
        run.webdriver = None
        run.dns_resolver = None
        self.addCleanup(setattr, run, "requests", original_requests)
        self.addCleanup(setattr, run, "aiohttp", original_aiohttp)
        self.addCleanup(setattr, run, "CIMultiDictProxy", original_proxy)
        self.addCleanup(setattr, run, "webdriver", original_webdriver)
        self.addCleanup(setattr, run, "dns_resolver", original_dns_resolver)

        without_screenshots = run.get_missing_dependencies(screenshots_enabled=False)
        with_screenshots = run.get_missing_dependencies(screenshots_enabled=True)
        with_dns = run.get_missing_dependencies(dns_enabled=True)

        self.assertIn("requests", without_screenshots)
        self.assertIn("aiohttp", without_screenshots)
        self.assertIn("multidict", without_screenshots)
        self.assertNotIn("selenium", without_screenshots)
        self.assertIn("selenium", with_screenshots)
        self.assertIn("dnspython", with_dns)


class EmailMarkupTests(unittest.TestCase):
    def setUp(self):
        self.original_screenshots_enabled = getattr(run, "SCREENSHOTS_ENABLED", False)
        run.SCREENSHOTS_ENABLED = False
        self.addCleanup(setattr, run, "SCREENSHOTS_ENABLED", self.original_screenshots_enabled)

    def test_certificate_email_markup_includes_expiry_details(self):
        markup = run.get_certificate_email_markup(
            [
                {
                    "domain": "example.com",
                    "expires_at": datetime(2026, 6, 16, 12, 0, tzinfo=timezone.utc),
                    "days_remaining": 10,
                    "exception": None,
                }
            ]
        )

        self.assertIn("Certificate warning for example.com", markup)
        self.assertIn("Days remaining:</strong> 10", markup)
        self.assertIn("Jun 16, 2026 12:00 PM UTC", markup)

    def test_certificate_email_markup_escapes_domain_and_exception(self):
        markup = run.get_certificate_email_markup(
            [
                {
                    "domain": "<example.com>",
                    "expires_at": None,
                    "days_remaining": None,
                    "exception": "<bad cert>",
                }
            ]
        )

        self.assertIn("&lt;example.com&gt;", markup)
        self.assertIn("&lt;bad cert&gt;", markup)
        self.assertNotIn("<example.com>", markup)
        self.assertNotIn("<bad cert>", markup)

    def test_disabled_site_email_markup_identifies_site_duration_and_action(self):
        markup = run.get_disabled_site_email_markup(
            [
                {
                    "site": "example.com",
                    "first_seen_disabled": "2026-06-06T06:00:00+00:00",
                    "disabled_minutes": 360,
                }
            ]
        )

        self.assertIn("Site tracking is disabled", markup)
        self.assertIn("Monitoring disabled for example.com", markup)
        self.assertIn("Disabled duration:</strong> 6h 0m", markup)
        self.assertIn("&quot;check&quot;: true", markup)

    def test_disabled_site_email_markup_escapes_site_names(self):
        markup = run.get_disabled_site_email_markup(
            [
                {
                    "site": "<example.com>",
                    "first_seen_disabled": "2026-06-06T06:00:00+00:00",
                    "disabled_minutes": 360,
                }
            ]
        )

        self.assertIn("&lt;example.com&gt;", markup)
        self.assertNotIn("<example.com>", markup)

    def test_render_email_template_separates_current_and_cumulative_failures(self):
        html = run.render_email_template(
            "<strong>Endpoint:</strong> /id.txt<br>",
            current_failure_count=2,
            incident_observations=18,
            incident_start_timestamp_delta="8m 7s",
            incident_start_timestamp="2026-06-06T17:29:25+00:00",
        )

        self.assertIn("Current failing checks: 2", html)
        self.assertIn("Incident observations: 18", html)
        self.assertIn("<strong>Endpoint:</strong> /id.txt<br>", html)
        self.assertNotIn("{{current_failure_count}}", html)
        self.assertNotIn("{{incident_observations}}", html)

    def test_send_urgent_email_dry_run_does_not_post_to_mailgun(self):
        original_dry_run = run.DRY_RUN
        original_post = getattr(run.requests, "post", None)
        run.DRY_RUN = True
        run.requests.post = lambda *args, **kwargs: self.fail("Mailgun post should not run")

        self.addCleanup(setattr, run, "DRY_RUN", original_dry_run)
        if original_post is None:
            self.addCleanup(delattr, run.requests, "post")
        else:
            self.addCleanup(setattr, run.requests, "post", original_post)

        response = run.send_urgent_email(
            "body",
            current_failure_count=1,
            incident_start_timestamp_delta="0m 0s",
            incident_start_timestamp="2026-06-06T17:29:25+00:00",
            to_address="admin@example.com",
            incident_observations=3,
        )

        self.assertIsNone(response)

    def test_dry_run_skips_response_body_artifact(self):
        original_dry_run = run.DRY_RUN
        run.DRY_RUN = True
        self.addCleanup(setattr, run, "DRY_RUN", original_dry_run)

        self.assertIsNone(run.save_html_to_file("nonce", "<html></html>"))

    def test_dry_run_skips_screenshot_even_without_browser(self):
        original_dry_run = run.DRY_RUN
        original_browser = run.BROWSER
        run.DRY_RUN = True
        run.BROWSER = None
        self.addCleanup(setattr, run, "DRY_RUN", original_dry_run)
        self.addCleanup(setattr, run, "BROWSER", original_browser)

        run.take_endpoint_screenshot("nonce", "https://example.com")


if __name__ == "__main__":
    unittest.main()

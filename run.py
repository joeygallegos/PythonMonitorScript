#!/usr/bin/env python3
import argparse
import json
import html
import logging
import configparser
import errno
import os
import socket
import ssl
import time
import uuid
import asyncio
import sys
import secrets
import stat
import tempfile
from contextlib import contextmanager
from math import ceil
from datetime import datetime, timedelta, timezone

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

try:
    import requests
except ImportError:
    requests = None

try:
    import aiohttp
except ImportError:
    aiohttp = None

try:
    from multidict import CIMultiDictProxy
except ImportError:
    CIMultiDictProxy = ()

try:
    from selenium import webdriver
except ImportError:
    webdriver = None

try:
    import dns.resolver as dns_resolver
except ImportError:
    dns_resolver = None

scriptdir = os.path.dirname(os.path.abspath(__file__))
os.chdir(scriptdir)

# These module-level collections are populated during a single script run.
# The script is executed repeatedly by cron, so anything that must survive
# between runs needs to be stored in tracking.json instead.
ALERTS = []
PARSER = configparser.ConfigParser()
BROWSER = None
SCREENSHOTS = []
SHOW_HEADERS = "--show-headers" in sys.argv
TAKE_SCREENSHOT = "--take-screenshot" in sys.argv
CERTIFICATE_EXPIRY_WARNING_DAYS = 10
DISABLED_SITE_REMINDER_INTERVAL_MINUTES = 360
DNS_BASELINE_FILENAME = "dns-baseline.json"
SUPPORTED_DNS_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS")
# Parent-domain inheritance skips CNAME because apex CNAME records are uncommon
# and often invalid. Operators can still request CNAME explicitly for names
# such as www.example.com via dns_records.
INHERITED_DNS_RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS")
# Heartbeat escalation is intentionally much slower than normal alerting.
# ALERTS_EMAIL gets the early/noisy notifications first, then an unresolved
# incident moves to ESCALATION_EMAIL after this many minutes unless config.ini
# overrides the value.
DEFAULT_ESCALATION_AFTER_MINUTES = 300
HEARTBEAT_REMINDER_INTERVAL_MINUTES = 15
DEFAULT_HEARTBEAT_SNOOZE_HOURS = 24
DRY_RUN = False
FORCE_EMAIL = False
FORCE_CERTIFICATE_CHECK = False
LOGGER = logging.getLogger("PythonMonitorScript")


def parse_args(argv=None):
    # Keep command-line options centralized so cron/manual execution behavior is
    # explicit and tests can parse options without running the monitor.
    parser = argparse.ArgumentParser(
        description="Monitor website health checks and HTTPS certificate renewals.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python run.py
      Run normal heartbeat checks, update tracking.json, and send emails by cadence.

  python run.py --dry-run --force-email
      Exercise check and email rendering paths without writing state or posting to Mailgun.

  python run.py --force-certificate-check
      Run the daily certificate pass even if it already ran today.

  python run.py dns-scan
      Compare current DNS records to dns-baseline.json and print variances.

  python run.py dns-baseline
      Resolve current DNS records and prompt for confirmation before writing
      dns-baseline.json.

Required config.ini keys:
  MAILGUN_PRIVATE_KEY, MAILGUN_DOMAIN, MAILGUN_FROM, ALERTS_EMAIL,
  ESCALATION_EMAIL, SCREENSHOTS_ENABLED, TMP_PATH_SCREENSHOTS, DEBUG

Optional config.ini keys:
  ESCALATION_AFTER_MINUTES defaults to 300 if omitted.

Sites are configured in sites.json. Domains with "check": true are checked.
""",
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="monitor",
        choices=["monitor", "dns-scan", "dns-baseline"],
        help="Run the normal monitor or a DNS baseline command.",
    )
    parser.add_argument(
        "--manual",
        action="store_true",
        help="Print the full built-in manual and exit.",
    )
    parser.add_argument(
        "--show-headers",
        action="store_true",
        help="Include response headers and body content in alert emails.",
    )
    parser.add_argument(
        "--take-screenshot",
        action="store_true",
        help="Capture Selenium screenshots for failed checks when enabled in config.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run checks without writing tracking.json, deleting artifacts, or sending email.",
    )
    parser.add_argument(
        "--force-email",
        action="store_true",
        help="Send heartbeat email for unsnoozed failures, ignoring normal cadence.",
    )
    parser.add_argument(
        "--snooze",
        metavar="SITE",
        help="Snooze heartbeat alert emails for a configured site and exit.",
    )
    parser.add_argument(
        "--hours",
        type=int,
        help=f"Snooze duration in whole hours (default: {DEFAULT_HEARTBEAT_SNOOZE_HOURS}).",
    )
    parser.add_argument(
        "--force-certificate-check",
        action="store_true",
        help="Run certificate checks even if they already ran today.",
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Console log verbosity.",
    )
    args = parser.parse_args(argv)
    if args.hours is not None:
        if args.snooze is None:
            parser.error("--hours requires --snooze SITE")
        if args.hours <= 0:
            parser.error("--hours must be a positive whole number")
    else:
        args.hours = DEFAULT_HEARTBEAT_SNOOZE_HOURS
    if args.snooze is not None and (
        args.command != "monitor"
        or args.dry_run
        or args.force_email
        or args.force_certificate_check
        or args.manual
    ):
        parser.error("--snooze must be run on its own as a monitor action")
    return args


def get_manual_text():
    return """PythonMonitorScript manual

Purpose
  Monitor configured HTTP or HTTPS endpoints and send Mailgun alerts when
  checks fail. Also checks enabled HTTPS domains' certificate expiry once per
  UTC day.

Normal usage
  python run.py

  Intended cron usage is once per minute. Heartbeat checks run every execution.
  Certificate checks are gated by tracking.json and run once per UTC day.

Snooze heartbeat emails
  python run.py --snooze example.com
  python run.py --snooze example.com --hours 48
      Snooze a site from sites.json for 24 hours by default, or specify a
      positive whole number of hours. The command sends confirmation to
      ALERTS_EMAIL after saving. Checks continue, and the snooze clears
      on recovery. If failures persist at expiry, the next scheduled check
      sends an alert using the normal escalation recipient.

Testing usage
  python run.py --dry-run
      Run checks without writing tracking.json, creating response artifacts, or
      sending Mailgun email.

  python run.py --dry-run --force-email
      Force the email-rendering path for current heartbeat failures without
      posting to Mailgun. Forced heartbeat emails use ALERTS_EMAIL so testing
      does not notify the escalation recipient.

  python run.py --force-email
      Send heartbeat alert email for unsnoozed failures, ignoring the normal
      5-minute delay and 15-minute reminder cadence. The forced email is sent
      to ALERTS_EMAIL even when the stored incident is already past the
      escalation threshold.

  python run.py --force-certificate-check
      Run certificate checks even when certificate_last_checked_date is today.

  python run.py dns-scan
      Resolve configured DNS records and compare them to dns-baseline.json.
      Prints missing, new, changed, and resolver-error variances. Exits 1 when
      variances exist.

  python run.py dns-baseline
      Resolve configured DNS records, print the would-be baseline and a
      generated 6-character confirmation code, then write dns-baseline.json
      only when the operator types the exact code at the prompt.

Debug options
  --show-headers
      Include response headers and body content in heartbeat alert emails.

  --take-screenshot
      Capture Selenium screenshots for failed checks when SCREENSHOTS_ENABLED
      is true in config.ini.

  --log-level DEBUG|INFO|WARNING|ERROR
      Control console log verbosity.

Config files
  config.ini
      Mailgun credentials, recipient emails, screenshot behavior, and debug mode.
      Required keys: MAILGUN_PRIVATE_KEY, MAILGUN_DOMAIN, MAILGUN_FROM,
      ALERTS_EMAIL, ESCALATION_EMAIL, SCREENSHOTS_ENABLED,
      TMP_PATH_SCREENSHOTS, DEBUG.
      Optional keys: ESCALATION_AFTER_MINUTES defaults to 300.

  sites.json
      Domains, optional scheme ("https" by default, or "http"), endpoint paths,
      expected status codes, optional DOM strings, and optional dns_records
      entries for DNS baseline scanning.

  tracking.json
      Persistent incident state and daily certificate scheduling state.

DNS baseline behavior
  DNS baseline commands support A, AAAA, CNAME, MX, TXT, and NS records.
  dns-scan compares current DNS answers to dns-baseline.json. dns-baseline
  replaces that file after interactive confirmation.

Email behavior
  Heartbeat emails are suppressed for the first 5 minutes of an incident.
  From 5 through 29 minutes, emails send every run. From 30 minutes onward,
  reminders send on the first eligible run in each 15-minute window.
  Alerts go to ALERTS_EMAIL until the incident reaches ESCALATION_AFTER_MINUTES,
  then ESCALATION_EMAIL is used.

Certificate behavior
  HTTPS certificates alert when expiry is 10 days away or less, or when the
  certificate cannot be fetched or parsed. HTTP sites skip certificate checks.
"""


def setup_logging(level="INFO"):
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(asctime)s %(levelname)s %(message)s",
    )


def get_missing_dependencies(screenshots_enabled=False, dns_enabled=False):
    # Keep --manual usable even before dependencies are installed, but fail
    # clearly before running monitor work that needs those packages.
    missing = []
    if requests is None:
        missing.append("requests")
    if aiohttp is None:
        missing.append("aiohttp")
    if CIMultiDictProxy == ():
        missing.append("multidict")
    if screenshots_enabled and webdriver is None:
        missing.append("selenium")
    if dns_enabled and dns_resolver is None:
        missing.append("dnspython")
    return missing


def get_escalation_after_minutes(parser):
    # Keep the historical five-hour escalation default, but allow config.ini to
    # make the high threshold explicit for different deployments. A missing or
    # malformed value falls back to the default instead of crashing the monitor,
    # because alert delivery should keep working even after a config typo.
    try:
        return parser.getint("DEFAULT", "ESCALATION_AFTER_MINUTES")
    except (configparser.Error, ValueError):
        return DEFAULT_ESCALATION_AFTER_MINUTES


def get_alert_recipient(parser, duration_minutes, force_email=False):
    # Initial and ongoing non-escalated alerts always go to ALERTS_EMAIL. Only
    # incidents that remain unresolved past the high threshold move to
    # ESCALATION_EMAIL. --force-email is mainly a manual testing path, so keep
    # it pointed at ALERTS_EMAIL instead of unexpectedly paging escalation.
    escalation_after_minutes = get_escalation_after_minutes(parser)
    if force_email:
        # A forced email can be run against old tracking.json state. Without
        # this branch, testing a long-running incident would send to
        # ESCALATION_EMAIL, which is surprising when the operator only wants to
        # validate Mailgun/template behavior.
        return parser.get("DEFAULT", "ALERTS_EMAIL"), escalation_after_minutes
    if duration_minutes >= escalation_after_minutes:
        return parser.get("DEFAULT", "ESCALATION_EMAIL"), escalation_after_minutes
    return parser.get("DEFAULT", "ALERTS_EMAIL"), escalation_after_minutes


def now_iso():
    # Store persisted timestamps in UTC so cron runs from different machines or
    # daylight-saving changes do not make incident math inconsistent.
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def utc_today_str():
    # Certificate checks are intentionally daily, even though heartbeat checks
    # run every minute. This UTC date is the daily gate key.
    return datetime.now(timezone.utc).date().isoformat()


def format_incident_start_pretty(iso_ts: str) -> str:
    if not iso_ts:
        return "Unknown"
    dt = datetime.fromisoformat(iso_ts)  # your string includes +00:00
    dt_local = dt.astimezone()  # converts to local timezone
    return dt_local.strftime("%b %d, %Y %I:%M %p %Z")  # "Jan 10, 2026 08:37 AM CST"


@contextmanager
def tracking_lock(filename="tracking.json.lock", *, wait=True):
    if DRY_RUN:
        yield True
        return

    # Cron and the snooze command share the manifest. Lock a separate file so
    # replacing tracking.json atomically does not change the lock's identity.
    with open(os.path.join(scriptdir, filename), "a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                mode = msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK
                msvcrt.locking(lock.fileno(), mode, 1)
            else:
                import fcntl

                mode = fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB
                fcntl.flock(lock, mode)
        except OSError as exc:
            if wait or exc.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            yield False
        else:
            yield True
        # Closing the file releases the OS lock, including on exceptions.


def load_tracking(strict=False):
    # tracking.json is the durable state file for incident duration/counts and
    # once-per-day certificate check scheduling.
    path = os.path.join(scriptdir, "tracking.json")
    if not os.path.exists(path):
        # Default state for a first run or a missing tracking file.
        return {
            "incident_active": False,
            "incident_start": None,
            "incident_last_seen": None,
            "incident_duration": "0s",
            "failures_total": 0,
            "certificate_last_checked_date": None,
            "certificate_last_alerted_date": None,
            "disabled_site_tracking": {},
        }

    try:
        with open(path, "r") as f:
            tracking = json.load(f)
        if not isinstance(tracking, dict):
            raise ValueError("tracking.json must contain a JSON object")
        return tracking
    except Exception as e:
        if strict:
            raise
        # Returning an empty dict lets callers continue with .get() defaults,
        # but this should still be visible in cron output.
        print(f"Error loading tracking file: {e}")
        return {}


def save_tracking(data: dict):
    # All persistent monitor state writes flow through this helper.
    if DRY_RUN:
        LOGGER.info("DRY RUN: skipping tracking.json write")
        LOGGER.debug("DRY RUN tracking payload: %s", json.dumps(data, indent=2))
        return

    path = os.path.join(scriptdir, "tracking.json")
    temp_path = None
    try:
        # Readers see the previous or the new complete manifest even if a
        # write fails midway. Use the same directory for the atomic replace.
        with tempfile.NamedTemporaryFile(
            mode="w", dir=scriptdir, prefix=".tracking-", delete=False
        ) as f:
            temp_path = f.name
            json.dump(data, f, indent=2)
        if os.name != "nt" and os.path.exists(path):
            os.chmod(temp_path, stat.S_IMODE(os.stat(path).st_mode))
        os.replace(temp_path, path)
        return True
    except Exception as e:
        LOGGER.error("Error writing tracking file: %s", e)
        return False
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                LOGGER.warning("Could not remove temporary tracking file: %s", exc)


def read_heartbeat_snoozes(tracking):
    raw_snoozes = tracking.get("heartbeat_snoozes", {})
    if not isinstance(raw_snoozes, dict):
        LOGGER.warning("Ignoring invalid heartbeat snooze state in tracking.json.")
        return {}

    raw_starts = tracking.get("heartbeat_snooze_starts", {})
    if not isinstance(raw_starts, dict):
        raw_starts = {}

    snoozes = {}
    for site, raw_snooze in raw_snoozes.items():
        try:
            if isinstance(raw_snooze, dict):
                # The first --hours release stored the window inside the deadline map.
                started_at = datetime.fromisoformat(raw_snooze["started_at"])
                deadline = datetime.fromisoformat(raw_snooze["deadline"])
                if started_at.tzinfo is None:
                    raise ValueError("A snooze start requires a time zone")
            else:
                deadline = datetime.fromisoformat(raw_snooze)
                # Deadline-only records came from the original 24-hour command.
                started_at = deadline - timedelta(hours=24)
            if deadline.tzinfo is None or started_at >= deadline:
                raise ValueError("A snooze requires an ordered, timezone-aware window")
            started_at = started_at.astimezone(timezone.utc)
            deadline = deadline.astimezone(timezone.utc)
        except (KeyError, TypeError, ValueError, OverflowError):
            LOGGER.warning("Ignoring invalid heartbeat snooze for %s.", site)
            continue

        # A rolled-back monitor can renew the deadline without updating the start.
        # Use the extra metadata only if it still belongs to this deadline.
        raw_start = raw_starts.get(site)
        if isinstance(raw_start, dict) and raw_start.get("deadline") == deadline.isoformat():
            try:
                recorded_start = datetime.fromisoformat(raw_start["started_at"])
                if recorded_start.tzinfo is None or recorded_start >= deadline:
                    raise ValueError("A snooze start must precede its deadline")
                started_at = recorded_start.astimezone(timezone.utc)
            except (KeyError, TypeError, ValueError, OverflowError):
                LOGGER.warning("Ignoring invalid heartbeat snooze start for %s.", site)
        snoozes[site] = (started_at, deadline)
    return snoozes


def store_heartbeat_snoozes(tracking, snoozes):
    # Older monitors read the deadline map directly. Keep it in their format.
    deadlines = {site: deadline.isoformat() for site, (_, deadline) in snoozes.items()}
    starts = {
        site: {"started_at": started_at.isoformat(), "deadline": deadlines[site]}
        for site, (started_at, _) in snoozes.items()
    }
    if (
        deadlines == tracking.get("heartbeat_snoozes", {})
        and starts == tracking.get("heartbeat_snooze_starts", {})
    ):
        return False
    tracking["heartbeat_snoozes"] = deadlines
    tracking["heartbeat_snooze_starts"] = starts
    return True


def snooze_heartbeat_site(site, websites, hours=DEFAULT_HEARTBEAT_SNOOZE_HOURS):
    site_config = websites["sites"].get(site)
    if (
        not site_config
        or not site_config.get("check")
        or not site_config.get("endpoints")
    ):
        LOGGER.error("Choose an enabled site with heartbeat endpoints from sites.json.")
        return 1

    try:
        with tracking_lock():
            tracking = load_tracking(strict=True)
            snoozes = read_heartbeat_snoozes(tracking)
            started_at = datetime.now(timezone.utc)
            deadline = started_at + timedelta(hours=hours)
            snoozes[site] = (started_at, deadline)
            store_heartbeat_snoozes(tracking, snoozes)
            if not save_tracking(tracking):
                return 1
    except OverflowError:
        LOGGER.error("Snooze duration is too large to store an expiry date.")
        return 1
    except (OSError, ValueError) as exc:
        LOGGER.error("Could not update heartbeat snooze: %s", exc)
        return 1

    confirmation = (
        f"Heartbeat emails for {site} snoozed until {deadline.isoformat()} (UTC)."
    )
    print(confirmation, flush=True)
    # Confirm only after saving and releasing the lock so a slow Mailgun
    # request cannot hold up monitor state updates.
    send_snooze_confirmation(site, confirmation)
    return 0


def send_snooze_confirmation(site, confirmation):
    if requests is None:
        LOGGER.warning("Snooze saved, but email confirmation requires requests.")
        return

    try:
        PARSER.read("config.ini")
        to_address = PARSER.get("DEFAULT", "ALERTS_EMAIL")
        response = post_mailgun_email(
            to_address,
            f"Heartbeat snooze applied for {site}",
            {"text": f"{confirmation}\n\nThe snooze clears early if the site recovers."},
        )
    except (configparser.Error, OSError, ValueError):
        LOGGER.warning("Snooze saved, but email confirmation could not be sent or verified.")
        return

    if 200 <= response.status_code < 300:
        LOGGER.info("Mailgun accepted the snooze confirmation.")
    else:
        LOGGER.warning(
            "Snooze saved, but Mailgun did not accept the confirmation (HTTP %s).",
            response.status_code,
        )


def update_incident_tracking(alert_count: int):
    """
    Adjusts incident tracking info based on number of alerts this run.
    Starts or ends an incident as needed.
    """
    tracking = load_tracking()
    now = now_iso()

    if alert_count > 0:
        # Any current-run alert means the incident is active. A brand-new
        # incident records the start time; an existing incident preserves it.
        if not tracking.get("incident_active"):
            print("⚠️ Incident STARTING")
            tracking["incident_active"] = True
            tracking["incident_start"] = now
            tracking["failures_total"] = alert_count
            tracking.pop("heartbeat_last_reminder_window", None)
        else:
            # failures_total is cumulative across cron observations, not just
            # the number of currently failing checks in this run.
            tracking["failures_total"] += alert_count

        tracking["incident_last_seen"] = now

        # Recompute the incident duration from the original start timestamp.
        start_dt = datetime.fromisoformat(tracking["incident_start"]).replace(
            tzinfo=timezone.utc
        )
        duration = datetime.now(timezone.utc) - start_dt
        mins, secs = divmod(duration.total_seconds(), 60)
        tracking["incident_duration"] = f"{int(mins)}m {int(secs)}s"

        save_tracking(tracking)
        return tracking

    else:
        # No current-run alerts means the heartbeat incident has cleared.
        if tracking.get("incident_active"):
            print("✅ Incident CLEARED")

        # Reset uptime incident state while preserving unrelated monitor state.
        tracking.update(
            incident_active=False,
            incident_start=None,
            incident_last_seen=None,
            incident_duration="0s",
            failures_total=0,
        )
        tracking.pop("heartbeat_last_reminder_window", None)
        save_tracking(tracking)
        return tracking


def get_website_dictionary():
    # sites.json is the source of truth for domains and endpoint expectations.
    sites_config_file = open(os.path.join(scriptdir, "sites.json"))
    sites_to_monitor = json.load(sites_config_file)
    return sites_to_monitor


def get_dns_baseline_path():
    return os.path.join(scriptdir, DNS_BASELINE_FILENAME)


def load_dns_baseline():
    path = get_dns_baseline_path()
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as baseline_file:
        return json.load(baseline_file)


def save_dns_baseline(baseline):
    path = get_dns_baseline_path()
    with open(path, "w", encoding="utf-8") as baseline_file:
        json.dump(baseline, baseline_file, indent=2)
        baseline_file.write("\n")


def normalize_dns_name(value):
    text = str(value).strip().lower()
    if not text:
        return text
    return text if text.endswith(".") else text + "."


def normalize_dns_text(value):
    return str(value).strip()


def normalize_dns_record_value(record_type, value):
    # Store records in the same shape operators usually see them in DNS tools:
    # fully qualified names end with a dot, MX includes priority, TXT chunks are
    # joined into the published string, and address records remain plain IPs.
    record_type = str(record_type).upper()
    if record_type in ("CNAME", "NS"):
        return normalize_dns_name(value)
    if record_type in ("A", "AAAA"):
        return normalize_dns_text(value)
    if record_type == "TXT":
        if hasattr(value, "strings"):
            parts = []
            for part in value.strings:
                if isinstance(part, bytes):
                    parts.append(part.decode("utf-8", errors="replace"))
                else:
                    parts.append(str(part))
            return "".join(parts)
        return normalize_dns_text(value).strip('"')
    if record_type == "MX":
        if hasattr(value, "preference") and hasattr(value, "exchange"):
            return f"{int(value.preference)} {normalize_dns_name(value.exchange)}"
        parts = normalize_dns_text(value).split(maxsplit=1)
        if len(parts) == 2 and parts[0].isdigit():
            return f"{int(parts[0])} {normalize_dns_name(parts[1])}"
        return normalize_dns_text(value)
    return normalize_dns_text(value)


def get_configured_dns_records(sites):
    # DNS baseline commands follow the same site-level enable switch as uptime
    # checks. That keeps "check": false as the single way to pause monitoring
    # work for a site.
    records = []
    for site, site_config in sites.get("sites", {}).items():
        if site_config.get("check") is not True:
            continue
        configured_records = site_config.get("dns_records")
        if not configured_records:
            # With no per-site DNS config, baseline commands use the site key
            # itself as the DNS name. This keeps sites.json concise for the
            # common case where the domain being monitored is also the DNS
            # parent domain the operator wants baselined.
            configured_records = [
                {"name": site, "type": record_type}
                for record_type in INHERITED_DNS_RECORD_TYPES
            ]

        for record in configured_records:
            record_type = str(record.get("type", "")).upper().strip()
            records.append(
                {
                    "site": site,
                    "name": str(record.get("name", site)).strip(),
                    "type": record_type,
                }
            )
    return records


def get_dns_record_key(record):
    # Baseline comparisons are keyed by configured identity, not by resolved
    # values, so value changes show up as drift instead of a delete plus add.
    return "|".join(
        [
            str(record["site"]).lower(),
            str(record["type"]).upper(),
            normalize_dns_name(record["name"]),
        ]
    )


def resolve_dns_record(record, resolver=None):
    record_type = str(record["type"]).upper()
    if record_type not in SUPPORTED_DNS_RECORD_TYPES:
        raise ValueError(f"Unsupported DNS record type: {record_type}")
    if resolver is None:
        if dns_resolver is None:
            raise RuntimeError("dnspython is required for DNS commands")
        resolver = dns_resolver.resolve

    answers = resolver(record["name"], record_type, lifetime=5)
    return sorted(
        {
            normalize_dns_record_value(record_type, answer)
            for answer in answers
        }
    )


def is_dns_no_answer(exception):
    return (
        dns_resolver is not None
        and hasattr(dns_resolver, "NoAnswer")
        and isinstance(exception, dns_resolver.NoAnswer)
    )


def build_dns_scan_document(sites, resolver=None, generated_at=None):
    # Keep resolver failures in the scan document so dns-scan can report all
    # variances in one pass. One broken record should not hide other DNS drift.
    if generated_at is None:
        generated_at = now_iso()

    scan_records = []
    for record in get_configured_dns_records(sites):
        result = {
            "site": record["site"],
            "name": record["name"],
            "type": record["type"],
            "values": [],
            "error": None,
        }
        try:
            result["values"] = resolve_dns_record(record, resolver)
        except Exception as ex:
            if is_dns_no_answer(ex):
                result["values"] = []
            else:
                result["error"] = str(ex) or repr(ex)
        scan_records.append(result)

    scan_records.sort(key=get_dns_record_key)
    return {
        "generated_at": generated_at,
        "records": scan_records,
    }


def index_dns_records(scan_document):
    return {
        get_dns_record_key(record): record
        for record in scan_document.get("records", [])
    }


def compare_dns_scan_to_baseline(current_scan, baseline):
    variances = []
    if baseline is None:
        return [
            {
                "kind": "missing_baseline",
                "message": f"{DNS_BASELINE_FILENAME} does not exist",
            }
        ]

    current_records = index_dns_records(current_scan)
    baseline_records = index_dns_records(baseline)

    for key in sorted(set(baseline_records) - set(current_records)):
        baseline_record = baseline_records[key]
        variances.append(
            {
                "kind": "missing_record",
                "record": baseline_record,
                "message": "Record was present in baseline but is not configured in the current scan",
            }
        )

    for key in sorted(set(current_records) - set(baseline_records)):
        current_record = current_records[key]
        variances.append(
            {
                "kind": "new_record",
                "record": current_record,
                "message": "Record is configured in the current scan but is missing from the baseline",
            }
        )

    for key in sorted(set(current_records) & set(baseline_records)):
        current_record = current_records[key]
        baseline_record = baseline_records[key]
        if current_record.get("error"):
            # Resolver errors are actionable drift from an operator perspective:
            # the baseline says the record should be observable, but the current
            # lookup could not produce values to compare.
            variances.append(
                {
                    "kind": "resolver_error",
                    "record": current_record,
                    "message": current_record["error"],
                }
            )
            continue

        expected_values = set(baseline_record.get("values", []))
        current_values = set(current_record.get("values", []))
        missing_values = sorted(expected_values - current_values)
        new_values = sorted(current_values - expected_values)
        if missing_values or new_values:
            variances.append(
                {
                    "kind": "changed_values",
                    "record": current_record,
                    "missing_values": missing_values,
                    "new_values": new_values,
                    "message": "DNS values differ from baseline",
                }
            )

    return variances


def format_dns_record_label(record):
    return f"{record['site']} {record['type']} {record['name']}"


def print_dns_scan(scan_document):
    print(json.dumps(scan_document, indent=2))


def print_dns_variances(variances):
    if not variances:
        print("✅ DNS scan matched baseline. No variances detected.")
        return

    print(f"❌ DNS variances detected: {len(variances)}")
    for variance in variances:
        print(f"- {variance['kind']}: {variance['message']}")
        record = variance.get("record")
        if record:
            print(f"  Record: {format_dns_record_label(record)}")
            if record.get("values"):
                print(f"  Current values: {', '.join(record['values'])}")
        if variance.get("missing_values"):
            print(f"  Missing values: {', '.join(variance['missing_values'])}")
        if variance.get("new_values"):
            print(f"  New values: {', '.join(variance['new_values'])}")


def make_confirmation_code():
    return secrets.token_hex(3).upper()


def run_dns_scan_command(sites, resolver=None, baseline=None):
    current_scan = build_dns_scan_document(sites, resolver)
    if baseline is None:
        baseline = load_dns_baseline()
    variances = compare_dns_scan_to_baseline(current_scan, baseline)
    print_dns_variances(variances)
    return 1 if variances else 0


def run_dns_baseline_command(
    sites,
    resolver=None,
    input_func=input,
    confirmation_code=None,
    save_func=save_dns_baseline,
):
    # Baseline replacement is intentionally interactive. The generated code
    # makes an accidental Enter or pasted command much less likely to rewrite
    # the approved DNS state.
    baseline = build_dns_scan_document(sites, resolver)
    print("Current DNS scan that will become the new baseline:")
    print_dns_scan(baseline)

    if confirmation_code is None:
        confirmation_code = make_confirmation_code()
    print(f"Type this 6-character code to replace {DNS_BASELINE_FILENAME}: {confirmation_code}")
    entered_code = input_func("Confirmation code: ").strip()
    if entered_code != confirmation_code:
        print("Confirmation failed. DNS baseline was not changed.")
        return 1

    save_func(baseline)
    print(f"✅ Wrote {DNS_BASELINE_FILENAME}")
    return 0


def get_site_scheme(site_config):
    # Existing site entries predate this option, so HTTPS remains the default.
    scheme = str(site_config.get("scheme", "https")).lower().strip()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported site scheme: {scheme}")
    return scheme


def build_endpoint_url(sites, site, endpoint):
    scheme = get_site_scheme(sites["sites"][site])
    return f"{scheme}://{site}{endpoint}"


def uses_https(site_config):
    return get_site_scheme(site_config) == "https"


def take_endpoint_screenshot(nonce=str, endpoint=str):
    # Screenshots are optional and only useful when Selenium is enabled. The
    # nonce ties the screenshot attachment back to a specific alert in email.
    if DRY_RUN:
        LOGGER.info("DRY RUN: skipping screenshot for %s", endpoint)
        return

    path = PARSER.get("DEFAULT", "TMP_PATH_SCREENSHOTS")

    # Filename based on path and nonce
    filename = f"{path}/screenshot_{nonce}.png"

    try:
        BROWSER.get(endpoint)
        time.sleep(2)  # Adjust the sleep duration based on your requirements

        BROWSER.save_screenshot(filename)
        SCREENSHOTS.append((nonce, filename))
    except Exception as e:
        LOGGER.error("Error accessing %s for screenshot: %s", endpoint, e)
        if BROWSER is not None:
            BROWSER.save_screenshot(filename)
            SCREENSHOTS.append((nonce, filename))


async def do_endpoint_check(sites, site, endpoint):
    # Checks one configured endpoint for both response status and an
    # optional expected substring in the response body.
    endpoint_url = build_endpoint_url(sites, site, endpoint)
    print(
        "- Checking endpoint "
        + str(endpoint)
        + " at "
        + endpoint_url
        + " for a status code "
        + str(sites["sites"][site]["endpoints"][endpoint]["status"])
    )

    timeout = aiohttp.ClientTimeout(total=5)
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 PythonMonitorScript/1.0",
        "Accept": "*/*",
        "Connection": "close",
    }

    try:
        # A fresh session is currently created per endpoint. This works, but is
        # less efficient than sharing one session across all endpoint checks.
        async with aiohttp.ClientSession() as session:
            async with session.get(
                endpoint_url, timeout=timeout, headers=headers
            ) as response:
                response_body = await response.text()
                response_headers = response.headers
                expected_status = int(
                    sites["sites"][site]["endpoints"][endpoint]["status"]
                )
                alert_raised = False

                if response.status != expected_status:
                    # Status mismatch alerts include response body and headers
                    # so the email/debug attachment can show what the server
                    # actually returned.
                    status_nonce = str(uuid.uuid4().int)[:16]
                    ALERTS.append(
                        {
                            "alert": {
                                "site": site,
                                "endpoint": endpoint,
                                "expected": expected_status,
                                "received": response.status,
                                "exception": "Status code mismatch",
                                "nonce": status_nonce,
                                "body": response_body,
                                "headers": response_headers,
                            }
                        }
                    )
                    alert_raised = True

                    if TAKE_SCREENSHOT and SCREENSHOTS_ENABLED:
                        take_endpoint_screenshot(status_nonce, endpoint_url)
                    html_path = save_html_to_file(status_nonce, response_body)
                    if html_path:
                        SCREENSHOTS.append((status_nonce, html_path))

                search_key = sites["sites"][site]["endpoints"][endpoint]["dom_contains"]
                if search_key and search_key not in response_body:
                    # dom_contains is optional. Empty strings are skipped; any
                    # non-empty configured value must appear in the response.
                    dom_nonce = str(uuid.uuid4().int)[:16]
                    ALERTS.append(
                        {
                            "alert": {
                                "site": site,
                                "endpoint": endpoint,
                                "expected": 0,
                                "received": 0,
                                "exception": "DOM string mismatch",
                                "nonce": dom_nonce,
                                "body": response_body,
                                "headers": response_headers,
                            }
                        }
                    )
                    alert_raised = True

                    if TAKE_SCREENSHOT and SCREENSHOTS_ENABLED:
                        take_endpoint_screenshot(dom_nonce, endpoint_url)
                    html_path = save_html_to_file(dom_nonce, response_body)
                    if html_path:
                        SCREENSHOTS.append((dom_nonce, html_path))

                if alert_raised:
                    print(
                        f"❌ Alert raised for {site}{endpoint} - Exception: {ALERTS[-1]['alert']['exception']}"
                    )
                else:
                    print(f"   ✅ Passed: {endpoint}")

    except Exception as ex:
        # Network errors, TLS failures, DNS failures, and read timeouts all land
        # here. They are represented as response code 0 in the email.
        message = str(ex) or "Unreachable, response code is 0"
        print("endpoint seems to be unreachable, response code is 0")
        print("exception: " + message)

        fallback_nonce = str(uuid.uuid4().int)[:16]
        ALERTS.append(
            {
                "alert": {
                    "site": site,
                    "endpoint": endpoint,
                    "expected": int(
                        sites["sites"][site]["endpoints"][endpoint]["status"]
                    ),
                    "received": 0,
                    "exception": message,
                    "nonce": fallback_nonce,
                    "body": None,
                    "headers": None,
                }
            }
        )

        if TAKE_SCREENSHOT and SCREENSHOTS_ENABLED:
            take_endpoint_screenshot(fallback_nonce, endpoint_url)


def do_heartbeat_check(sites):
    # Cron starts without a current event loop on newer Python versions.
    asyncio.run(check_heartbeat_endpoints(sites))


async def check_heartbeat_endpoints(sites):
    print("do_heartbeat_check started")
    for site in sites["sites"]:
        should_check = sites["sites"][site]["check"]
        if should_check:
            print("    ")
            print("Starting checks for " + get_site_scheme(sites["sites"][site]) + "://" + site)
            for endpoint in sites["sites"][site]["endpoints"]:
                await do_endpoint_check(sites, site, endpoint)
        else:
            print("check variable set to false for " + site)

    print("do_heartbeat_check ended")


# Function to get the number of checks (endpoints) for a given site
def get_num_of_checks(site_name):
    # Check if the site exists in the config
    domains = get_website_dictionary()["sites"]
    if site_name in domains:
        # Return the number of endpoints (checks) for the given site
        return len(domains[site_name]["endpoints"])
    else:
        # If site does not exist in config, return 0 or a message
        return 0  # Or return an error message if preferred


def should_run_certificate_check(tracking=None, today=None):
    # The script may run every minute, but certificate checks are intentionally
    # limited to one run per UTC day.
    if tracking is None:
        tracking = load_tracking()
    if today is None:
        today = utc_today_str()
    return tracking.get("certificate_last_checked_date") != today


def update_certificate_tracking(checked_date, pending_alert=None):
    # Save the daily result before sending so a later invocation can retry
    # the warning without repeating certificate lookups.
    tracking = load_tracking()
    tracking["certificate_last_checked_date"] = checked_date
    if pending_alert:
        tracking["certificate_pending_alert"] = pending_alert
    else:
        tracking.pop("certificate_pending_alert", None)
    return save_tracking(tracking)


def parse_tracking_timestamp(timestamp):
    return datetime.fromisoformat(timestamp).astimezone(timezone.utc)


def elapsed_minutes(start_timestamp, end_time):
    start_time = parse_tracking_timestamp(start_timestamp)
    return int((end_time - start_time).total_seconds() // 60)


def format_duration_minutes(duration_minutes):
    hours, minutes = divmod(max(0, int(duration_minutes)), 60)
    return f"{hours}h {minutes}m"


def get_disabled_site_names(sites):
    return sorted(
        site
        for site, site_config in sites.get("sites", {}).items()
        if site_config.get("check") is False
    )


def update_disabled_site_tracking(sites, now=None):
    # Disabled monitoring is a config state, not an endpoint failure. Track it
    # independently so operators get reminded when a site is left off without
    # changing heartbeat incident counts or escalation routing.
    if now is None:
        now = datetime.now(timezone.utc).replace(microsecond=0)

    now_text = now.replace(microsecond=0).isoformat()
    tracking = load_tracking()
    previous_disabled_tracking = tracking.get("disabled_site_tracking", {})
    current_disabled_sites = set(get_disabled_site_names(sites))
    updated_disabled_tracking = {}
    reminder_sites = []

    for site in sorted(current_disabled_sites):
        # Reuse the original first-seen timestamp for duration math. If a site
        # is re-enabled, it disappears from this map and the next disable starts
        # a fresh six-hour reminder window.
        site_tracking = dict(previous_disabled_tracking.get(site, {}))
        first_seen = site_tracking.get("first_seen_disabled") or now_text
        last_reminder_sent = site_tracking.get("last_reminder_sent")

        disabled_minutes = elapsed_minutes(first_seen, now)
        should_remind = disabled_minutes >= DISABLED_SITE_REMINDER_INTERVAL_MINUTES
        if should_remind and last_reminder_sent:
            # One consolidated reminder can include multiple disabled sites,
            # but each site keeps its own last-reminder timestamp so a newly
            # disabled site does not inherit another site's cadence.
            minutes_since_reminder = elapsed_minutes(last_reminder_sent, now)
            should_remind = (
                minutes_since_reminder >= DISABLED_SITE_REMINDER_INTERVAL_MINUTES
            )

        if should_remind:
            reminder_sites.append(
                {
                    "site": site,
                    "first_seen_disabled": first_seen,
                    "disabled_minutes": disabled_minutes,
                }
            )

        updated_disabled_tracking[site] = {
            "first_seen_disabled": first_seen,
            "last_seen_disabled": now_text,
            "last_reminder_sent": last_reminder_sent,
        }

    # Sites that are re-enabled or removed from sites.json are intentionally
    # omitted from the rebuilt map, which clears their disabled reminder state.
    tracking["disabled_site_tracking"] = updated_disabled_tracking
    return save_tracking(tracking), reminder_sites


def get_disabled_site_email_markup(disabled_sites):
    html_body = (
        "Site tracking is disabled for one or more configured sites.<br><br>"
        "<strong>Affected sites</strong><br>"
    )

    for disabled_site in disabled_sites:
        site = html.escape(str(disabled_site["site"]))
        first_seen = format_incident_start_pretty(
            str(disabled_site["first_seen_disabled"])
        )
        duration = format_duration_minutes(disabled_site["disabled_minutes"])

        html_body += f"<span style='color: #dc818f;'>Monitoring disabled for {site}</span><br>"
        html_body += f"<strong>Site:</strong> {site}<br>"
        html_body += f"<strong>First observed disabled:</strong> {first_seen}<br>"
        html_body += f"<strong>Disabled duration:</strong> {duration}<br><br>"

    html_body += (
        "<strong>Action required</strong><br>"
        "Set <strong>&quot;check&quot;: true</strong> for each affected site in sites.json "
        "to resume monitoring.<br>"
    )
    return html_body


def should_send_alert_email(
    duration_minutes, force_email=False, *, last_reminder_window=None
):
    if force_email or 5 <= duration_minutes < 30:
        return True
    # A slow pass can miss the first minute of a reminder window. Send on the
    # first eligible pass in that window and avoid replaying older reminders.
    current_window = duration_minutes // HEARTBEAT_REMINDER_INTERVAL_MINUTES
    return duration_minutes >= 30 and (
        not isinstance(last_reminder_window, int) or current_window > last_reminder_window
    )


def handle_heartbeat_alerts(websites, check_started_at):
    failed_sites = {alert["alert"]["site"] for alert in ALERTS}
    snoozed_sites = set()
    expired_snoozes = {}
    with tracking_lock():
        # Raw failures drive the shared incident even when every site is snoozed.
        tracking = update_incident_tracking(len(ALERTS))
        now = datetime.now(timezone.utc)
        remaining_snoozes = {}
        snoozes = read_heartbeat_snoozes(tracking)
        for site, (started_at, deadline) in snoozes.items():
            if site in failed_sites:
                if deadline <= now:
                    expired_snoozes[site] = (started_at, deadline)
                else:
                    snoozed_sites.add(site)
            else:
                site_config = websites["sites"].get(site, {})
                checked = site_config.get("check") and site_config.get("endpoints")
                # For a multi-endpoint site, every check must have begun
                # after the snooze was entered before its result can clear it.
                checked_after_snooze = checked and check_started_at > started_at
                if checked_after_snooze or (not checked and deadline <= now):
                    continue
            remaining_snoozes[site] = (started_at, deadline)

        if store_heartbeat_snoozes(tracking, remaining_snoozes):
            save_tracking(tracking)

    suppressed_nonces = {
        alert["alert"]["nonce"]
        for alert in ALERTS
        if alert["alert"]["site"] in snoozed_sites
    }
    if not ALERTS:
        return suppressed_nonces

    LOGGER.info("Detected %s heartbeat failure(s).", len(ALERTS))
    duration_str = tracking["incident_duration"]
    duration_minutes = int(duration_str.split("m")[0])
    on_cadence = should_send_alert_email(
        duration_minutes,
        FORCE_EMAIL,
        last_reminder_window=tracking.get("heartbeat_last_reminder_window"),
    )
    email_alerts = [
        alert
        for alert in ALERTS
        if alert["alert"]["site"] not in snoozed_sites
        and (on_cadence or alert["alert"]["site"] in expired_snoozes)
    ]
    if not email_alerts:
        LOGGER.info("Skipping heartbeat email. Incident active for %s.", duration_str)
        return suppressed_nonces

    to_email, _ = get_alert_recipient(
        PARSER, duration_minutes, force_email=FORCE_EMAIL
    )
    # Off-cadence expiry emails include only the sites due for that immediate
    # reminder. Apply the same selection to response bodies and screenshots.
    email_nonces = {alert["alert"]["nonce"] for alert in email_alerts}
    html_body = get_email_markup(email_alerts)
    accepted = send_monitor_email(
        html_body,
        len(email_alerts),
        duration_str,
        tracking["incident_start"],
        to_email,
        incident_observations=tracking["failures_total"],
        excluded_attachment_nonces={
            alert["alert"]["nonce"] for alert in ALERTS
        } - email_nonces,
    )
    # Record reminder delivery only after Mailgun accepts a scheduled email.
    # A forced test leaves the regular, possibly escalated, notification due.
    reminder_due = on_cadence and duration_minutes >= 30
    if (
        (expired_snoozes or reminder_due)
        and not FORCE_EMAIL
        and accepted
    ):
        with tracking_lock():
            # An operator may renew a snooze while Mailgun is responding.
            # Match the full window so a renewal with the same expiry survives.
            latest = load_tracking()
            snoozes = read_heartbeat_snoozes(latest)
            acknowledged = {
                site
                for site, window in expired_snoozes.items()
                if snoozes.get(site) == window
            }
            if acknowledged:
                for site in acknowledged:
                    del snoozes[site]
                store_heartbeat_snoozes(latest, snoozes)
            if reminder_due:
                latest["heartbeat_last_reminder_window"] = (
                    duration_minutes // HEARTBEAT_REMINDER_INTERVAL_MINUTES
                )
            if (acknowledged or reminder_due) and not save_tracking(latest):
                LOGGER.warning(
                    "Heartbeat reminder may repeat because its delivery could not be saved."
                )

    return suppressed_nonces


def get_certificate_expiry(domain, port=443, timeout=5):
    # Open a real TLS connection with SNI so virtual-hosted certificates are
    # checked for the requested domain, not just the server's default cert.
    context = ssl.create_default_context()
    with socket.create_connection((domain, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as ssock:
            cert = ssock.getpeercert()

    not_after = cert.get("notAfter")
    if not not_after:
        # A cert without notAfter is not useful for expiry monitoring.
        raise ValueError("Certificate did not include a notAfter expiry date")

    # Python's stdlib certificate dict returns notAfter in this OpenSSL-style
    # string format, e.g. "Jun 16 12:00:00 2026 GMT".
    return datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )


def certificate_days_remaining(expires_at, now=None):
    # Round up so a cert with 10 days and 1 second remaining displays as 11
    # days, while exactly-expired certs display as 0.
    if now is None:
        now = datetime.now(timezone.utc)
    seconds_remaining = (expires_at - now).total_seconds()
    return ceil(seconds_remaining / 86400)


def certificate_needs_alert(expires_at, now=None):
    # Alert when the remaining lifetime is at or below the configured threshold.
    # Expired certificates naturally satisfy this condition.
    if now is None:
        now = datetime.now(timezone.utc)
    return (expires_at - now).total_seconds() <= (
        CERTIFICATE_EXPIRY_WARNING_DAYS * 86400
    )


def do_certificate_checks(sites):
    # Check each enabled HTTPS domain's certificate. Certificate monitoring is
    # domain-level, not endpoint-level, and HTTP-only sites do not have certs.
    print("do_certificate_checks started")
    certificate_alerts = []

    for site, site_config in sites["sites"].items():
        if not site_config.get("check"):
            # Reuse the same site-level enable/disable switch as heartbeat
            # monitoring to avoid adding config complexity.
            print("certificate check skipped because check variable is false for " + site)
            continue

        if not uses_https(site_config):
            print("certificate check skipped because scheme is not https for " + site)
            continue

        print(f"- Checking certificate for {site}")
        try:
            expires_at = get_certificate_expiry(site)
            days_remaining = certificate_days_remaining(expires_at)
            if certificate_needs_alert(expires_at):
                print(
                    f"❌ Certificate alert raised for {site} - expires in {days_remaining} day(s)"
                )
                certificate_alerts.append(
                    {
                        "domain": site,
                        "expires_at": expires_at,
                        "days_remaining": days_remaining,
                        "exception": None,
                    }
                )
            else:
                print(
                    f"   ✅ Certificate passed: {site} expires in {days_remaining} day(s)"
                )
        except Exception as ex:
            # A failed certificate fetch can mean DNS, TCP, TLS, or certificate
            # validation trouble. Treat it as alert-worthy because users will
            # experience HTTPS failures too.
            message = str(ex) or "Unable to inspect certificate"
            print(f"❌ Certificate alert raised for {site} - Exception: {message}")
            certificate_alerts.append(
                {
                    "domain": site,
                    "expires_at": None,
                    "days_remaining": None,
                    "exception": message,
                }
            )

    print("do_certificate_checks ended")
    return certificate_alerts


def get_certificate_email_markup(certificate_alerts):
    # Build the alert-specific HTML fragment that gets injected into the shared
    # email-content.html template.
    html_body = (
        "Certificate monitoring detected a renewal warning.<br><br>"
        "<strong>Affected certificates</strong><br>"
    )

    for alert in certificate_alerts:
        # Escape values that can originate from config or exception text before
        # inserting them into an HTML email.
        domain = html.escape(str(alert["domain"]))
        html_body += f"<span style='color: #dc818f;'>Certificate warning for {domain}</span><br>"
        html_body += f"<strong>Domain:</strong> {domain}<br>"

        if alert["expires_at"]:
            html_body += (
                f"<strong>Expires:</strong> {alert['expires_at'].strftime('%b %d, %Y %I:%M %p UTC')}<br>"
            )
            html_body += (
                f"<strong>Days remaining:</strong> {alert['days_remaining']}<br>"
            )

        if alert["exception"]:
            html_body += (
                f"<strong>Exception:</strong> {html.escape(str(alert['exception']))}<br>"
            )

        html_body += "<br>"

    html_body += (
        "<strong>Action required</strong><br>"
        "Renew or repair the affected certificate before it expires.<br>"
    )
    return html_body


def save_html_to_file(nonce: str, html: str) -> str:
    # Save the raw response body for failed checks. These files can be attached
    # to emails when screenshots/debug attachments are enabled.
    if DRY_RUN:
        LOGGER.info("DRY RUN: skipping response body artifact for nonce %s", nonce)
        return None

    path = PARSER.get("DEFAULT", "TMP_PATH_SCREENSHOTS")
    filename = os.path.join(path, f"response_{nonce}.txt")
    try:
        with open(filename, "w", encoding="utf-8") as f:
            f.write(html)
        return filename
    except Exception as e:
        print(f"Error saving HTML for nonce {nonce}: {e}")
        return None


def get_email_markup(alerts=None):
    # Build the heartbeat-specific HTML fragment injected into the shared email
    # template. ALERTS may contain multiple endpoint failures for multiple sites.
    print("get_email_markup started")

    html_body = ""

    # Step 1: Group the alerts by "site"
    grouped_alerts = {}
    if alerts is None:
        alerts = ALERTS
    for alert in alerts:
        site = alert["alert"]["site"]
        if site not in grouped_alerts:
            grouped_alerts[site] = []
        grouped_alerts[site].append(alert)

    # Step 2: Iterate through the grouped alerts
    for site, alerts in grouped_alerts.items():
        # Count the number of failed checks
        # Multiple alerts for the same endpoint count as one failed check in the
        # per-site summary.
        unique_failures = {a["alert"]["endpoint"] for a in alerts}
        failed_checks = len(unique_failures)

        # Get the total number of checks for the domain (from config)
        total_checks_for_domain = get_num_of_checks(site)

        # Header message
        html_body += f"<span style='color: #dc818f;'>{failed_checks} of {total_checks_for_domain} checks failed for {site}</span><br>"

        # Step 3: Loop through each alert for this site
        for alert in alerts:
            html_body += f"<strong>Endpoint:</strong> {alert['alert']['endpoint']} <br>"
            html_body += (
                f"<strong>Response Code:</strong> {alert['alert']['received']} <br>"
            )

            if alert["alert"]["exception"]:
                html_body += (
                    f"<strong>Exception:</strong> {alert['alert']['exception']} <br>"
                )

            # Debug nonce
            html_body += f"<strong>Nonce:</strong> {alert['alert']['nonce']} <br>"

            if SCREENSHOTS_ENABLED is True:
                # Inline pictures from Selenium using the nonce as part of the image CID
                html_body += f"<strong>Screenshot:</strong><br><img src='cid:{alert['alert']['nonce']}.png' alt='Nonce Image'><br>"

            # Optionally, add headers if they exist
            if SHOW_HEADERS:
                if alert["alert"]["headers"] and isinstance(
                    alert["alert"]["headers"], CIMultiDictProxy
                ):
                    html_body += "<strong>Headers:</strong><br>"
                    header_data = alert["alert"]["headers"]
                    for key, value in header_data.items():
                        html_body += f"- <strong><i>{key}:</i></strong> {value} <br>"

                if alert["alert"]["body"]:
                    html_body += (
                        f"<strong>Body:</strong> {str(alert['alert']['body'])} <br>"
                    )
            html_body += "<br>"
        # Optionally, add a separator for each site's alerts
        html_body += "<hr><br>"

    return html_body


def render_email_template(
    html_body,
    current_failure_count=0,
    incident_observations=0,
    incident_start_timestamp_delta=str,
    incident_start_timestamp=str,
):
    # The shared template uses both current failures and cumulative incident
    # observations so alert emails do not imply every observed failure is still
    # active right now.
    with open(os.path.join(scriptdir, "email-content.html")) as template_file:
        html_template = template_file.read()
    html_template = str(html_template).replace("{{replace_alerts}}", html_body)
    html_template = str(html_template).replace(
        "{{current_failure_count}}", str(current_failure_count)
    )
    html_template = str(html_template).replace(
        "{{incident_observations}}", str(incident_observations)
    )
    html_template = str(html_template).replace(
        "{{failure_count}}", str(incident_observations)
    )
    html_template = str(html_template).replace(
        "{{incident_start_timestamp_delta}}", str(incident_start_timestamp_delta)
    )
    html_template = str(html_template).replace(
        "{{incident_start_timestamp_pretty}}",
        format_incident_start_pretty(str(incident_start_timestamp)),
    )
    return html_template


def send_urgent_email(
    html_body,
    current_failure_count=0,
    incident_start_timestamp_delta=str,
    incident_start_timestamp=str,
    to_address=str,
    subject="URGENT NOTIFICATION - PythonMonitorScript",
    incident_observations=None,
    excluded_attachment_nonces=(),
):
    # Render the shared HTML template and post it to Mailgun. This function is
    # used for both heartbeat alerts and certificate alerts.
    LOGGER.info("Preparing email to %s", to_address)
    if incident_observations is None:
        incident_observations = current_failure_count

    LOGGER.debug("Rendering email template")
    html_template = render_email_template(
        html_body,
        current_failure_count,
        incident_observations,
        incident_start_timestamp_delta,
        incident_start_timestamp,
    )

    files = []
    added_filenames = set()

    for nonce, filename in SCREENSHOTS:
        # Attach each generated file once. PNG files are inline images; saved
        # response bodies are normal text attachments.
        if (
            nonce in excluded_attachment_nonces
            or not filename
            or filename in added_filenames
        ):
            continue
        added_filenames.add(filename)

        try:
            with open(filename, "rb") as file_obj:
                file_content = file_obj.read()
                file_ext = os.path.splitext(filename)[1].lower()

                if file_ext == ".png":
                    files.append(("inline", (f"{nonce}.png", file_content)))
                elif file_ext == ".txt":
                    files.append(("attachment", (f"{nonce}.txt", file_content)))
        except FileNotFoundError:
            LOGGER.warning("Email attachment file not found: %s", filename)
        except Exception as e:
            LOGGER.error("Error reading email attachment %s: %s", filename, e)

    if DRY_RUN:
        LOGGER.info("DRY RUN: skipping Mailgun post to %s", to_address)
        LOGGER.info("DRY RUN email subject: %s", subject)
        LOGGER.debug("DRY RUN email html: %s", html_template)
        return None

    LOGGER.info("Posting request to Mailgun for %s", to_address)
    email_post = post_mailgun_email(to_address, subject, {"html": html_template}, files)
    if 200 <= email_post.status_code < 300:
        LOGGER.info("Mailgun accepted the email (HTTP %s).", email_post.status_code)
    else:
        LOGGER.error("Mailgun did not accept the email (HTTP %s).", email_post.status_code)
    return email_post


def post_mailgun_email(to_address, subject, body, files=()):
    return requests.post(
        f"https://api.mailgun.net/v3/{PARSER.get('DEFAULT', 'MAILGUN_DOMAIN')}/messages",
        auth=("api", PARSER.get("DEFAULT", "MAILGUN_PRIVATE_KEY")),
        files=files,
        data={
            "from": PARSER.get("DEFAULT", "MAILGUN_FROM"),
            "to": [to_address],
            "subject": subject,
            **body,
        },
        # A redirect to a successful GET would otherwise appear to accept the
        # original send, even though the redirected request carried no email.
        allow_redirects=False,
        timeout=20,
    )


def send_monitor_email(*args, **kwargs):
    try:
        response = send_urgent_email(*args, **kwargs)
    except requests.exceptions.RequestException as exc:
        # Keep pending alerts due and avoid logging transport details that may
        # include request data. The other monitor passes can still run.
        LOGGER.error("Could not send monitor email (%s).", type(exc).__name__)
        return False
    return response is not None and 200 <= response.status_code < 300


# get json object from the file
def read_data_from_manifest():
    tracking_manifest_file = open(os.path.join(scriptdir, "tracking.json"))
    manifest = json.load(tracking_manifest_file)
    return manifest


# write JSON object to the file
def write_data_to_manifest(new_data):
    try:
        manifest_path = os.path.join(scriptdir, "tracking.json")

        with open(manifest_path, "w") as tracking_file:
            json.dump(new_data, tracking_file, indent=2)

    except Exception as ex:
        print("write_data_to_manifest exception:", ex)


# get failed ticks from file storage
def get_failed_ticks():
    tracking_file_path = os.path.join(scriptdir, "tracking.json")

    try:
        with open(tracking_file_path) as tracking_file:
            current_json_tracking = json.load(tracking_file)
            failed_ticks = int(current_json_tracking.get("failed_count", 0))
    except (FileNotFoundError, json.JSONDecodeError, ValueError) as e:
        # Handle file not found, JSON decode error, or invalid value gracefully
        print(f"Error reading tracking file: {e}")
        failed_ticks = 0

    return max(0, failed_ticks)


#  write failed_count to the manifest file
def set_failed_ticks(count=0):
    # get object data from read_data_from_manifest()
    manifest_tmp_data = read_data_from_manifest()

    # replace entry with new count
    manifest_tmp_data["failed_count"] = count

    write_data_to_manifest(manifest_tmp_data)


# manipulate manifest array and trigger a write to the manifest file
def set_incident_start_timestamp(new_timestamp=str):
    json_data = read_data_from_manifest()
    json_data["incident_start_timestamp"] = new_timestamp
    write_data_to_manifest(json_data)


def get_incident_start_timestamp():
    return str(read_data_from_manifest()["incident_start_timestamp"])


def get_pretty_time(then, now=datetime.now(), interval="default"):
    # Returns a duration as specified by variable interval
    # Functions, except totalDuration, returns [quotient, remainder]

    duration = now - then  # For build-in functions
    duration_in_s = duration.total_seconds()

    def years():
        return divmod(duration_in_s, 31536000)  # Seconds in a year=31536000.

    def days(seconds=None):
        return divmod(
            seconds if seconds != None else duration_in_s, 86400
        )  # Seconds in a day = 86400

    def hours(seconds=None):
        return divmod(
            seconds if seconds != None else duration_in_s, 3600
        )  # Seconds in an hour = 3600

    def minutes(seconds=None):
        return divmod(
            seconds if seconds != None else duration_in_s, 60
        )  # Seconds in a minute = 60

    def seconds(seconds=None):
        if seconds != None:
            return divmod(seconds, 1)
        return duration_in_s

    def totalDuration():
        y = years()
        d = days(y[1])  # Use remainder to calculate next variable
        h = hours(d[1])
        m = minutes(h[1])
        s = seconds(m[1])

        return "{}h {}m {}s".format(int(h[0]), int(m[0]), int(s[0]))

    return {
        "years": int(years()[0]),
        "days": int(days()[0]),
        "hours": int(hours()[0]),
        "minutes": int(minutes()[0]),
        "seconds": int(seconds()),
        "default": totalDuration(),
    }[interval]


def run_disabled_site_reminders(websites, suppressed_nonces):
    # Hold the pass lock through delivery so overlapping cron invocations
    # cannot both send the same reminder. Other checks can still update state.
    with tracking_lock("disabled-reminders.lock", wait=False) as acquired:
        if not acquired:
            return True
        with tracking_lock():
            state_saved, reminders = update_disabled_site_tracking(websites)
        if not reminders:
            return bool(state_saved or DRY_RUN)

        oldest_disabled = min(item["first_seen_disabled"] for item in reminders)
        longest_disabled = max(item["disabled_minutes"] for item in reminders)
        accepted = send_monitor_email(
            get_disabled_site_email_markup(reminders),
            len(reminders),
            format_duration_minutes(longest_disabled),
            oldest_disabled,
            PARSER.get("DEFAULT", "ALERTS_EMAIL"),
            subject="MONITORING DISABLED REMINDER - PythonMonitorScript",
            excluded_attachment_nonces=suppressed_nonces,
        )
        if not accepted:
            return DRY_RUN

        with tracking_lock():
            # Reload after delivery so concurrent heartbeat and certificate
            # updates survive this acknowledgement.
            tracking = load_tracking()
            disabled_tracking = tracking.get("disabled_site_tracking", {})
            sent_at = now_iso()
            for reminder in reminders:
                site_state = disabled_tracking.get(reminder["site"], {})
                if site_state.get("first_seen_disabled") == reminder["first_seen_disabled"]:
                    site_state["last_reminder_sent"] = sent_at
            acknowledged = save_tracking(tracking)
            return state_saved and acknowledged


def run_certificate_pass(websites, suppressed_nonces):
    # Keep the daily gate, any retry, and its acknowledgement in one pass.
    with tracking_lock("certificate.lock", wait=False) as acquired:
        if not acquired:
            if FORCE_CERTIFICATE_CHECK:
                LOGGER.error("A certificate check is already running.")
            return not FORCE_CERTIFICATE_CHECK

        with tracking_lock():
            tracking = load_tracking()
        today = utc_today_str()
        pending = tracking.get("certificate_pending_alert")
        state_saved = True
        if FORCE_CERTIFICATE_CHECK or should_run_certificate_check(tracking, today):
            if FORCE_CERTIFICATE_CHECK:
                LOGGER.info("Forcing certificate checks despite daily gate")
            alerts = do_certificate_checks(websites)
            # Today's result supersedes an older warning if the certificate
            # was renewed or the site was removed from monitoring.
            pending = None
            if alerts:
                pending = {
                    "html": get_certificate_email_markup(alerts),
                    "count": len(alerts),
                    "observed_at": now_iso(),
                }
            if not DRY_RUN:
                with tracking_lock():
                    state_saved = update_certificate_tracking(today, pending)
        else:
            print(f"⏳ Skipping certificate checks — already checked on {today}")

        if not pending:
            return state_saved
        accepted = send_monitor_email(
            pending["html"],
            pending["count"],
            "0m 0s",
            pending["observed_at"],
            PARSER.get("DEFAULT", "ALERTS_EMAIL"),
            subject="CERTIFICATE EXPIRY WARNING - PythonMonitorScript",
            excluded_attachment_nonces=suppressed_nonces,
        )
        if not accepted:
            return DRY_RUN
        if not state_saved:
            # Still attempt the warning on a write failure. Leave the daily
            # pass due and avoid acknowledging an older result on disk.
            return False

        with tracking_lock():
            tracking = load_tracking()
            tracking.pop("certificate_pending_alert", None)
            tracking["certificate_last_alerted_date"] = utc_today_str()
            return save_tracking(tracking)


def monitor_websites(websites):
    global BROWSER

    # Serialize heartbeat passes so an older observation cannot overtake a
    # newer one, and two runs cannot both send the same expiry reminder.
    # The snooze command only needs the short-lived tracking.json lock.
    suppressed_nonces = set()
    with tracking_lock("heartbeat.lock", wait=False) as heartbeat_acquired:
        if not heartbeat_acquired:
            LOGGER.info("Skipping heartbeat checks because a heartbeat pass is already running.")
        else:
            # Launch browser if screenshot capture is enabled
            if SCREENSHOTS_ENABLED and not DRY_RUN:
                # Selenium is initialized only when screenshot capture is enabled,
                # because launching Chrome is relatively expensive and unnecessary for
                # normal checks.
                options = webdriver.ChromeOptions()
                if not PARSER.getboolean("DEFAULT", "DEBUG"):
                    options.add_argument("--headless")
                options.add_argument(
                    "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
                )
                BROWSER = webdriver.Chrome(options=options)

            check_started_at = datetime.now(timezone.utc)
            do_heartbeat_check(websites)
            suppressed_nonces = handle_heartbeat_alerts(websites, check_started_at)

    disabled_reminders_ok = run_disabled_site_reminders(websites, suppressed_nonces)
    certificate_pass_ok = run_certificate_pass(websites, suppressed_nonces)

    # Cleanup browser session
    # Always close Chrome if it was opened for screenshots.
    if SCREENSHOTS_ENABLED and BROWSER is not None:
        BROWSER.quit()

    # Delete all temporary screenshot and HTML files
    # These files are per-run diagnostic artifacts and should not accumulate.
    if SCREENSHOTS_ENABLED and not DRY_RUN and SCREENSHOTS:
        deleted = set()
        for _, filename in SCREENSHOTS:
            if filename and filename not in deleted:
                deleted.add(filename)
                try:
                    os.remove(filename)
                    print(f"🧹 Deleted: {filename}")
                except FileNotFoundError:
                    print(f"⚠️ File not found (already deleted?): {filename}")
                except Exception as e:
                    print(f"❌ Error deleting {filename}: {e}")

    return int(
        (FORCE_EMAIL and not heartbeat_acquired)
        or not disabled_reminders_ok
        or not certificate_pass_ok
    )


if __name__ == "__main__":
    # Runtime entrypoint for cron/manual execution. Importing run.py for tests
    # should not execute this block.
    args = parse_args()
    if args.manual:
        print(get_manual_text())
        sys.exit(0)

    setup_logging(args.log_level)
    SHOW_HEADERS = args.show_headers
    TAKE_SCREENSHOT = args.take_screenshot
    DRY_RUN = args.dry_run
    FORCE_EMAIL = args.force_email
    FORCE_CERTIFICATE_CHECK = args.force_certificate_check

    if args.command in ("dns-scan", "dns-baseline"):
        missing_dependencies = get_missing_dependencies(dns_enabled=True)
        if missing_dependencies:
            LOGGER.error(
                "Missing required Python packages: %s. Install with: pip install -r requirements.txt",
                ", ".join(missing_dependencies),
            )
            sys.exit(1)

        websites = get_website_dictionary()
        if args.command == "dns-scan":
            sys.exit(run_dns_scan_command(websites))
        sys.exit(run_dns_baseline_command(websites))

    if args.snooze is not None:
        try:
            websites = get_website_dictionary()
        except (OSError, ValueError) as exc:
            LOGGER.error("Could not load sites.json: %s", exc)
            sys.exit(1)
        sys.exit(snooze_heartbeat_site(args.snooze, websites, args.hours))

    LOGGER.info("Reading data from config.ini")
    PARSER.read("config.ini")
    SCREENSHOTS_ENABLED = PARSER.getboolean("DEFAULT", "SCREENSHOTS_ENABLED")
    missing_dependencies = get_missing_dependencies(SCREENSHOTS_ENABLED)
    if missing_dependencies:
        LOGGER.error(
            "Missing required Python packages: %s. Install with: pip install -r requirements.txt",
            ", ".join(missing_dependencies),
        )
        sys.exit(1)

    websites = get_website_dictionary()
    sys.exit(monitor_websites(websites))

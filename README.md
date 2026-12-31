# PythonMonitorScript
Monitor websites using a JSON object and a cronjob
This was created so I could make sure certain websites are online and reactively resolve issues as they arise.

I have this running in a Linux server running Ubuntu, on a cronjob which runs every 1 minute. The endpoint scanning is asynchronous to complete as fast as possible.

### Usage
Run the monitor normally:

```bash
python run.py
```

Show the built-in manual:

```bash
python run.py --manual
```

### DNS baseline scanning
DNS baseline commands compare current DNS answers to a cached `dns-baseline.json` file. Enabled sites inherit DNS checks from their parent `sites.json` domain when `dns_records` is omitted. For example, a site key of `example.com` checks `A`, `AAAA`, `MX`, `TXT`, and `NS` records for `example.com`.

Add `dns_records` only when you want to check a specific name or record type:

```json
{
  "sites": {
    "example.com": {
      "check": true,
      "endpoints": {
        "/": {
          "status": 200,
          "dom_contains": ""
        }
      },
      "dns_records": [
        {
          "name": "example.com",
          "type": "A"
        },
        {
          "name": "example.com",
          "type": "MX"
        },
        {
          "name": "www.example.com",
          "type": "CNAME"
        }
      ]
    }
  }
}
```

Supported DNS record types are `A`, `AAAA`, `CNAME`, `MX`, `TXT`, and `NS`. Individual `dns_records` entries inherit the parent site domain when `name` is omitted. Inherited parent-domain checks use `A`, `AAAA`, `MX`, `TXT`, and `NS`; no-answer responses are stored as empty value sets. Disabled sites with `"check": false` are skipped.

Create or replace the baseline from current DNS answers:

```bash
python run.py dns-baseline
```

The command prints the would-be baseline and a 6-character confirmation code. Type the exact code at the prompt to write `dns-baseline.json`.

Check current DNS against the saved baseline:

```bash
python run.py dns-scan
```

`dns-scan` prints variances for a missing baseline file, records missing from the current scan, newly configured records not in the baseline, changed record values, and resolver errors. It exits with status code `1` when variances are found and `0` when current DNS matches the baseline.

Useful testing flags:

- `--dry-run` runs checks without writing `tracking.json`, creating response artifacts, or sending Mailgun email.
- `--force-email` sends an alert to `ALERTS_EMAIL` for current heartbeat failures outside an active snooze, bypassing the normal email cadence and escalation routing.
- `--snooze SITE [--hours HOURS]` pauses heartbeat emails for a configured site for 24 hours by default.
- `--force-certificate-check` runs certificate checks even if they already ran today.
- `--show-headers` includes response headers and body content in heartbeat alert emails.
- `--take-screenshot` captures Selenium screenshots for failed checks when screenshots are enabled in `config.ini`.
- `--log-level DEBUG|INFO|WARNING|ERROR` controls console log verbosity.

### Email escalation
Heartbeat alert emails go to `ALERTS_EMAIL` first. If the same incident remains unresolved for `ESCALATION_AFTER_MINUTES`, future heartbeat alert emails go to `ESCALATION_EMAIL`.

From 30 minutes onward, the monitor sends one reminder on the first eligible check in each 15-minute window. A late check can still send the current reminder. If multiple windows were missed, the monitor sends only the current reminder.

`ESCALATION_AFTER_MINUTES` is optional in `config.ini` and defaults to `300` minutes.

Manual test sends with `--force-email` always go to `ALERTS_EMAIL` so escalation recipients are not notified during testing.

### Snoozing heartbeat alerts

On the monitor server, run this with the same account and installation used by cron. Use the exact site key from `sites.json`.

```bash
python run.py --snooze example.com
python run.py --snooze example.com --hours 48
```

Use `--hours` with a positive whole number of hours. The command stores the snooze window in `tracking.json` and prints its UTC expiry. Running it again starts a new window with the requested duration, or 24 hours if omitted. Heartbeat checks continue, and emails for other sites, certificate warnings, and disabled-site reminders continue on their existing schedules.

After saving the snooze, the command sends a confirmation to `ALERTS_EMAIL` using the existing Mailgun settings. The email includes the site and its UTC expiry. If Mailgun acceptance can’t be confirmed, the command warns you and exits successfully because the snooze is already in effect. Confirmation emails are attempted once per command.

The snooze clears when all endpoints for the site pass a heartbeat check that started after the snooze began. An email the monitor already selected can still arrive while the snooze is active.

The monitor keeps deadlines in the original `tracking.json` format so older releases can still honor active snoozes after a rollback. If you are upgrading from the first release with `--hours`, let the updated monitor complete a heartbeat pass before rolling back so it can convert existing records. The release before `--hours` still assumes a 24-hour duration when deciding whether a healthy check can clear a snooze.

If the site is still failing at expiry, the next scheduled check attempts an immediate reminder. The shared incident start time still determines escalation, so time spent snoozed counts toward it. If Mailgun rejects the email or the monitor cannot confirm acceptance, the monitor retries on the next check while the site is still failing. If Mailgun accepted the email but its response was lost or the monitor could not save the acknowledgment, the retry may send a duplicate. The usual cadence resumes once acceptance has been saved.

The cron account needs permission to create lock files and replace `tracking.json` in the monitor directory. An invocation skips any heartbeat, disabled-site reminder, or certificate pass that is already running and continues with the other passes.

### Disabled site reminders
Sites with `"check": false` are intentionally skipped by heartbeat and certificate monitoring. If a site remains disabled for 6 hours, the script sends one consolidated reminder email to `ALERTS_EMAIL` identifying the disabled site or sites.

Disabled-site reminders repeat every 6 hours after Mailgun accepts the previous reminder. If an email attempt fails, the monitor exits with status `1` after its other passes and retries on the next run if the site remains disabled. Set `"check": true` in `sites.json` to resume monitoring and clear the reminder state for that site.

### Certificate monitoring
The script also checks HTTPS certificate expiration for every domain in `sites.json` where `check` is set to `true` and `scheme` is `https`.

Because the cronjob runs every minute, certificate checks are gated by `tracking.json` and only run once per UTC day. If a certificate expires in 10 days or less, or if the certificate cannot be fetched or parsed, the script sends a Mailgun alert email using the same email template flow as heartbeat alerts.

Certificate state is tracked in `tracking.json`. If Mailgun rejects the warning or the request fails, the monitor exits with status `1` and retries the saved warning on the next run. A new daily check refreshes the pending warning. The monitor updates `certificate_last_alerted_date` after Mailgun accepts the email.

A state-write failure also returns status `1`. The monitor still attempts a due warning or reminder, so an email may repeat if Mailgun accepts it but the acknowledgement cannot be saved.

### HTTP endpoints
Sites default to HTTPS. To monitor a local HTTP-only server, set `scheme` to `http` on that site in `sites.json`:

```json
{
  "sites": {
    "localhost:8000": {
      "check": true,
      "scheme": "http",
      "endpoints": {
        "/": {
          "status": 200,
          "dom_contains": ""
        }
      }
    }
  }
}
```

HTTP sites are skipped by certificate monitoring.

### Selenium
If enabled, when an error is detected, Selenium kicks in to take a screenshot of the website from the Chrome driver.

### Time
We are using ISO 8601 for time management

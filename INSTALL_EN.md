# Install VPN Optimizer 3.1.7

## Upgrade to 3.1.7

From 3.1.6, back up the config and files being replaced. Update `common.py`, `multi.py`, `versions.py` and `/opt/etc/telegram-vpn-bot/bot.py`. Restart the Telegram bot and verify with `/opt/bin/vpn-optimize.sh --version`. The watchdog loads the code on its next check.

Home uses `ACTIVE_PROVIDER_PRIORITY="premier,xeovo"`. GOOD and RESERVE profiles from the first provider precede GOOD and RESERVE profiles from the second. SLOW and UNMEASURED come last. The nightly cycle keeps a healthy active PremierVPN profile at any measured speed. Failover checks eligible candidates beyond the reserve list. Routine reserve refills keep a healthy active Xeovo connection.

Run `/opt/bin/python3 -B /opt/lib/vpn-optimizer/multi.py watchdog --activate-priority` to activate a preferred profile from the saved nightly history. The command checks each candidate through TEST, then validates Trace and a 64 KiB download through the work selector. A failed validation restores the previous selector. Comment out the setting to restore the default selection policy.

## Upgrade to 3.1.6

From 3.1.5, make a verified backup of the config, shared CSV, and files being replaced. Between runs, update `common.py`, `multi.py`, `versions.py`, and `/opt/etc/telegram-vpn-bot/bot.py`. Restart the Telegram bot and check `/opt/bin/vpn-optimize.sh --version`. The watchdog loads the new code on its next check. Any external writer must use the shared lock and write fields in the current CSV header order. Wait for the scheduled nightly run.

## Upgrade to 3.1.4

On a 3.1.3 router, back up `/opt/etc/vpn-optimizer.conf`, the files being
replaced, and the state under `/opt/var/lib/vpn-optimizer/`. Update `common.py`,
`multi.py`, and `versions.py` in `/opt/lib/vpn-optimizer/` and
`/opt/etc/telegram-vpn-bot/bot.py`. Restart the Telegram bot service and check
`/opt/bin/vpn-optimize.sh --version`. The watchdog uses the updated code on its
next check.

### Provider speed-test quotas

`SPEED_TEST_LIMIT=0` queues every unique candidate that passed Trace. A positive integer limits the queue. Missing or invalid settings use 12, with invalid values logged. Home uses `SPEED_TEST_LIMIT=0` and `SPEED_PROVIDER_PRIORITY="premier:5,xeovo:3"`. Michura keeps its limit of 12 by omitting the new setting.

Provider quotas start the queue with each provider's lowest-latency candidates. A positive limit bounds the sum of quotas. Remaining slots are filled by latency. Invalid quotas fall back to the default ordering within the effective limit. With a limit of zero, every remaining working candidate is queued. The nightly run keeps parallel Trace checks and measures speed sequentially using the Cloudflare 5 MiB download with a 10-second timeout. Maintenance and daytime checks use their existing limits.

### CSV history

The shared `provider-stats.csv` holds `NIGHTLY` aggregates, `NIGHTLY_DETAIL` per-profile records and work-selector `SWITCH` events. The temporary experiment uses `EXPERIMENT` and `EXPERIMENT_DIRECT`. Filter `record_type=NIGHTLY` and `source=TOTAL` for per-provider aggregates. Take duration once per `cycle_id` and use `NIGHTLY_DETAIL` for per-profile results. Speed Test byte counts are HTTP payload. New columns are appended after the existing fields.

Home stores history on USB. `HISTORICAL_STATS=0`, used by Michura, skips all three Optimizer history record types while keeping the existing operational caches.

## Upgrade to 3.1.3

On a 3.1.2 router, back up the files being replaced. Update `common.py`, `providers.py`, `multi.py`, and `versions.py` in `/opt/lib/vpn-optimizer/` and update `/opt/etc/telegram-vpn-bot/bot.py` and `/opt/lib/vpn-optimizer/preflight.py` from `tools/`. Restart the Telegram bot service. The watchdog uses the updated code on its next check.

On Home, back up the private `/opt/etc/vpn-optimizer-sources.json` manifest and remove the `premier-m` entry. Keep the existing `premier-v` and `xeovo` entries and URLs. Keep Mihomo's existing `optimizer-premier-m` file provider so current profile references remain valid. To re-enable the source, restore its manifest entry.

Set `ALLOW_ECH_FALLBACK=1` in `/opt/etc/vpn-optimizer.conf` to import compatible VLESS CDN links using WebSocket and TLS from a `vless-uri` feed. Import removes the ECH parameter from the link. Turning off ECH reduces protection of the server name in the TLS handshake ([RFC 9849](https://www.rfc-editor.org/rfc/rfc9849.html)). The importer excludes these links by default and when the setting is `0`.

Verify `/opt/bin/vpn-optimize.sh --version` and Telegram `/refresh`. Let the nightly optimization run on schedule. Retain Michura's own configuration, including `HISTORICAL_STATS=0`, `DIAGNOSTIC_LOGGING=0`, and logs in RAM.

## Home multi-provider migration in 3.1

Start from the working single-provider Home setup on Mihomo 1.19.34. On Home, place the project and a root-owned mode-0600 JSON manifest in a private directory. [The Russian guide](INSTALL_RU.md#home-много-провайдеров-в-31) lists the source IDs and formats. Provide each source with its own Google Apps Script Relay `url`.

From the project root on Home, run `/opt/bin/python3 tools/migrate-home.py /path/to/sources.json`. The migration checks the current VPN, saves rollback files, validates Mihomo configuration, and checks the original active profile again after applying the changes. Run `/opt/bin/vpn-optimize.sh --force` for acceptance and `/opt/bin/python3 /opt/lib/vpn-optimizer/preflight.py` to check the installation. To restore the previous configuration, run `/opt/bin/python3 tools/migrate-home.py --rollback /opt/var/lib/vpn-optimizer/rollback-3.1-…` with the directory recorded during migration.

The following sections cover the single-provider 3.0.x setup.

The router needs a working XKeen and Mihomo setup, an existing Mihomo proxy provider, root access, Entware under `/opt`, Python 3, curl, cron, and yq v4 at `/opt/sbin/yq`. The tested Mihomo version is 1.19.34.

1. In Mihomo, add a second `select` group called `TEST` using the same provider as the working group `XEOVO`. Bind two loopback mixed listeners directly to the selectors. The examples use `127.0.0.1:17890` for `XEOVO` and `127.0.0.1:17891` for `TEST`. Remove a pre-existing generic `mixed-port: 17890` before assigning that port to the dedicated listener. Keep the XKeen transparent listeners and existing routing rules.
2. Back up the Mihomo configuration and provider cache. Change the provider to `type: file` with `path: ./providers/xeovo.yaml` and keep the source HTTPS Clash `url` in the provider entry for Optimizer. Keep the last working Clash response in that file, with mode `0600`. Remove the provider's `interval` and `proxy` settings. Disable provider-wide automatic health checks and keep `profile.store-selected: true`. Bind the authenticated Mihomo API to loopback.
3. Register a file-backed classical rule provider called `optimizer-domains`, with path `./rules/optimizer-domains.yaml`. Initialize it with `payload: []`. For a populated YAML provider use a block list of `DOMAIN-SUFFIX,example.org` entries. Place `RULE-SET,optimizer-domains,XEOVO` before the final `MATCH,DIRECT`, keeping existing rules in order. The [Russian installation guide](INSTALL_RU.md) includes a configuration example.
4. Validate and apply the Mihomo configuration. Verify HTTPS through both loopback listeners and confirm switching `TEST` leaves the working selector in place.
5. Run `sh tools/install.sh` in the source directory as root. Edit the mode-0600 config at `/opt/etc/vpn-optimizer.conf` on the router. Set the actual local values and Mihomo token. For Telegram, set both credential entries for a dedicated bot or omit both, then rerun the installer to register the bot service when credentials are available.

```sh
/opt/bin/python3 /opt/lib/vpn-optimizer/preflight.py
/opt/etc/init.d/S99vpn-watchdog start
/opt/etc/init.d/S99vpn-watchdog check
```

Start `/opt/etc/init.d/S99telegram-vpn-bot` after configuring the bot. Append the line below to the Entware root crontab, keeping the existing jobs.

```cron
*/10 * * * * /opt/bin/vpn-optimize.sh # vpn-optimizer
```

The sample uses 03:00 router-local time. Set `NIGHT_TZ=MSK-3` for fixed Moscow time. Use `/opt/bin/vpn-optimize.sh --force` to refresh and run a complete cycle now. Logs are in `/opt/var/log/vpn-watchdog.log`. Candidates qualify by HTTPS connectivity and data transfer. Missing latency or throughput measurements are recorded as zero. GOOD, RESERVE, and SLOW affect ranking, and the catalog includes all three classes. Low speed triggers a notification while the connection remains active.

Upgrade between scheduled runs. Stop the watchdog and Telegram services, apply the local provider configuration using the normal XKeen procedure, install the files, and restart both services after preflight. Keep the existing publishing service and HTTPS route. A successful scheduled run refreshes the enabled client catalog even when it uses the last saved subscription.

For an existing 3.0.1 installation, keep its file-backed Mihomo provider and back up the installed Optimizer files and provider cache. The Xeovo refresh adds `reality-opts.support-x25519mlkem768: true` to VLESS + REALITY profiles before validation when the provider omits the setting. The first offline refresh also processes an older cache before applying it.

To upgrade from 3.0.2, back up `vpn-optimize.sh`, `catalog-update.py`, and the published `catalog.json`. After installing 3.0.3, run `/opt/bin/python3 /opt/lib/vpn-optimizer/catalog-update.py publish-latest` to publish the latest confirmed full benchmark. Scheduled publishing still runs after a successful nightly optimization. TCP REALITY links carry the measured Mihomo profile's connection fields. Xray negotiates the hybrid key exchange itself. A catalog build failure preserves the existing publication and appears in the nightly report.

To disable Optimizer, stop its services and remove its own crontab entry. To roll back the Mihomo settings, restore and apply the previously verified config.

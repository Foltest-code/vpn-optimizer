# Install VPN Optimizer 3.0

The router needs a working XKeen and Mihomo setup, an existing Mihomo proxy provider, root access, Entware under `/opt`, Python 3, curl, and cron. The tested Mihomo version is 1.19.34.

1. In Mihomo, add a second `select` group called `TEST` using the same provider as the working group `XEOVO`. Bind two loopback mixed listeners directly to the selectors. The examples use `127.0.0.1:17890` for `XEOVO` and `127.0.0.1:17891` for `TEST`. Remove a pre-existing generic `mixed-port: 17890` before assigning that port to the dedicated listener. Keep the XKeen transparent listeners and existing routing rules.
2. Remove the proxy provider's periodic `interval` and let Optimizer trigger refreshes. Disable provider-wide automatic health checks and keep `profile.store-selected: true`. Bind the authenticated Mihomo API to loopback.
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

The sample uses 03:00 router-local time. Set `NIGHT_TZ=MSK-3` for fixed Moscow time. Use `/opt/bin/vpn-optimize.sh --force` to refresh and run a complete cycle now. Logs are in `/opt/var/log/vpn-watchdog.log`.

To disable Optimizer, stop its services and remove its own crontab entry. To roll back the Mihomo settings, restore and apply the previously verified config.

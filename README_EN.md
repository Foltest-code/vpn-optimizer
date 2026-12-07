# VPN Optimizer 3.1.1

**English** · [Русский](README_RU.md)

VPN Optimizer selects and monitors proxy profiles on routers running XKeen, Mihomo, and Entware. Home uses a single Mihomo core with independent file providers for PremierVPN Mihomo, PremierVPN VLESS/Xray, and Xeovo. The optimizer fetches each feed directly through Google Subscription Relay, with an independent last-known-good cache.

The nightly run deduplicates profiles by connection parameters, checks every compatible candidate against ChatGPT Trace, and measures speed for up to 12 candidates. It selects an active server and up to three reserves, taking provider diversity into account. The watchdog checks connectivity, refreshes feeds hourly, tests new or changed profiles, and replenishes reserves while keeping a healthy active server in place. Candidate tests use loopback TEST selectors. The existing split-routing rules continue to use the work selector.

The Home catalog at its existing HTTPS address publishes exportable working profiles as Base64-encoded share links after a successful full run. It preserves the original XHTTP links. Provider statistics are appended to `/opt/var/lib/vpn-optimizer/provider-stats.csv`.

Telegram retains its speed, switching, exclusion, and domain commands. Use `/getsubscription [source]` to list sources or view a source URL in an authorized private chat. `/setsubscription <source> <URL>` replaces the Google Relay URL for the named source.

[Home migration and rollback](INSTALL_EN.md#home-multi-provider-migration-in-31) · [MIT license](LICENSE)

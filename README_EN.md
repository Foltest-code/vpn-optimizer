# VPN Optimizer 3.1.7

**English** · [Русский](README_RU.md)

VPN Optimizer selects and monitors proxy profiles on routers running XKeen, Mihomo, and Entware. Home uses a single Mihomo core with independent file providers for PremierVPN VLESS/Xray and Xeovo Mihomo. The optimizer fetches each feed directly through Google Subscription Relay, with an independent last-known-good cache.

The nightly run deduplicates profiles by connection parameters, checks every compatible candidate against ChatGPT Trace, and measures speed sequentially for up to 12 candidates by default. It selects an active server and up to three reserves, taking provider diversity into account. The watchdog checks connectivity, refreshes feeds hourly, tests new or changed profiles, and replenishes reserves while keeping a healthy active server in place. Candidate tests use loopback TEST selectors. The existing split-routing rules continue to use the work selector.

The Home catalog at its existing HTTPS address publishes exportable working profiles as Base64-encoded share links after a successful full run. It preserves the original XHTTP links. Provider statistics are appended to `/opt/var/lib/vpn-optimizer/provider-stats.csv`.

Each router can set `SPEED_TEST_LIMIT` and specify queue order and quotas with [`SPEED_PROVIDER_PRIORITY`](INSTALL_EN.md#provider-speed-test-quotas). The nightly report shows candidate counts by provider.

In an authorized private chat, `/refresh` updates all configured sources and reports the result and received profile count for each. The next scheduled cycle checks new and changed profiles. Source addresses are set in the local `/opt/etc/vpn-optimizer-sources.json` manifest.

The nightly report distinguishes source failures from optimization failures and includes the last successful refresh time and cache age when known. Once per night, Optimizer checks for stable XKeen and Mihomo releases and reports available updates or check failures. Third-party components are installed manually.

[Upgrade to 3.1.7](INSTALL_EN.md#upgrade-to-317) · [Google Relay source](google-relay/README.md)

[Home migration and rollback](INSTALL_EN.md#home-multi-provider-migration-in-31) · [MIT license](LICENSE)

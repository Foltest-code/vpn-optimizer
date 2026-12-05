# VPN Optimizer 3.0.3

**English** · [Русский](README_RU.md)

VPN Optimizer uses an existing Mihomo subscription on a router running XKeen and Entware. The nightly optimizer tries the working VPN first, then a direct download, and falls back to the last saved subscription. It measures latency and throughput, selects a server, and refreshes the optional client catalog from fresh results. The watchdog switches on failed connectivity checks. Speed measurements and the GOOD, RESERVE, and SLOW classes inform ranking and notifications. A working SLOW server can be the active server, a fallback, or a catalog entry. The optimizer tests candidates through `TEST` while client traffic continues to use `XEOVO`.

For VLESS + REALITY profiles in the `xeovo` provider, Optimizer enables X25519MLKEM768 in Mihomo when the subscription omits the option.

The client catalog can export tested VLESS + REALITY profiles over TCP as standard VLESS links for Xray-based clients.

An optional Telegram bot provides reports, speed and switching commands, local server exclusions, and management of a dedicated domain rule provider. `/getsubscription` displays the source subscription URL. `/setsubscription <URL>` validates and replaces the Clash subscription, then runs a complete optimization.

[Installation](INSTALL_EN.md) · [MIT license](LICENSE)

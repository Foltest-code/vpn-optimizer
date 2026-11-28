# VPN Optimizer 3.0

**English** · [Русский](README_RU.md)

VPN Optimizer uses an existing Mihomo subscription on a router running XKeen and Entware. The nightly optimizer refreshes the provider, measures latency and throughput, and selects a server. The watchdog checks connectivity and sustained speed, and tests alternatives through the separate `TEST` selector while client traffic continues to use `XEOVO`.

An optional Telegram bot provides reports, speed and switching commands, local server exclusions, and management of a dedicated domain rule provider.

[Installation](INSTALL_EN.md) · [MIT license](LICENSE)

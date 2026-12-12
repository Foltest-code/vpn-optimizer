#!/bin/sh
# Run on the router from the extracted source directory as root.
set -eu
export PATH=/opt/bin:/opt/sbin:/usr/bin:/usr/sbin:/bin:/sbin
test "$(id -u)" = 0
source_dir=$(CDPATH='' cd "$(dirname "$0")/.." && pwd)
cfg=/opt/etc/vpn-optimizer.conf
mkdir -p /opt/bin /opt/etc/init.d /opt/etc/telegram-vpn-bot /opt/lib/vpn-optimizer /opt/var/log /opt/var/run /opt/var/lib/vpn-optimizer
if [ ! -e "$cfg" ] && [ ! -L "$cfg" ]; then
    (umask 077; set -C; cat "$source_dir/etc/vpn-optimizer.conf.example" > "$cfg")
fi
for name in vpn-delay-scan vpn-optimize vpn-watchdog vpn-watchdog-loop; do
    cp "$source_dir/bin/$name.sh" "/opt/bin/$name.sh"
    chmod 755 "/opt/bin/$name.sh"
done
cp "$source_dir/etc/init.d/S99vpn-watchdog" /opt/etc/init.d/
chmod 755 /opt/etc/init.d/S99vpn-watchdog
cp "$source_dir/lib/vpn-optimizer/common.py" "$source_dir/lib/vpn-optimizer/mihomo.py" /opt/lib/vpn-optimizer/
chmod 644 /opt/lib/vpn-optimizer/common.py /opt/lib/vpn-optimizer/mihomo.py
cp "$source_dir/lib/vpn-optimizer/catalog-update.py" "$source_dir/lib/vpn-optimizer/subscription.py" /opt/lib/vpn-optimizer/
chmod 644 /opt/lib/vpn-optimizer/catalog-update.py /opt/lib/vpn-optimizer/subscription.py
cp "$source_dir/lib/vpn-optimizer/multi.py" "$source_dir/lib/vpn-optimizer/providers.py" \
    "$source_dir/lib/vpn-optimizer/versions.py" /opt/lib/vpn-optimizer/
chmod 644 /opt/lib/vpn-optimizer/multi.py /opt/lib/vpn-optimizer/providers.py /opt/lib/vpn-optimizer/versions.py
cp "$source_dir/etc/telegram-vpn-bot/bot.py" /opt/etc/telegram-vpn-bot/bot.py
if grep -q '^TG_BOT_TOKEN=[0-9]' "$cfg" && grep -q '^TG_ALLOWED_IDS=[0-9]' "$cfg"; then
    chmod 755 /opt/etc/telegram-vpn-bot/bot.py
    cp "$source_dir/etc/init.d/S99telegram-vpn-bot" /opt/etc/init.d/
    chmod 755 /opt/etc/init.d/S99telegram-vpn-bot
else
    chmod 644 /opt/etc/telegram-vpn-bot/bot.py
fi
cp "$source_dir/tools/preflight.py" /opt/lib/vpn-optimizer/
chmod 644 /opt/lib/vpn-optimizer/preflight.py

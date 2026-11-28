# Установка VPN Optimizer 3.0

Нужны работающие XKeen и Mihomo с proxy-provider, Entware под `/opt`, доступ root, `python3`, `curl` и Entware cron. На Michura использован Mihomo 1.19.34. Команды выполняются по SSH на целевом маршрутизаторе. Сверьте `hostname` перед изменениями.

## Подготовка Mihomo

В существующем `/opt/etc/mihomo/config.yaml` добавьте в соответствующие секции следующие элементы. Сохраните порядок существующих правил и параметры прозрачных listener XKeen. Если порт 17890 задан как общий `mixed-port`, удалите эту настройку перед включением одноимённого порта в `listeners`. Уберите `interval` из настроек подписки `xeovo`, оставьте `health-check.enable: false` и `profile.store-selected: true`. Используйте локальный API и Bearer secret.

```yaml
external-controller: 127.0.0.1:19090
proxy-groups:
  - name: XEOVO
    type: select
    use: [xeovo]
  - name: TEST
    type: select
    use: [xeovo]
listeners:
  - name: optimizer-work
    type: mixed
    listen: 127.0.0.1
    port: 17890
    proxy: XEOVO
  - name: optimizer-test
    type: mixed
    listen: 127.0.0.1
    port: 17891
    proxy: TEST
rule-providers:
  optimizer-domains:
    type: file
    behavior: classical
    format: yaml
    path: ./rules/optimizer-domains.yaml
```

Создайте `/opt/etc/mihomo/rules/optimizer-domains.yaml` с содержимым `payload: []`. Для непустого YAML используйте `payload:` и отдельную строку `  - DOMAIN-SUFFIX,example.org` на домен. Вставьте `RULE-SET,optimizer-domains,XEOVO` перед последним `MATCH,DIRECT`, сохраняя приоритет существующих исключений. Если Optimizer уже владеет локальным классическим набором только из `DOMAIN-SUFFIX`, укажите его тег и путь. Для существующего классического списка с `format: text` допускается файл `.list` или `.txt`.

Проверьте конфигурацию `/opt/sbin/mihomo -t -d /opt/etc/mihomo -f /opt/etc/mihomo/config.yaml` и примените её штатным способом. Проверьте, что отдельный запрос через каждый порт проходит через заданную группу и что смена выбора в `TEST` сохраняет выбор `XEOVO`.

## Установка программы

Распакуйте исходники в каталог на маршрутизаторе. Если Python отсутствует, установите его командой `opkg install python3`. Запустите установщик из каталога исходников.

```sh
sh tools/install.sh
```

Установщик создаёт шаблон `/opt/etc/vpn-optimizer.conf` с правами `0600` при первом запуске. Укажите Bearer secret Mihomo в файле на маршрутизаторе. Значения читаются как данные `KEY=VALUE`. Для Telegram укажите обе настройки `TG_BOT_TOKEN` и `TG_ALLOWED_IDS` отдельного бота этого маршрутизатора или удалите обе строки. После добавления настроек Telegram повторите запуск установщика для регистрации службы.

```sh
/opt/bin/python3 /opt/lib/vpn-optimizer/preflight.py
/opt/etc/init.d/S99vpn-watchdog start
/opt/etc/init.d/S99vpn-watchdog check
```

С настроенным Telegram запустите `/opt/etc/init.d/S99telegram-vpn-bot start`.

## Расписание и проверка

Добавьте одну строку в root crontab Entware с сохранением текущих заданий. На Michura BusyBox cron читает `/opt/var/spool/cron/crontabs`. В этом случае можно открыть его командой `/opt/bin/busybox crontab -c /opt/var/spool/cron/crontabs -e`.

```cron
*/10 * * * * /opt/bin/vpn-optimize.sh # vpn-optimizer
```

По умолчанию ночное окно в шаблоне начинается в 03:00 по системному времени маршрутизатора. Для фиксированного московского времени укажите `NIGHT_TZ=MSK-3`.

`/opt/bin/vpn-optimize.sh --force` запускает полный цикл с обновлением подписки и выбором рабочего сервера. `/opt/bin/vpn-optimize.sh --recheck` повторяет измерения по существующему delay-cache. Журнал находится в `/opt/var/log/vpn-watchdog.log`, состояние и исключения в `/opt/var/lib/vpn-optimizer/`.

Для остановки используйте `stop` у установленных init-скриптов и удалите одну строку Optimizer из crontab. Поскольку изменения конфигурации Mihomo локальны для этой установки, для полного отката верните прежний проверенный конфиг Mihomo и примените его штатным способом.

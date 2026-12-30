import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import runpy
import re
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

import test_v25 as baseline


class ReleaseTests(baseline.Fixture, unittest.TestCase):
    def module(self):
        source = (baseline.SOURCES/'lib/vpn-optimizer/common.py').read_text()
        audit = self.base/'audit_common.py'
        audit.write_text(source.replace('r"/opt/etc/mihomo/rules/', 'r"'+re.escape(str(self.rule_file.parent))+'/'))
        spec = importlib.util.spec_from_file_location('audit_common', audit)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def config(self, module=None):
        module = module or self.module()
        real_fstat = os.fstat
        def root_stat(fd):
            original = real_fstat(fd)
            return types.SimpleNamespace(st_uid=0, st_mode=original.st_mode)
        with patch.object(module.os, 'fstat', side_effect=root_stat):
            return module.load_config(self.conf)

    def set_config(self, **values):
        rows=dict(line.split('=',1) for line in self.conf.read_text().splitlines())
        rows.update(values)
        self.conf.write_text(''.join(k+'='+v+'\n' for k,v in rows.items()))

    def bot(self):
        namespace={'__name__':'isolated_bot'}
        exec(compile(self.bot_code(), '<isolated_bot>', 'exec'), namespace)
        return namespace

    def test_telegram_diagnostics_omit_request_secrets(self):
        from urllib.error import HTTPError, URLError

        bot = self.bot()
        secret = "sentinel-private-token"
        bot.update(TOKEN=secret, MULTI=True)
        for error, expected in (
            (HTTPError(f"https://api.telegram.org/bot{secret}/getUpdates",
                       429, secret, {}, None), "HTTP 429"),
            (URLError(ConnectionRefusedError(61, secret)), "ConnectionRefusedError, errno=61"),
        ):
            with self.subTest(expected=expected), patch.object(bot['tg_opener'], 'open', side_effect=error):
                with self.assertRaises(bot['TelegramError']) as raised:
                    bot['telegram']('getUpdates')
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    bot['log_bot_error']('polling', raised.exception)
                self.assertIn(expected, output.getvalue())
                self.assertNotIn(secret, output.getvalue())
                self.assertNotIn('https://', output.getvalue())

    def run_optimizer(self, mode='normal'):
        return subprocess.run([str(self.opt/'bin/vpn-optimize.sh'),mode],
                              env=self.env,capture_output=True,text=True,timeout=45)

    def clock(self, epoch):
        self.env['VPN_TEST_EPOCH']=str(epoch)
        path=self.mockdir/'date'
        path.write_text('''#!/usr/bin/env python3
import os, sys, time
time.tzset()
epoch=int(os.environ['VPN_TEST_EPOCH'])
print(epoch if sys.argv[1]=='+%s' else time.strftime(sys.argv[1][1:],time.localtime(epoch)))
''')
        path.chmod(0o755)

    def last(self, value):
        (self.cache.parent/'nightly-last-date').write_text(value+'\n')

    def test_config_rejects_commands_without_execution_or_leaks(self):
        original=self.conf.read_text()
        marker=self.base/'should-not-exist'
        for value in ('$(touch '+str(marker)+')', '`touch '+str(marker)+'`', 'x;touch '+str(marker), '"quoted"'):
            self.conf.write_text(original)
            self.set_config(PROVIDER=value)
            for script in ('vpn-optimize.sh','vpn-watchdog.sh','vpn-delay-scan.sh'):
                result=subprocess.run([str(self.opt/'bin'/script)],env=self.env,capture_output=True,text=True)
                self.assertNotEqual(result.returncode,0)
                self.assertNotIn(value,result.stdout+result.stderr)
            self.assertFalse(marker.exists())
        self.assertFalse(self.state().get('calls'))

    def test_config_requires_exact_mode_owner_regular_file_and_no_symlink(self):
        module=self.module()
        for mode in (0o400,0o644,0o700,0o1600):
            self.conf.chmod(mode)
            with self.assertRaisesRegex(ValueError,'chmod 600'):
                self.config(module)
        self.conf.chmod(0o600)
        with patch.object(module.os,'fstat',return_value=types.SimpleNamespace(st_uid=1234,st_mode=0o100600)):
            with self.assertRaisesRegex(ValueError,'owned by root'):
                module.load_config(self.conf)
        target=self.base/'target';self.conf.rename(target);self.conf.symlink_to(target)
        with self.assertRaises(ValueError):self.config(module)
        self.conf.unlink();os.mkfifo(self.conf,0o600)
        with self.assertRaisesRegex(ValueError,'regular file'):self.config(module)

    def test_config_rejects_duplicates_missing_empty_unknown_and_bad_formats(self):
        original=self.conf.read_text()
        cases=[original+'PROVIDER=duplicate\n', original+'UNKNOWN_KEY=abc\n',
               original.replace('PROVIDER=testing\n',''),original.replace('PROVIDER=testing','PROVIDER='),
               original.replace('PROVIDER=testing','PROVIDER=REPLACE_VALUE')]
        for content in cases:
            self.conf.write_text(content)
            with self.assertRaises(ValueError):self.config()
        for key,value in [('MIHOMO_URL','http://user:private@localhost:2222'),
                          ('PROXY_URL','http://localhost:123/path'),('TEST_PROXY_URL','http://127.0.0.1:99999'),
                          ('SELECTOR','tag with spaces'),('TG_ALLOWED_IDS','0'),('TG_ALLOWED_IDS','1,,2'),
                          ('TG_BOT_TOKEN','not-a-token'),('NIGHT_HOUR','24'),('NIGHT_HOUR','3'),
                          ('NIGHT_TZ','Europe/Unknown'),('NIGHT_TZ',''),('NIGHT_TZ','UTC-3;echo')]:
            self.conf.write_text(original);self.set_config(**{key:value})
            with self.assertRaises(ValueError):self.config()

    def test_config_time_defaults_partial_and_explicit(self):
        self.assertEqual((self.config()['NIGHT_HOUR'],self.config()['NIGHT_TZ']),('03','MSK-3'))
        self.set_config(NIGHT_HOUR='07')
        self.assertEqual(self.config()['NIGHT_TZ'],'LOCAL')
        for zone in ('LOCAL','UTC0','MSK-3','UTC-3','UTC+5:30'):
            self.set_config(NIGHT_TZ=zone)
            self.assertEqual(self.config()['NIGHT_TZ'],zone)
        self.assertIn('NIGHT_HOUR=03\nNIGHT_TZ=LOCAL', (baseline.SOURCES/'etc/vpn-optimizer.conf.example').read_text())

    def test_shell_output_never_contains_token_or_allowed_ids(self):
        result=subprocess.run([sys.executable,str(self.lib/'common.py'),'--shell',str(self.conf)],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertNotIn('TG_',result.stdout)
        self.assertNotIn('synthetic_test_token',result.stdout+result.stderr)
        self.assertNotIn('123,456',result.stdout+result.stderr)
        self.assertNotIn('MIHOMO_SECRET',result.stdout)
        self.assertNotIn('synthetic_mihomo_secret',result.stdout+result.stderr)

    def test_night_legacy_gate_and_existing_date(self):
        # 2026-01-02 00:00 UTC = 03:00 Moscow.
        self.clock(1767312000)
        self.last('2026-01-02')
        result=self.run_optimizer()
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertFalse(self.state().get('calls'))
        self.last('2026-01-01')
        self.clock(1767308400)  # 02:00 Moscow: not due.
        self.assertEqual(self.run_optimizer().returncode,0)
        self.assertFalse(self.state().get('calls'))

    def test_night_zone_change_and_calendar_rollback_block_repeat(self):
        self.clock(1767312000)
        self.set_config(NIGHT_HOUR='03',NIGHT_TZ='UTC-3')
        self.last('2026-01-01 1767308400 UTC0')
        self.assertEqual(self.run_optimizer().returncode,0)
        self.assertFalse(self.state().get('calls'))
        self.last('2026-01-03 1767308400 UTC-3')
        self.assertEqual(self.run_optimizer().returncode,0)
        self.assertFalse(self.state().get('calls'))

    def test_retry_delay_remains_600_seconds(self):
        self.clock(1767312000)
        (self.cache.parent/'nightly-retry').write_text(str(1767312000-599))
        self.assertEqual(self.run_optimizer().returncode,0)
        self.assertFalse(self.state().get('calls'))

    def test_night_success_once_next_day_and_metadata(self):
        self.clock(1767312000)
        self.set_config(NIGHT_HOUR='00',NIGHT_TZ='UTC0')
        result=self.run_optimizer()
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertFalse(any('/router/' in call or '/configs' in call for call in self.state()['calls']))
        self.assertEqual(self.state()['current'],'b')
        self.assertEqual((self.cache.parent/'nightly-last-date').read_text().split(),['2026-01-02','1767312000','UTC0'])
        self.assertIn('+0000', (self.cache.parent/'speed-cache.meta').read_text())
        calls=list(self.state()['calls'])
        self.assertEqual(self.run_optimizer().returncode,0)
        self.assertEqual(self.state()['calls'],calls)
        self.clock(1767398400)
        result=self.run_optimizer()
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertGreater(len(self.state()['calls']),len(calls))
        for row in self.cache.read_text().splitlines():self.assertEqual(len(row.split('\t')),6)

    def test_explicit_and_local_hours_are_used(self):
        self.clock(1767312000)
        self.env['TZ']='UTC-7'
        self.set_config(NIGHT_HOUR='03',NIGHT_TZ='LOCAL')
        self.assertEqual(self.run_optimizer().returncode,0)
        self.assertFalse(self.state().get('calls'))
        self.set_config(NIGHT_HOUR='07')
        # A known date prevents the benchmark but confirms date/local-hour handling separately.
        self.last('2026-01-02')
        self.assertEqual(self.run_optimizer().returncode,0)
        self.last('2026-01-01')
        result=self.run_optimizer()
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertTrue(self.state().get('calls'))

    def test_failed_night_keeps_retry_and_does_not_mark_success(self):
        self.clock(1767312000)
        self.set_state(refresh_fail=True)
        result=self.run_optimizer()
        self.assertNotEqual(result.returncode,0)
        self.assertFalse((self.cache.parent/'nightly-last-date').exists())
        self.assertEqual((self.cache.parent/'nightly-retry').read_text().strip(),'1767312000')
        self.assertFalse(any('/router/' in call or '/configs' in call for call in self.state().get('calls', [])))

    def test_night_benchmarks_cached_subscription_and_publishes(self):
        self.clock(1767312000)
        self.set_state(refresh_route='cached')
        result = self.run_optimizer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = self.state()['calls']
        self.assertTrue(any('/healthcheck?' in call for call in calls))
        self.assertTrue(any('bytes=5242880' in call for call in calls))
        self.assertEqual(self.state()['current'], 'b')
        self.assertTrue(self.statefile.with_suffix('.catalog').exists())
        self.assertIn('refresh=cached', (self.cache.parent/'speed-cache.meta').read_text())
        bot = self.bot()
        bot.update(SPEED_CACHE=str(self.cache), SPEED_META=str(self.cache.parent/'speed-cache.meta'))
        self.assertIn('использована сохранённая подписка', bot['speedcache_report_html']('test'))

    def test_speed_priority_config_and_night_report(self):
        for raw in ('"premier:5,xeovo:3"', '', 'invalid'):
            self.set_config(SPEED_PROVIDER_PRIORITY=raw)
            self.assertEqual(self.config()['SPEED_PROVIDER_PRIORITY'], raw)
        bot = self.bot()
        bot.update(MULTI=True, get_members=lambda: {},
                   read_speed_cache=lambda: [
                       {'tag': 'a', 'delay': 1, 'speed': 25, 'class': 'GOOD', 'selected': True}],
                   read_key_values=lambda _: {'version': '3.1.6', 'refresh': 'cached',
                                               'speed_policy': 'PremierVPN:5, Xeovo:3',
                                               'speed_by_provider': 'PremierVPN: 5, Xeovo: 7'})
        report = bot['speedcache_report_html']('test')
        self.assertIn('Квоты Speed: PremierVPN:5, Xeovo:3 · кандидаты: PremierVPN: 5, Xeovo: 7', report)
        self.assertIn('Подписка: cached', report)
        self.assertIn('Рабочих:', report)
        fixture = {
            "finished": "31.12.2026 03:14 МСК", "limit": 0, "priority": {"PremierVPN": 5},
            "invalid_priority": False, "planned": 3, "attempted": 3, "measured": 2,
            "bytes": 6291456, "duration": 872, "reserves": {"Xeovo": 1},
            "providers": {"PremierVPN": {"received": 93, "fresh": 1, "cached": 0, "missing": 0,
                                          "checked": 92, "working": 3,
                                          "speed": {"GOOD": 1, "RESERVE": 0, "SLOW": 1, "UNMEASURED": 1}}},
            "active": {"provider": "PremierVPN", "name": "Denmark <XHTTP>", "speed": 37.75, "delay": 412},
        }
        night = bot["nightly_report_html"](fixture)
        for line in ("3/92 (3%)", "Speed Test — все рабочие", "🟢 1  🟡 0  🔴 1  ⚪ 1",
                     "Denmark &lt;XHTTP&gt;", "запущено — 3 · со скоростью — 2",
                     "6,0 МиБ", "14 мин 32 с"):
            self.assertIn(line, night)
        limited = bot["nightly_report_html"](dict(fixture, limit=16))
        self.assertIn("до 16 кандидатов", limited)
        self.assertIn("Квоты · PremierVPN 5", limited)

    def test_night_selects_working_slow_candidate_when_latency_and_speed_are_missing(self):
        self.clock(1767312000)
        self.set_state(members=['a', 'b'], delays={'a': 0, 'b': 0}, speeds={'b': 0},
                       https_fail=['a'], slow_transfers=['b'])
        result = self.run_optimizer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state()['current'], 'b')
        self.assertEqual(self.cache.read_text().split()[:4], ['nb', '0', '0.0', 'SLOW'])

    def test_nightly_metadata_preserves_start_after_later_failed_candidate(self):
        started = 1767312000
        self.clock(started)
        clock = self.mockdir/'date'
        clock.write_text(clock.read_text().replace(
            'print(epoch if',
            'import json\n'
            'with open(os.environ["VPN_OPTIMIZER_MOCK_STATE"]) as state_file:\n'
            '    elapsed = sum(json.load(state_file).get("counts", {}).values())\n'
            'print(epoch + elapsed if'))
        self.set_state(https_fail=['d'])

        result = self.run_optimizer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        meta = dict(line.split('=', 1) for line in (self.cache.parent/'speed-cache.meta').read_text().splitlines())
        self.assertEqual(int(meta['started_epoch']), started)
        self.assertGreater(int(meta['epoch']), started)
        self.assertTrue(any(line.startswith('nd\t') and '\tquick\t' in line
                            for line in (self.cache.parent/'speed-failures.tsv').read_text().splitlines()))

    def test_catalog_failure_is_reported_without_failing_nightly_optimization(self):
        self.clock(1767312000)
        (self.lib/'catalog-update.py').write_text('raise SystemExit(1)\n')
        marker = self.base/'catalog-report'
        notify = self.base/'nonexistent_bot'
        notify.write_text('#!/bin/sh\nprintf "%s" "$VPN_OPTIMIZER_CATALOG_RETAINED" > "' + str(marker) + '"\n')
        notify.chmod(0o755)

        result = self.run_optimizer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state()['current'], 'b')
        self.assertEqual(marker.read_text(), '1')
        log = (self.opt/'var/log/vpn-watchdog.log').read_text()
        self.assertIn('CATALOG: previous subscription retained', log)

        bot = self.bot()
        reports = []
        with patch.dict(os.environ, {'VPN_OPTIMIZER_CATALOG_RETAINED': marker.read_text()}), \
                patch.dict(bot, {'ALLOWED_USERS': {123},
                                 'speedcache_report_html': lambda title: 'Ночная оптимизация',
                                 'send_message': lambda chat_id, message, **kwargs: reports.append(message)}):
            self.assertTrue(bot['notify_nightly_report']())
        self.assertIn('Ошибка обновления внешней подписки. Прежняя подборка сохранена.', reports[0])

    def test_refresh_requires_authorized_private_chat_and_reports_partial_result(self):
        bot = self.bot()
        replies = []
        bot.update(MULTI=True, send_message=lambda chat, text: replies.append(text),
                   Thread=lambda target, args, daemon: types.SimpleNamespace(start=lambda: target(*args)))
        summary = "one — обновлён, получено профилей: 2\ntwo — ошибка DNS (curl 6)"
        result = subprocess.CompletedProcess([], 1, stdout=summary)
        with patch("subprocess.run", return_value=result) as run:
            message = {"from": {"id": 999}, "chat": {"id": 123, "type": "private"}, "text": "/refresh"}
            bot["process_message"](message)
            message["from"]["id"] = 123
            message["chat"]["type"] = "group"
            bot["process_message"](message)
            run.assert_not_called()
            self.assertEqual(replies, [])
            message["chat"]["type"] = "private"
            bot["process_message"](message)
            self.assertEqual(run.call_args.args, ([bot["OPTIMIZER_SCRIPT"], "--refresh"],))
            self.assertIn(summary, replies[-1])
            run.return_value = subprocess.CompletedProcess([], 2, stdout="")
            bot["process_message"](message)
            self.assertIn("занят", replies[-1])
            run.reset_mock()
            for removed in ("/get" + "subscription", "/set" + "subscription"):
                self.assertNotIn(removed, bot["HELP_TEXT"])
                message["text"] = removed
                bot["process_message"](message)
                self.assertIn("Неизвестная команда", replies[-1])
            run.assert_not_called()

    def test_ruleset_rejects_unknown_structure_without_writes(self):
        bot=self.bot()
        bad=['rules: []\n', 'payload: null\n', 'payload:\n  - IP-CIDR,127.0.0.1/32\n',
             'payload:\n  - DOMAIN-SUFFIX,example.org,no-resolve\n', 'payload:\n  - DOMAIN-SUFFIX,bad\n']
        for raw in bad:
            self.rule_file.write_text(raw)
            with self.assertRaises(ValueError):
                bot['set_domains'](['example.net'])
            self.assertEqual(self.rule_file.read_text(),raw)
            self.assertNotIn('/providers/rules/test', self.state()['calls'])

    def test_ruleset_add_delete_and_changed_snapshot(self):
        bot=self.bot()
        self.rule_file.write_text('payload:\n  - DOMAIN-SUFFIX,example.org\n')
        bot['set_domains'](['example.org','example.net'],expected=['example.org'])
        self.assertEqual(bot['get_domains'](),['example.net','example.org'])
        self.assertIn('  - DOMAIN-SUFFIX,example.net\n',self.rule_file.read_text())
        bot['set_domains']([],expected=['example.net','example.org'])
        self.assertEqual(self.rule_file.read_text(),'payload: []\n')
        with self.assertRaises(ValueError):
            bot['set_domains'](['example.com'],expected=['stale.example'])
        self.set_state(rule_reload_fail=True)
        with self.assertRaises(RuntimeError):
            bot['set_domains'](['example.com'],expected=[])
        self.assertEqual(self.rule_file.read_text(),'payload: []\n')

    def test_telegram_auth_and_dynamic_help(self):
        self.set_config(NIGHT_HOUR='07',NIGHT_TZ='LOCAL')
        bot=self.bot();sent=[]
        bot['send_message']=lambda *args,**kwargs:sent.append(args)
        for sender,kind in ((999,'private'),(123,'group')):
            bot['process_message']({'from':{'id':sender},'chat':{'id':123,'type':kind},'text':'/help'})
        self.assertEqual(sent,[])
        bot['process_message']({'from':{'id':123},'chat':{'id':123,'type':'private'},'text':'/help'})
        self.assertIn('07:00 (LOCAL)',sent[-1][1])

    def test_nightly_report_retries_transient_telegram_failure(self):
        bot=self.bot();attempts=[];delays=[]
        bot['speedcache_report_html']=lambda title:'Synthetic report'
        def sender(chat_id,report,parse_mode=None):
            attempts.append((chat_id,parse_mode))
            if chat_id==123 and len([x for x in attempts if x[0]==123])<3:
                raise RuntimeError('temporary network failure')
        bot['send_message']=sender
        with patch.object(bot['time'],'sleep',side_effect=lambda seconds:delays.append(seconds)):
            self.assertTrue(bot['notify_nightly_report']())
        self.assertEqual([x[0] for x in attempts],[123,123,123,456])
        self.assertTrue(all(mode=='HTML' for _,mode in attempts))
        self.assertEqual(delays,[5,5])

    def test_nightly_report_stops_after_three_failures_without_leaking_data(self):
        bot=self.bot();calls=[];delays=[]
        bot['speedcache_report_html']=lambda title:'Synthetic report'
        def sender(chat_id,*args,**kwargs):
            calls.append(chat_id)
            raise RuntimeError('SECRET_NETWORK_RESPONSE')
        bot['send_message']=sender
        output=io.StringIO()
        with patch.object(bot['time'],'sleep',side_effect=lambda seconds:delays.append(seconds)),contextlib.redirect_stdout(output):
            self.assertFalse(bot['notify_nightly_report']())
        self.assertEqual(calls,[123,123,123,456,456,456])
        self.assertEqual(delays,[5,5,5,5])
        self.assertEqual(output.getvalue().count('NOTIFY ERROR'),2)
        self.assertNotIn('SECRET_NETWORK_RESPONSE',output.getvalue())

    def test_api_and_notification_errors_hide_response_url_and_user_id(self):
        bot=self.bot();secret='PRIVATE_RESPONSE_SENTINEL'
        with self.assertRaises(RuntimeError) as caught:
            bot['MIHOMO'].request('/unused')
        self.assertNotIn('PRIVATE_API_SENTINEL',str(caught.exception))
        self.assertNotIn(bot['CONFIG']['MIHOMO_URL'],str(caught.exception))
        bot['send_message']=lambda *a,**kw:(_ for _ in ()).throw(RuntimeError(secret))
        output=io.StringIO()
        with contextlib.redirect_stdout(output):bot['notify_allowed_users']('test')
        self.assertNotIn(secret,output.getvalue())
        self.assertNotIn('chat_id',output.getvalue())
        self.assertNotIn('123',output.getvalue())

    def test_mktemp_failure_releases_lock_without_network(self):
        path=self.mockdir/'mktemp';path.write_text('#!/bin/sh\nexit 1\n');path.chmod(0o755)
        for name in ('vpn-watchdog.sh','vpn-optimize.sh','vpn-delay-scan.sh'):
            result=subprocess.run([str(self.opt/'bin'/name),'--force'],env=self.env,capture_output=True,text=True)
            self.assertNotEqual(result.returncode,0)
        self.assertFalse(list(self.vartmp.iterdir()))
        self.assertFalse(self.state().get('calls'))

    def test_preflight_selector_validation(self):
        namespace=runpy.run_path(str(baseline.SOURCES/'tools/preflight.py'),run_name='preflight_test')
        validate=namespace['check_selectors']
        name='🇳🇱 узел / ? # %'
        group={'type':'Selector','now':name,'all':[name]}
        api=types.SimpleNamespace(provider=lambda: {name:'Vless'}, selector=lambda **kw: group)
        validate(api)
        for changes in ({'all':['wrong']},{'now':'missing'},{'all':[]}):
            api.selector=lambda **kw: dict(group,**changes)
            with self.assertRaises(ValueError):
                validate(api)

    def test_mihomo_special_name_delay_selection_and_exclusion(self):
        bot=self.bot()
        api=bot['MIHOMO']
        name='🇳🇱 узел / ? # %'
        self.set_state(members=['a',name])
        identifier=bot['server_id'](name)
        self.assertEqual(len(identifier.split()),1)
        self.assertEqual(api.delay(identifier),100)
        api.select(identifier,test=True)
        self.assertEqual(api.current(test=True),identifier)
        self.assertEqual(api.current(),'na')
        bot['update_excluded']('exclude',[identifier])
        self.assertEqual(api.members(),[('na','Vless')])
        bot['update_excluded']('restore',[identifier])
        self.assertIn((identifier,'Vless'),api.members())


if __name__=='__main__':
    unittest.main()

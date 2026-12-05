#!/usr/bin/env python3
"""Isolated integration tests: mocks local Mihomo API and HTTPS, never connects to a router."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

SOURCES = Path(__file__).resolve().parents[1]

MOCK_CURL = r'''#!/usr/bin/env python3
import fcntl, json, os, pathlib, sys
p=pathlib.Path(os.environ['VPN_OPTIMIZER_MOCK_STATE'])
lock=open(str(p)+'.lock','w')
fcntl.flock(lock, fcntl.LOCK_EX)
s=json.loads(p.read_text())
a=sys.argv[1:]
def arg(flag, default=''):
    try:return a[a.index(flag)+1]
    except (ValueError,IndexError):return default
out=arg('-o')
url=next((x for x in reversed(a) if x.startswith('http://') or x.startswith('https://')), '')
s.setdefault('calls',[]).append(url)
code='200'; body=''; result=None
selector = 'test_current' if arg('-x').endswith(':11001') else 'current'
current = s.get(selector, s.get('current', 'a'))
if 'discord.com/api/v10/gateway' in url:
    if current in s.get('https_fail',[]) or (selector == 'current' and current in s.get('work_https_fail',[])):code='503'
    else:body='{"url":"wss://gateway.discord.gg"}'
elif 'bytes=65536' in url:
    result='200 65536'
    if current in s.get('slow_transfers', []):
        result='200 123'
        exit_code=28
elif 'bytes=5242880' in url:
    speed=float(s.get('speeds',{}).get(current,10))
    result=f'200 5242880 {speed*1000000/8:.1f}'
else:
    code='404'
if out and out != '/dev/null':
    pathlib.Path(out).parent.mkdir(parents=True,exist_ok=True)
    pathlib.Path(out).write_text(body)
s.setdefault('counts',{})[url]=s.setdefault('counts',{}).get(url,0)+1
p.write_text(json.dumps(s))
if result is not None: print(result,end='')
elif arg('-w') == '%{http_code}': print(code,end='')
elif arg('-w'): print('200 65536',end='')
elif not out:print(body,end='')
sys.exit(locals().get('exit_code', 0))
'''

MOCK_MIHOMO = r'''import fcntl
import io
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import unquote, urlsplit

STATE = Path(__STATE__)

class Opener:
    def open(self, request, timeout):
        assert request.get_header('Authorization') == 'Bearer synthetic_mihomo_secret'
        url = urlsplit(request.full_url)
        path = url.path
        method = request.get_method()
        with STATE.with_suffix('.json.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            state = json.loads(STATE.read_text())
            nodes = state['members']
            code = 200
            data = None
            state.setdefault('calls', []).append(path + ('?' + url.query if url.query else ''))
            if path == '/providers/proxies/testing':
                if method == 'GET':
                    data = {'proxies': [{'name': name, 'type': state.get('types', {}).get(name, 'Vless')} for name in nodes]}
                elif state.get('refresh_fail'):
                    code = 503
                else:
                    code = 204
                    if 'refresh_select' in state:
                        state['current'] = state['refresh_select']
            elif path.startswith('/providers/proxies/testing/') and path.endswith('/healthcheck'):
                name = unquote(path.split('/')[4])
                code = 200 if name in nodes else 404
                data = {'delay': state.get('delays', {}).get(name, 100)}
            elif path in ('/proxies/sub-test', '/proxies/test-only'):
                key = 'current' if path.endswith('sub-test') else 'test_current'
                if method == 'GET':
                    data = {'type': 'Selector', 'now': state.get(key, 'a'), 'all': nodes}
                else:
                    target = json.loads(request.data)['name']
                    state.setdefault('selections', []).append([key, target])
                    if key == 'current' and target in state.get('select_fail', []):
                        code = 500
                        if target in state.get('select_apply_fail', []):
                            state[key] = target
                    elif key == 'test_current' and state.get('test_select_fail'):
                        code = 503
                    else:
                        state[key] = target
                        code = 204
            elif path == '/providers/rules':
                data = {'providers': {'test': {'behavior': 'Classical', 'vehicleType': 'File'}}}
            elif path == '/providers/rules/test':
                code = 503 if state.get('rule_reload_fail') else 204
            else:
                code = 404
            STATE.write_text(json.dumps(state))
        if code >= 400:
            raise HTTPError(request.full_url, code, 'PRIVATE_API_SENTINEL', {}, None)
        return io.BytesIO(b'' if data is None else json.dumps(data).encode())
'''


class Fixture:
    # Router root ownership is mapped only inside the disposable test copy.
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='vpn-v25-fixture-')
        self.base=Path(self.tmp.name)
        self.opt=self.base/'opt'; self.vartmp=self.base/'temp'
        (self.opt/'etc').mkdir(parents=True)
        (self.opt/'bin').mkdir(parents=True)
        (self.opt/'var'/'lib'/'vpn-optimizer').mkdir(parents=True)
        (self.opt/'var'/'run').mkdir(parents=True)
        self.vartmp.mkdir()
        self.lib=self.base/'lib'; self.lib.mkdir()
        helper=(SOURCES/'lib/vpn-optimizer/common.py').read_text()
        helper=helper.replace('info.st_uid != 0', 'info.st_uid != os.geteuid()')
        self.original_sys_path=list(sys.path)
        self.original_common=sys.modules.pop('common', None)
        self.original_mihomo=sys.modules.pop('mihomo', None)
        self.conf=self.opt/'etc'/'vpn-optimizer.conf'
        self.rule_file=self.opt/'etc'/'mihomo'/'rules'/'test.yaml'
        self.rule_file.parent.mkdir(parents=True)
        self.rule_file.write_text('payload: []\n')
        helper=helper.replace('/opt/etc/vpn-optimizer.conf',str(self.conf))
        helper=helper.replace('r"/opt/etc/mihomo/rules/', 'r"'+re.escape(str(self.rule_file.parent))+'/')
        (self.lib/'common.py').write_text(helper)
        self.conf.write_text('PROVIDER=testing\nSELECTOR=sub-test\nTEST_SELECTOR=test-only\n'
                             f'RULESET_TAG=test\nRULESET_PATH={self.rule_file}\n'
                             'MIHOMO_URL=http://127.0.0.1:9099\nMIHOMO_SECRET=synthetic_mihomo_secret\n'
                             'PROXY_URL=http://127.0.0.1:11000\nTEST_PROXY_URL=http://127.0.0.1:11001\n'
                             'TG_BOT_TOKEN=123:synthetic_test_token\nTG_ALLOWED_IDS=123,456\n')
        self.conf.chmod(0o600)
        self.mockdir=self.base/'mockbin'; self.mockdir.mkdir()
        curl=self.mockdir/'curl'; curl.write_text(MOCK_CURL); curl.chmod(0o755)
        sleep=self.mockdir/'sleep'; sleep.write_text('#!/bin/sh\nexit 0\n'); sleep.chmod(0o755)
        self.env=os.environ.copy()
        self.env['PYTHONDONTWRITEBYTECODE']='1'
        self.statefile=self.base/'state.json'; self.env['VPN_OPTIMIZER_MOCK_STATE']=str(self.statefile)
        (self.lib/'mock_mihomo.py').write_text(MOCK_MIHOMO.replace('__STATE__',repr(str(self.statefile))))
        source=(SOURCES/'lib/vpn-optimizer/mihomo.py').read_text()
        source=source.replace('from common import load_config','from common import load_config\nfrom mock_mihomo import Opener')
        source=source.replace('build_opener(ProxyHandler({}), NoRedirect())','Opener()')
        source=source.replace('/opt/var/lib/vpn-optimizer',str(self.opt/'var/lib/vpn-optimizer'))
        (self.lib/'mihomo.py').write_text(source)
        (self.lib/'subscription.py').write_text('''import os, json, sys
from pathlib import Path
from common import load_config
from mihomo import Mihomo
state = json.loads(Path(os.environ['VPN_OPTIMIZER_MOCK_STATE']).read_text())
if state.get('refresh_fail'):
    sys.exit(3)
route = state.get('refresh_route', 'vpn')
if route != 'cached':
    Mihomo(load_config()).reload_provider()
print(route)
''')
        (self.lib/'catalog-update.py').write_text('''import os
from pathlib import Path
Path(os.environ['VPN_OPTIMIZER_MOCK_STATE']).with_suffix('.catalog').touch()
''')
        sys.modules.pop('mock_mihomo', None)
        self.env['PATH']=str(self.mockdir)+':'+os.environ['PATH']
        self.set_state(current='a', members=['a','b','c','d'], speeds={'a':4,'b':32,'c':12,'d':3}, https_fail=[])
        for name in ('vpn-watchdog.sh','vpn-optimize.sh','vpn-delay-scan.sh'):
            text=(SOURCES/'bin'/name).read_text()
            # Replace /tmp markers before inserting any temp path with that prefix.
            text=text.replace('/tmp/vpn-',str(self.vartmp/'vpn-'))
            text=text.replace('/opt/etc/vpn-optimizer.conf', str(self.conf))
            text=text.replace('/opt/etc/telegram-vpn-bot/bot.py', str(self.base/'nonexistent_bot'))
            text=text.replace('/opt/bin/vpn-delay-scan.sh', str(self.opt/'bin'/'vpn-delay-scan.sh'))
            text=text.replace('/opt/var/',str(self.opt/'var')+'/')
            text=text.replace('/opt/bin/python3',sys.executable).replace('/opt/lib/vpn-optimizer',str(self.lib))
            p=self.opt/'bin'/name; p.write_text(text); p.chmod(0o755)
        self.cache=self.opt/'var'/'lib'/'vpn-optimizer'/'speed-cache.tsv'
        self.fresh_cache()
        (self.opt/'var'/'run'/'vpn-delay.cache').write_text('na 100 1\nnb 50 1\nnc 30 1\nnd 10 1\n')
    def tearDown(self):
        sys.path[:]=self.original_sys_path
        sys.modules.pop('common', None)
        if self.original_common is not None:
            sys.modules['common']=self.original_common
        sys.modules.pop('mihomo', None)
        sys.modules.pop('mock_mihomo', None)
        if self.original_mihomo is not None:
            sys.modules['mihomo']=self.original_mihomo
        self.tmp.cleanup()
    def bot_code(self):
        return (SOURCES/'etc/telegram-vpn-bot/bot.py').read_text().replace(
            '/opt/etc/vpn-optimizer.conf',str(self.conf)).replace('/opt/lib/vpn-optimizer',str(self.lib))
    def set_state(self, **kwargs):
        value = json.loads(self.statefile.read_text()) if self.statefile.exists() else {}
        value.update(kwargs)
        self.statefile.write_text(json.dumps(value))
    def state(self): return json.loads(self.statefile.read_text())
    def fresh_cache(self, stale_b=False):
        ts=int(time.time()); old=ts-200000 if stale_b else ts
        self.cache.write_text(f'na\t100\t40.0\tGOOD\t{ts}\t1\n'
                              f'nb\t50\t32.0\tGOOD\t{old}\t0\n'
                              f'nc\t30\t12.0\tRESERVE\t{ts}\t0\n'
                              f'nd\t10\t3.0\tSLOW\t{ts}\t0\n')
    def run_wd(self, mode, timeout=40):
        return subprocess.run([str(self.opt/'bin'/'vpn-watchdog.sh'),mode],
              capture_output=True,text=True,env=self.env,timeout=timeout)
    def assert_no_speed(self):
        self.assertFalse(any('bytes=5242880' in x for x in self.state().get('calls',[])))
        self.assertFalse(any('bytes=65536' in x for x in self.state().get('calls',[])))
        self.assertFalse(any('/healthcheck?' in x for x in self.state().get('calls',[])))

class V25Tests(Fixture, unittest.TestCase):
    def test_switch_success_good_delay_and_cache(self):
        before=(self.opt/'var'/'run'/'vpn-delay.cache').read_bytes()
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,0,result.stderr+result.stdout)
        self.assertIn('SWITCH_CACHED_OK|na|nb|32.0|GOOD',result.stdout)
        self.assertEqual(self.state()['current'],'b')
        rows=self.cache.read_text().splitlines()
        self.assertEqual(len(rows),3)
        self.assertFalse(any(r.startswith('na\t') for r in rows))
        self.assertTrue(any(r.startswith('nb\t') and r.endswith('\t1') for r in rows))
        self.assertEqual((self.opt/'var'/'run'/'vpn-delay.cache').read_bytes(),before)
        self.assert_no_speed()

    def test_fallback_second_alternative(self):
        self.set_state(https_fail=['b'])
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,0,result.stderr+result.stdout)
        self.assertIn('|na|nc|12.0|RESERVE',result.stdout)
        self.assertEqual(self.state()['current'],'c')
        self.assert_no_speed()

    def test_switch_no_candidates_cache_unchanged(self):
        self.set_state(members=['a'])
        before=self.cache.read_bytes()
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,2)
        self.assertEqual(self.state()['current'],'a')
        self.assertEqual(self.cache.read_bytes(),before)
        self.assert_no_speed()

    def test_rollback_if_all_https_fail(self):
        self.set_state(https_fail=['b','c','d'])
        before=self.cache.read_bytes()
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,2, result.stderr+result.stdout)
        self.assertIn('no-working-alternative',result.stdout)
        self.assertEqual(self.state()['current'],'a')
        self.assertEqual(self.cache.read_bytes(),before)
        self.assert_no_speed()

    def test_rollback_failure_reports_alert(self):
        self.set_state(work_https_fail=['b','c','d'],select_fail=['a'])
        before=self.cache.read_bytes()
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,3, result.stdout+result.stderr)
        self.assertIn('rollback-failed',result.stdout)
        self.assertEqual(self.cache.read_bytes(),before)

    def test_switch_api_error_applied_then_rollback(self):
        self.set_state(select_fail=['b','c','d'], select_apply_fail=['b'], work_https_fail=['b'])
        before=self.cache.read_bytes()
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,2,result.stdout+result.stderr)
        self.assertEqual(self.state()['current'],'a')
        self.assertEqual(self.cache.read_bytes(),before)
        self.assert_no_speed()

    def test_expired_entries_not_used(self):
        self.fresh_cache(stale_b=True)
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('|na|nc|',result.stdout)
        self.assert_no_speed()

    def test_whole_cache_expired(self):
        old=int(time.time())-200000
        self.cache.write_text(f'na\t100\t40\tGOOD\t{old}\t1\nnb\t40\t20\tGOOD\t{old}\t0\n')
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,2)
        self.assertIn('missing-or-expired-cache',result.stdout)
        self.assertEqual(self.state()['current'],'a')
        self.assert_no_speed()

    def test_excluded_server_ignored(self):
        (self.cache.parent/'excluded.json').write_text(json.dumps(['b']))
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('|na|nc|',result.stdout)
        self.assert_no_speed()

    def test_trojan_not_selected(self):
        self.set_state(types={'b':'Trojan'})
        result=self.run_wd('--switch-cached')
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertIn('|na|nc|',result.stdout)
        self.assert_no_speed()

    def test_two_low_speeds_keep_working_server(self):
        monitor=self.opt/'var'/'run'/'vpn-speed-monitor.last'
        monitor.write_text(f'na {int(time.time())-3700}\n')
        result=self.run_wd('normal',timeout=60)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assertEqual(self.state()['current'], 'a')
        self.assertFalse(self.state().get('selections'))
        events = self.state()['calls']
        self.assertEqual(sum('bytes=5242880' in call for call in events), 2)
        log = (self.opt/'var'/'log'/'vpn-watchdog.log').read_text()
        self.assertIn('SPEED-MONITOR ALERT', log)

    def test_health_failure_can_switch_to_slow_candidate_without_speed_sample(self):
        self.set_state(members=['a', 'b'], https_fail=['a'], speeds={'b': 0},
                       slow_transfers=['b'])
        result = self.run_wd('normal')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.state()['current'], 'b')

    def test_normal_check_skips_periodic_deep(self):
        result=self.run_wd('normal')
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
        self.assert_no_speed()
        self.assertTrue(any('discord.com' in x for x in self.state()['calls']))

    def test_recheck_keeps_working_group_until_candidate_passes(self):
        self.set_state(test_select_fail=True, test_current='unavailable')
        before=self.cache.read_bytes()
        result=subprocess.run([str(self.opt/'bin'/'vpn-optimize.sh'),'--recheck'],
             capture_output=True,text=True,env=self.env,timeout=30)
        self.assertEqual(result.returncode,1,result.stdout+result.stderr)
        self.assertEqual(self.state()['current'],'a')
        self.assertEqual(self.cache.read_bytes(),before)
        self.assertTrue(self.state()['selections'])
        self.assertTrue(all(key == 'test_current' for key, _ in self.state()['selections']))

    def test_telegram_switch_success_and_failure_messages(self):
        code=self.bot_code()
        code=code.replace('if __name__ == "__main__":\n    cli_main(sys.argv)','')
        mod=self.base/'bot-test.py'; mod.write_text(code)
        import runpy
        ns=runpy.run_path(str(mod))
        handler=ns['handle_switch_cached']
        sent=[]
        handler.__globals__['send_message']=lambda chat, message, **kwargs: sent.append(message)
        handler.__globals__['describe_tag']=lambda tag: tag
        handler.__globals__['run_switch_cached']=lambda: (0,'SWITCH_CACHED_OK|na|nb|32.0|GOOD')
        handler(123)
        self.assertIn('Предыдущий сервер удалён', sent[-1])
        handler.__globals__['run_switch_cached']=lambda: (3,'SWITCH_CACHED_ERROR|rollback-failed')
        handler(123)
        self.assertIn('ручная проверка', sent[-1])

    def test_bot_config_rejects_weak_permissions(self):
        code=self.bot_code()
        code=code.replace('/opt/etc/telegram-vpn-bot',str(self.base/'telegram'))
        p=self.base/'bot-test.py';p.write_text(code)
        self.conf.chmod(0o644)
        proc=subprocess.run([sys.executable,str(p)],capture_output=True,text=True,timeout=10)
        self.assertNotEqual(proc.returncode,0)
        self.assertIn('chmod 600',proc.stderr)
        self.assertNotIn('123:synthetic_test_token',proc.stderr)

    def test_bot_config_parsed_without_legacy_files(self):
        code=self.bot_code()
        code=code.replace('/opt/etc/telegram-vpn-bot',str(self.base/'telegram'))
        code=code.replace('if __name__ == "__main__":\n    cli_main(sys.argv)', '')
        p=self.base/'bot-test.py';p.write_text(code)
        proc=subprocess.run([sys.executable,'-c',
            'import runpy,sys; a=runpy.run_path(sys.argv[1]); print(sorted(a["ALLOWED_USERS"]),a["CONFIG"]["RULESET_TAG"],a["TOKEN"]=="123:synthetic_test_token")',
            str(p)],capture_output=True,text=True,timeout=10)
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertIn('[123, 456] test True',proc.stdout)

class StaticTests(unittest.TestCase):
    def test_no_router_values_in_sources(self):
        for name in ('vpn-optimize.sh','vpn-watchdog.sh','vpn-delay-scan.sh'):
            text=(SOURCES/'bin'/name).read_text()
            self.assertNotRegex(text,r'(?m)^SUB_ID=|^SELECTOR=|^AWGM=http|^CLASH=http|^PROXY=http')
        text=(SOURCES/'etc/telegram-vpn-bot/bot.py').read_text()
        self.assertNotIn('TOKEN_FILE',text)
        self.assertNotIn('USERS_FILE',text)
        self.assertNotRegex(text,r'(?m)^SUB_ID = "[0-9]|^RULESET_TAG = "custom-')
    def test_syntax(self):
        shell = ['busybox','sh'] if shutil.which('busybox') else ['/bin/sh']
        paths=list((SOURCES/'bin').glob('*.sh'))+list((SOURCES/'etc/init.d').iterdir())
        for path in paths:
            proc=subprocess.run(shell+['-n',str(path)],capture_output=True,text=True)
            self.assertEqual(proc.returncode,0,proc.stderr)
        for path in SOURCES.rglob('*.py'):
            compile(path.read_text(),str(path),'exec')

if __name__ == '__main__':
    unittest.main(verbosity=2)

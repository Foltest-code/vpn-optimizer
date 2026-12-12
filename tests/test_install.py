import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch
import runpy
import shutil
import io
import contextlib
import types

import test_v25 as baseline


class InstallTests(baseline.Fixture, unittest.TestCase):
    def test_optimizer_exports_entware_path_for_cron(self):
        script=(baseline.SOURCES/'bin/vpn-optimize.sh').read_text()
        line='export PATH="${PATH:+$PATH:}/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin"'
        self.assertEqual(script.splitlines()[1],line)
        probe='\n'.join(script.splitlines()[:2])+'\nprintf "%s\\n" "$PATH"\n'
        result=subprocess.run(['/bin/sh','-c',probe],env={'PATH':'/usr/bin:/bin'},
                              capture_output=True,text=True,check=True)
        self.assertEqual(result.stdout.strip(),
                         '/usr/bin:/bin:/opt/bin:/opt/sbin:/usr/sbin:/usr/bin:/sbin:/bin')

    def run_installer(self):
        source = self.base/'source'
        if not source.exists():
            for directory in ('bin','etc','lib','tools'):
                shutil.copytree(baseline.SOURCES/directory,source/directory)
        installer = source/'tools'/'install.sh'
        code = (baseline.SOURCES/'tools'/'install.sh').read_text()
        code = code.replace('/opt/',str(self.opt)+'/').replace('test "$(id -u)" = 0','true')
        installer.write_text(code)
        return subprocess.run(['/bin/sh',str(installer)],capture_output=True,text=True,check=True)

    def test_installer_repeats_preserving_config_and_state(self):
        original_config=self.conf.read_bytes();original_cache=self.cache.read_bytes()
        self.run_installer()
        self.run_installer()
        self.assertEqual(self.conf.read_bytes(),original_config)
        self.assertEqual(self.cache.read_bytes(),original_cache)
        for service in ('S99vpn-watchdog','S99telegram-vpn-bot'):
            self.assertEqual((self.opt/'etc/init.d'/service).stat().st_mode & 0o777,0o755)
        for module in ('common.py','mihomo.py','preflight.py','versions.py'):
            self.assertTrue((self.opt/'lib/vpn-optimizer'/module).is_file())
        self.assertTrue((self.opt/'lib/vpn-optimizer/subscription.py').is_file())
        for name in ('INSTALL_RU.md','INSTALL_EN.md'):
            doc=(baseline.SOURCES/name).read_text()
            self.assertEqual(doc.count('*/10 * * * * /opt/bin/vpn-optimize.sh # vpn-optimizer'),1)

    def test_initial_config_creation_does_not_overwrite(self):
        before=self.conf.read_bytes()
        self.run_installer()
        self.assertEqual(self.conf.read_bytes(),before)
        self.conf.unlink()
        (self.opt/'etc/init.d/S99telegram-vpn-bot').unlink()
        self.run_installer()
        self.assertEqual(self.conf.stat().st_mode & 0o777,0o600)
        self.assertIn('REPLACE_',self.conf.read_text())
        self.assertFalse((self.opt/'etc/init.d/S99telegram-vpn-bot').exists())
        self.assertEqual((self.opt/'etc/telegram-vpn-bot/bot.py').stat().st_mode & 0o777,0o644)

    def test_preflight_missing_components_and_malformed_api_are_safe(self):
        namespace=runpy.run_path(str(baseline.SOURCES/'tools/preflight.py'),run_name='preflight_test')
        config=dict(line.split('=',1) for line in self.conf.read_text().splitlines())
        config.update(NIGHT_HOUR='03',NIGHT_TZ='UTC0')
        def api_error():
            raise RuntimeError('PRIVATE_API_SENTINEL')
        scope=namespace['main'].__globals__
        scope['load_config']=lambda path: config
        scope['Mihomo']=lambda cfg: types.SimpleNamespace(provider=api_error,check_rule_provider=api_error)
        fake_result=subprocess.CompletedProcess([],1,stdout=b'',stderr=b'PRIVATE_TRANSPORT_SENTINEL')
        output=io.StringIO()
        with patch('shutil.which',return_value=None), patch('subprocess.run',return_value=fake_result), contextlib.redirect_stdout(output):
            result=namespace['main'](['--config',str(self.conf)])
        self.assertEqual(result,1)
        self.assertIn('ERROR:',output.getvalue())
        self.assertIn('WARNING:',output.getvalue())
        self.assertNotIn('PRIVATE_',output.getvalue())
        self.assertFalse(self.state().get('calls'))

    def test_init_start_repeat_check_stop_with_dummy_services(self):
        for name in ('S99vpn-watchdog','S99telegram-vpn-bot'):
            init=(baseline.SOURCES/'etc/init.d'/name).read_text().replace('/opt/',str(self.opt)+'/')
            init=init.replace(str(self.opt)+'/bin/python3',os.sys.executable)
            if not Path('/proc/self/cmdline').is_file():
                start=init.index('    [ -r "/proc/') if name == 'S99vpn-watchdog' else -1
                if start != -1:
                    end=init.index('        grep -Fq', start)
                    init=init[:start]+'    ps -p "$PID" -o command= |\n'+init[end:]
                else:
                    init=init.replace("grep -aq 'telegram-vpn-bot/bot.py' \"/proc/$PID/cmdline\"",
                                      "ps -p \"$PID\" -o command= | grep -aq 'telegram-vpn-bot/bot.py'")

            executable=self.base/name;executable.write_text(init);executable.chmod(0o755)
            bot=self.opt/'etc/telegram-vpn-bot/bot.py';bot.parent.mkdir(exist_ok=True)
            bot.write_text('import time\nwhile True: time.sleep(1)\n')
            loop=self.opt/'bin/vpn-watchdog-loop.sh'
            loop.write_text('#!/bin/sh\nwhile true; do sleep 1; done\n');loop.chmod(0o755)
            env=os.environ.copy()
            def invoke(action):
                return subprocess.run([str(executable),action],env=env,capture_output=True,text=True,timeout=10)
            try:
                self.assertEqual(invoke('start').returncode,0)
                self.assertEqual(invoke('check').returncode,0)
                again=invoke('start')
                self.assertEqual(again.returncode,0)
                self.assertIn('already running',again.stdout)
            finally:
                invoke('stop')
            self.assertNotEqual(invoke('check').returncode,0)

    def test_preflight_success_is_read_only_and_checks_timezone(self):
        namespace=runpy.run_path(str(baseline.SOURCES/'tools/preflight.py'),run_name='preflight_test')
        namespace=namespace['main'].__globals__
        config=dict(line.split('=',1) for line in self.conf.read_text().splitlines())
        config.update(NIGHT_HOUR='03',NIGHT_TZ='MSK-3')
        namespace['load_config']=lambda path:config
        calls=[]
        def provider():
            calls.append('GET proxy provider')
            return {'a':'Vless','b':'Shadowsocks'}
        def selector(test=False):
            calls.append('GET test selector' if test else 'GET work selector')
            return {'now':'b' if test else 'a','all':['a','b']}
        def rules():
            calls.append('GET rule provider')
        namespace['Mihomo']=lambda cfg: types.SimpleNamespace(provider=provider,selector=selector,check_rule_provider=rules)
        offset='+0300'
        def command(args,**kwargs):
            if args[0]=='date':return subprocess.CompletedProcess(args,0,stdout='2026-01-02 03 '+offset+'\n')
            if args[0]=='curl':return subprocess.CompletedProcess(args,0,stdout=b'gateway.discord.gg')
            if args[0]=='pidof':return subprocess.CompletedProcess(args,0)
            if args[0]=='/opt/sbin/yq':
                return subprocess.CompletedProcess(args,0,stdout=b'{"type":"file","path":"./providers/testing.yaml","url":"https://example.invalid/clash"}')
            raise AssertionError('Unexpected process')
        with patch('shutil.which',return_value='/mock/tool'), \
                patch('os.geteuid',return_value=0), patch.object(Path,'is_file',return_value=True), \
                patch.object(Path,'is_dir',return_value=True), patch.object(Path,'read_text',return_value=''), \
                patch.object(Path,'stat',return_value=types.SimpleNamespace(st_uid=0,st_mode=0o40755)), \
                patch('subprocess.run',side_effect=command):
            output=io.StringIO()
            with contextlib.redirect_stdout(output):result=namespace['main']([])
            self.assertEqual(result,0,output.getvalue())
            self.assertNotIn('ERROR:',output.getvalue())
            offset='+0000'
            with contextlib.redirect_stdout(io.StringIO()):result=namespace['main']([])
            self.assertEqual(result,1)
        self.assertEqual(calls[:4],['GET proxy provider','GET work selector','GET test selector','GET rule provider'])


if __name__=='__main__':unittest.main()

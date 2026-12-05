import base64
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, call, patch
from urllib.parse import parse_qs, unquote, urlsplit

import test_v25 as baseline


REALITY_NODE = {
    'name': '🇳🇱 Тест', 'type': 'vless', 'server': '2001:db8::1', 'port': 443, 'udp': True,
    'uuid': '7db50000-0000-4000-8000-000000000001', 'servername': 'reality.example.invalid',
    'client-fingerprint': 'firefox', 'tls': True, 'flow': 'xtls-rprx-vision',
    'reality-opts': {'public-key': 'A' * 43, 'support-x25519mlkem768': True},
}


def load_module(filename):
    path = baseline.SOURCES / 'lib/vpn-optimizer' / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SubscriptionTests(baseline.Fixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        sys.path.insert(0, str(self.lib))
        self.module = load_module('subscription.py')
        self.module.CONFIG = self.base / 'mihomo.yaml'
        self.module.CONFIG.write_bytes(b'original configuration')
        self.provider_file = self.base / 'testing.yaml'
        self.provider_file.write_bytes(b'original provider')
        self.api = Mock()
        self.api.provider.return_value = {'a': 'Shadowsocks'}
        self.api.selector.return_value = {'all': ['a'], 'now': 'a'}
        self.api.current.return_value = 'na'
        self.old_url = 'https://example.invalid/clash?token=old'
        self.new_url = 'https://example.invalid/clash?token=new'
        self.config = {'PROVIDER': 'xeovo', 'PROXY_URL': 'http://127.0.0.1:11000'}
        self.layout = patch.object(self.module, 'provider_config', return_value=('provider', self.old_url, self.provider_file))
        self.layout.start()
        self.addCleanup(self.layout.stop)

    def test_routes_are_tried_in_order_then_saved_provider_used(self):
        with patch.object(self.module, 'download', side_effect=[ValueError(), (b'new provider', {'a'})]) as download:
            self.assertEqual(self.module.refresh(self.config, self.api), 'direct')
            self.assertEqual(download.call_args_list, [
                call(self.old_url, self.config['PROXY_URL'], xeovo=True),
                call(self.old_url, None, xeovo=True),
            ])
        self.assertEqual(self.provider_file.read_bytes(), b'new provider')
        self.api.reload_provider.reset_mock()
        with patch.object(self.module, 'download', side_effect=ValueError), \
                patch.object(self.module, 'read_nodes', return_value=([], {'a'})):
            self.assertEqual(self.module.refresh(self.config, self.api), 'cached')
        self.api.reload_provider.assert_not_called()
        self.assertEqual(self.provider_file.read_bytes(), b'new provider')

    def test_xeovo_download_only_fills_missing_reality_option_before_validation(self):
        key = 'support-x25519mlkem768'
        nodes = [
            {'name': 'a', 'type': 'vless', 'reality-opts': {'public-key': 'test', 'short-id': ''}},
            {'name': 'b', 'type': 'vless', 'reality-opts': {'public-key': 'test', key: False}},
            {'name': 'c', 'type': 'vless', 'reality-opts': {'public-key': 'test', key: True}},
            {'name': 'd', 'type': 'vless', 'tls': True},
            {'name': 'e', 'type': 'ss', 'reality-opts': {'public-key': 'test'}},
        ]
        expected = [{**nodes[0], 'reality-opts': {**nodes[0]['reality-opts'], key: True}}, *nodes[1:]]

        for route, xeovo in ((self.config['PROXY_URL'], True), (None, True), (None, False)):
            with self.subTest(route=route, xeovo=xeovo):
                def run(command, data=None, timeout=15):
                    if command[0] == '/opt/bin/curl':
                        Path(command[command.index('--output') + 1]).write_bytes(b'synthetic Clash response')
                        return b'200'
                    if command[0] == self.module.YQ:
                        return json.dumps(nodes).encode()
                    self.assertEqual(command[0], self.module.MIHOMO)
                    self.assertEqual(json.loads(Path(command[-1]).read_bytes())['proxies'],
                                     expected if xeovo else nodes)
                    return b''

                with patch.object(self.module, 'run', side_effect=run):
                    payload, names = self.module.download(self.old_url, route, xeovo=xeovo)
                self.assertEqual(json.loads(payload)['proxies'], expected if xeovo else nodes)
                self.assertEqual(names, {node['name'] for node in nodes})

    def test_saved_xeovo_provider_migrates_once_and_rolls_back_when_reload_fails(self):
        key = 'support-x25519mlkem768'
        original = json.dumps({'proxies': [
            {'name': 'a', 'type': 'vless', 'reality-opts': {'public-key': 'test'}},
        ]}).encode()
        self.provider_file.write_bytes(original)

        def run(command, data=None):
            if command[0] == self.module.YQ:
                return json.dumps(json.loads(data)['proxies']).encode()
            self.assertEqual(command[0], self.module.MIHOMO)
            self.assertTrue(json.loads(Path(command[-1]).read_bytes())['proxies'][0]['reality-opts'][key])
            return b''

        with patch.object(self.module, 'download', side_effect=ValueError), \
                patch.object(self.module, 'run', side_effect=run):
            self.api.reload_provider.side_effect = [RuntimeError, None]
            with self.assertRaises(RuntimeError):
                self.module.refresh(self.config, self.api)
            self.assertEqual(self.provider_file.read_bytes(), original)
            self.assertEqual(self.api.select.call_args_list, [call('na', test=False), call('na', test=True)])
            self.api.reload_provider.reset_mock(side_effect=True)
            self.assertEqual(self.module.refresh(self.config, self.api), 'cached')
            saved = self.provider_file.read_bytes()
            self.assertTrue(json.loads(saved)['proxies'][0]['reality-opts'][key])
            self.assertEqual(self.module.refresh(self.config, self.api), 'cached')
            self.api.reload_provider.assert_called_once()
            self.assertEqual(self.provider_file.read_bytes(), saved)

    def test_rejected_links_preserve_files_and_selector(self):
        with patch.object(self.module, 'download', side_effect=ValueError) as download:
            with self.assertRaises(self.module.SubscriptionError):
                self.module.refresh(self.config, self.api, 'http://example.invalid/secret')
            download.assert_not_called()
            with self.assertRaises(self.module.SubscriptionError):
                self.module.refresh(self.config, self.api, self.new_url)
            self.assertEqual(download.call_count, 2)
        self.api.reload_provider.assert_not_called()
        self.assertEqual(self.provider_file.read_bytes(), b'original provider')
        self.assertEqual(self.module.CONFIG.read_bytes(), b'original configuration')

    def test_replacement_commits_only_after_mihomo_accepts_it(self):
        with patch.object(self.module, 'download', return_value=(b'new provider', {'a'})), \
                patch.object(self.module, 'run', return_value=b'updated configuration'):
            self.api.selector.return_value = {'all': ['wrong'], 'now': 'wrong'}
            with self.assertRaises(self.module.GroupError):
                self.module.refresh(self.config, self.api, self.new_url)
            self.assertEqual(self.provider_file.read_bytes(), b'original provider')
            self.assertEqual(self.module.CONFIG.read_bytes(), b'original configuration')
            self.assertEqual(self.api.select.call_args_list, [call('na', test=False), call('na', test=True)])
            self.api.selector.return_value = {'all': ['a'], 'now': 'a'}
            self.assertEqual(self.module.refresh(self.config, self.api, self.new_url), 'vpn')
        self.assertEqual(self.provider_file.read_bytes(), b'new provider')
        self.assertEqual(self.module.CONFIG.read_bytes(), b'updated configuration')

    def test_cached_night_catalog_requires_fresh_results(self):
        catalog = load_module('catalog-update.py')
        catalog.STATE = catalog.PROVIDERS = self.base
        catalog.CATALOG = self.base / 'catalog.json'
        (self.base / 'speed-cache.meta').write_text(
            'version=3.0.1\nrefresh=cached\nrun_kind=nightly\n'
            'started_epoch=100\nepoch=200\ndate=2026-12-03\ngood=1\nreserve=0\nslow=1\n'
        )
        rows = self.base / 'speed-cache.tsv'
        rows.write_text('na\t100\t25\tGOOD\t99\t1\n')
        with self.assertRaises(catalog.CatalogError):
            catalog.build_catalog({'PROVIDER': 'testing'}, seed=False)
        rows.write_text('na\t100\t25\tGOOD\t150\t1\nnb\t0\t0\tSLOW\t150\t0\n')
        nodes = [{'name': 'a', 'type': 'ss', 'server': 'example.invalid', 'port': 443,
                  'cipher': 'chacha20-ietf-poly1305', 'password': 'test'}]
        nodes.append({**REALITY_NODE, 'name': 'b'})
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps(nodes).encode())
        with patch('subprocess.run', return_value=result):
            catalog.build_catalog({'PROVIDER': 'testing'}, seed=False)
        published = json.loads(catalog.CATALOG.read_bytes())['nodes']
        self.assertEqual([(node['config']['name'], node['checked_at']) for node in published], [('a', 150), ('b', 150)])

    def test_reality_uri_preserves_profile_and_omits_client_specific_fields(self):
        catalog = load_module('catalog-update.py')
        for options in ({}, {'short-id': ''}, {'short-id': None}, {'short-id': '01aB'}):
            with self.subTest(options=options):
                node = {**REALITY_NODE, 'reality-opts': {**REALITY_NODE['reality-opts'], **options}}
                uri = urlsplit(catalog.share_uri(node))
                self.assertEqual((uri.scheme, uri.username, uri.hostname, uri.port, unquote(uri.fragment)),
                                 ('vless', node['uuid'], node['server'], node['port'], node['name']))
                expected = {'encryption': ['none'], 'security': ['reality'], 'type': ['tcp'],
                            'sni': [node['servername']], 'fp': [node['client-fingerprint']],
                            'pbk': [node['reality-opts']['public-key']], 'flow': [node['flow']]}
                if options.get('short-id'):
                    expected['sid'] = [options['short-id']]
                self.assertEqual(parse_qs(uri.query, keep_blank_values=True), expected)

    def test_invalid_reality_candidate_leaves_published_catalog_intact(self):
        catalog = load_module('catalog-update.py')
        catalog.STATE = catalog.PROVIDERS = self.base
        catalog.CATALOG = self.base / 'catalog.json'
        published = b'{"date":"2026-12-03","epoch":90,"nodes":[]}'
        catalog.CATALOG.write_bytes(published)
        (self.base / 'speed-cache.meta').write_text(
            'version=3.0.2\nrefresh=vpn\nrun_kind=nightly\n'
            'started_epoch=100\nepoch=200\ndate=2026-12-04\ngood=1\nreserve=0\n'
        )
        (self.base / 'speed-cache.tsv').write_text('na\t100\t25\tGOOD\t150\t1\n')
        for change in ({'network': 'grpc'}, {'reality-opts': {'public-key': 'invalid'}},
                       {'reality-opts': {**REALITY_NODE['reality-opts'], 'short-id': 'abc'}},
                       {'reality-opts': {**REALITY_NODE['reality-opts'], 'extra': 'unknown'}}):
            with self.subTest(change=change):
                nodes = [{**REALITY_NODE, 'name': 'a', **change}]
                result = subprocess.CompletedProcess([], 0, stdout=json.dumps(nodes).encode())
                with patch('subprocess.run', return_value=result):
                    with self.assertRaisesRegex(catalog.CatalogError, 'cannot be encoded without loss'):
                        catalog.build_catalog({'PROVIDER': 'xeovo'}, seed=False)
                self.assertEqual(catalog.CATALOG.read_bytes(), published)

    def test_publish_latest_accepts_confirmed_force_result_and_rejects_a_newer_provider(self):
        catalog = load_module('catalog-update.py')
        catalog.STATE = catalog.PROVIDERS = self.base
        catalog.CATALOG = self.base / 'catalog.json'
        published = b'{"date":"2026-12-04","epoch":90,"nodes":[]}'
        catalog.CATALOG.write_bytes(published)
        (self.base / 'speed-cache.meta').write_text(
            'version=3.0.2\nrefresh=vpn\nrun_kind=force\n'
            'started_epoch=100\nepoch=200\ndate=2026-12-04\ngood=1\nreserve=1\n'
        )
        (self.base / 'speed-cache.tsv').write_text(
            'na\t100\t25\tGOOD\t150\t1\nnb\t200\t15\tRESERVE\t175\t0\n'
        )
        nodes = [{**REALITY_NODE, 'name': 'a'},
                 {'name': 'b', 'type': 'ss', 'server': 'example.invalid', 'port': 443,
                  'cipher': 'chacha20-ietf-poly1305', 'password': 'test'}]
        existing = json.loads(published)
        existing.update(epoch=200, run_kind='force')
        catalog.CATALOG.write_text(json.dumps(existing))
        published = catalog.CATALOG.read_bytes()
        source = self.base / 'xeovo.yaml'
        source.write_text(json.dumps({'proxies': nodes}))
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps(nodes).encode())
        with patch('subprocess.run', return_value=result):
            with self.assertRaisesRegex(catalog.CatalogError, 'completed full optimization'):
                catalog.build_catalog({'PROVIDER': 'xeovo'}, seed=False)
            os.utime(source, (160, 160))
            with self.assertRaisesRegex(catalog.CatalogError, 'cache was updated'):
                catalog.build_catalog({'PROVIDER': 'xeovo'}, seed=False, publish_latest=True)
            self.assertEqual(catalog.CATALOG.read_bytes(), published)
            os.utime(source, (130, 130))
            catalog.build_catalog({'PROVIDER': 'xeovo'}, seed=False, publish_latest=True)
        saved = json.loads(catalog.CATALOG.read_bytes())
        self.assertEqual([entry['config'] for entry in saved['nodes']], nodes)
        body = catalog.subscription_body()
        decoded = base64.b64decode(body, validate=True)
        self.assertFalse(decoded.endswith(b'\n'))
        self.assertEqual(decoded.decode().splitlines(), [catalog.share_uri(node) for node in nodes])
        meta = self.base / 'speed-cache.meta'
        meta.write_text(meta.read_text().replace('version=3.0.2', 'version=3.0.3')
                        .replace('run_kind=force', 'run_kind=nightly').replace('epoch=200', 'epoch=220'))
        with patch('subprocess.run', return_value=result) as parser:
            catalog.build_catalog({'PROVIDER': 'xeovo'}, seed=False)
            parser.assert_not_called()
            meta.write_text(meta.read_text().replace('date=2026-12-04', 'date=2026-12-05'))
            catalog.build_catalog({'PROVIDER': 'xeovo'}, seed=False)
            parser.assert_called_once()
        self.assertEqual(json.loads(catalog.CATALOG.read_bytes())['run_kind'], 'nightly')

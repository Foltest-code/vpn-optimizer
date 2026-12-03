import importlib.util
import json
import subprocess
import sys
import unittest
from unittest.mock import Mock, call, patch

import test_v25 as baseline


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
        self.config = {'PROXY_URL': 'http://127.0.0.1:11000'}
        self.layout = patch.object(self.module, 'provider_config', return_value=('provider', self.old_url, self.provider_file))
        self.layout.start()
        self.addCleanup(self.layout.stop)

    def test_routes_are_tried_in_order_then_saved_provider_used(self):
        with patch.object(self.module, 'download', side_effect=[ValueError(), (b'new provider', {'a'})]) as download:
            self.assertEqual(self.module.refresh(self.config, self.api), 'direct')
            self.assertEqual(download.call_args_list, [call(self.old_url, self.config['PROXY_URL']), call(self.old_url, None)])
        self.assertEqual(self.provider_file.read_bytes(), b'new provider')
        self.api.reload_provider.reset_mock()
        with patch.object(self.module, 'download', side_effect=ValueError), \
                patch.object(self.module, 'read_nodes', return_value=([], {'a'})):
            self.assertEqual(self.module.refresh(self.config, self.api), 'cached')
        self.api.reload_provider.assert_not_called()
        self.assertEqual(self.provider_file.read_bytes(), b'new provider')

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
            'started_epoch=100\nepoch=200\ndate=2026-12-03\ngood=1\nreserve=0\n'
        )
        rows = self.base / 'speed-cache.tsv'
        rows.write_text('na\t100\t25\tGOOD\t99\t1\n')
        with self.assertRaises(catalog.CatalogError):
            catalog.build_catalog({'PROVIDER': 'testing'}, seed=False)
        rows.write_text('na\t100\t25\tGOOD\t150\t1\nnb\t1\t5\tSLOW\t150\t0\n')
        nodes = [{'name': 'a', 'type': 'ss', 'server': 'example.invalid', 'port': 443,
                  'cipher': 'chacha20-ietf-poly1305', 'password': 'test'}]
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps(nodes).encode())
        with patch('subprocess.run', return_value=result):
            catalog.build_catalog({'PROVIDER': 'testing'}, seed=False)
        published = json.loads(catalog.CATALOG.read_bytes())['nodes']
        self.assertEqual([(node['config']['name'], node['checked_at']) for node in published], [('a', 150)])

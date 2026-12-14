import copy
import base64
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'files/usr/lib/blankvpn'))
import extras


class ExtrasTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        patcher = patch.object(extras, 'STATE', self.state)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.config = {'enabled': False, 'network': {'server': 'a', 'interfaces': []},
                       'devices': [], 'lists': [], 'groups': [],
                       'servers': [{'id': 'a', 'private': {'key': 'top-secret'}}], 'subscriptions': []}

    def test_policy_restore_excludes_keys_and_preserves_newer_catalog(self):
        data = extras.action(self.config, 'backup_export', {})
        self.assertNotIn('top-secret', json.dumps(data))
        self.config['devices'].append({'id': 'later'})
        args = dict(data, **extras.action(self.config, 'backup_preview', data))
        self.config['servers'][0]['name'] = 'Renamed'
        with self.assertRaisesRegex(ValueError, 'Preview'):
            extras.action(self.config, 'backup_restore', args)
        args.update(extras.action(self.config, 'backup_preview', data))
        extras.action(self.config, 'backup_restore', args)
        self.assertEqual(self.config['devices'], [])
        self.assertEqual(self.config['servers'][0]['name'], 'Renamed')
        self.assertEqual((self.state / 'backup.key').stat().st_mode & 0o777, 0o600)

    def test_restoring_enabled_scopes_leaves_each_scope_off(self):
        import control
        import state
        config = state.defaults()
        # A previously active file may be exported, but importing it must never automatically enable egress.
        config['network']['enabled'] = config['tailscale_network']['enabled'] = config['enabled'] = True
        with patch.object(extras, '_interfaces', return_value={'lan': 'br-lan', 'tailscale0': 'tailscale0'}):
            backup = extras.action(config, 'backup_export', {})
            control.edit(config, 'disable', {})
            args = dict(backup, **extras.action(config, 'backup_preview', backup))
            extras.action(config, 'backup_restore', args)
        self.assertFalse(config['enabled'] or config['network']['enabled'] or config['tailscale_network']['enabled'])
        control.edit(config, 'network_save', {'scope': 'tailscale', 'enabled': True})
        self.assertTrue(config['enabled'] and config['tailscale_network']['enabled'])
        self.assertFalse(config['network']['enabled'])
        control.edit(config, 'apply', {})
        self.assertFalse(config['network']['enabled'])

    def test_edited_backup_changed_server_and_enabled_router_rejected(self):
        data = extras.action(self.config, 'backup_export', {})
        tampered = copy.deepcopy(data)
        tampered['backup']['payload']['settings']['network']['mode'] = 'blocked'
        with self.assertRaisesRegex(ValueError, 'changed'):
            extras.action(self.config, 'backup_preview', tampered)
        self.config['servers'][0]['private']['key'] = 'different'
        with self.assertRaisesRegex(ValueError, 'server'):
            extras.action(self.config, 'backup_preview', data)
        self.config['tailscale_network'] = {'enabled': True}
        with self.assertRaisesRegex(ValueError, 'Disable'):
            extras.action(self.config, 'backup_preview', data)

    @unittest.skipUnless(importlib.util.find_spec('cryptography'), 'python3-cryptography required')
    def test_encrypted_sessions_restore_after_config_commit(self):
        name = 'mysterium-' + '1' * 64 + '.json'
        directory = self.state / 'providers'
        extras._install(directory / name, b'{"token":"private-secret"}')
        with patch.object(extras, 'KDF_ROUNDS', 1000):
            with self.assertRaisesRegex(ValueError, '16 and 256'):
                extras.action(self.config, 'private_export', {'password': 'twelve chars'})
            args = {'password': 'long test passphrase'}
            args.update(extras.action(self.config, 'private_export', args))
            self.assertNotIn('private-secret', json.dumps(args['backup']))
            with self.assertRaisesRegex(ValueError, 'Incorrect'):
                extras.action(self.config, 'private_preview', dict(args, password='wrong passphrase'))
            extras._install(directory / name, b'{"token":"newer"}')
            self.config['servers'][0]['private'] = {}
            preview = extras.action(self.config, 'private_preview', args)
            args.update(preview)
            before = copy.deepcopy(self.config)
            candidate = copy.deepcopy(self.config)
            extras.action(candidate, 'private_restore', args)
            # Simulate a failed config write. Old state must be untouched.
            extras.recover_private(before)
            self.assertEqual(json.loads((directory / name).read_bytes()), {'token': 'newer'})
            extras.action(candidate := copy.deepcopy(self.config), 'private_restore', args)
            self.assertEqual(candidate['servers'][0]['private'], {'key': 'top-secret'})
            # A committed candidate is sufficient to finish an interrupted session restore.
            extras.recover_private(candidate)
            extras.recover_private(candidate)
            self.assertEqual(json.loads((directory / name).read_bytes()), {'token': 'private-secret'})
            self.assertFalse((self.state / 'private-restore-pending.json').exists())

    def test_china_download_validation_and_previous_copy_preservation(self):
        data = {'domains': ['d%d.cn' % i for i in range(10000)],
                'networks': ['10.%d.%d.0/24' % (i // 256, i % 256) for i in range(1500)]}
        plain = json.dumps(data).encode()
        raw = gzip.compress(plain)
        manifest = {'format': 1, 'available': True, 'bytes': len(raw), 'domains': 10000, 'ipv4': 1500, 'ipv6': 0,
                    'artifactSha256': hashlib.sha256(raw).hexdigest(), 'sha256': hashlib.sha256(plain).hexdigest(),
                    'geoDomains': 9000, 'unsupportedGeoRules': 12, 'nextUpdateAt': 1800000000,
                    'sources': [{'url': 'https://example.com/rules', 'entries': 10000}]}
        with patch.object(extras, '_fetch_china', side_effect=[json.dumps(manifest).encode(), raw]):
            extras.update_china()
        self.assertEqual(extras.china_info()['sources'], manifest['sources'])
        with patch.object(extras, '_fetch_china', side_effect=AssertionError('browser import fetched from router')):
            extras.import_china(self.config, {'manifest': json.dumps(manifest), 'snapshot': base64.b64encode(raw).decode()})
        self.assertTrue(extras.china_info()['available'])
        with self.assertRaisesRegex(ValueError, 'encoding'):
            extras.import_china(self.config, {'manifest': json.dumps(manifest), 'snapshot': 'not base64!'})
        with patch.object(extras, '_fetch_china', side_effect=[json.dumps(manifest).encode(), b'bad']):
            with self.assertRaisesRegex(ValueError, 'manifest'):
                extras.update_china()
        self.assertTrue(extras.china_info()['available'])
        self.assertIn('manifest', extras.china_info()['error'])
        self.config['lists'] = [{'id': 'cn', 'builtin': 'china', 'domains': [], 'cidrs': []}]
        expanded = extras.expand_lists(self.config)
        self.assertEqual(len(expanded['lists'][0]['domains']), 10000)
        self.assertEqual(self.config['lists'][0]['domains'], [])
        with patch.object(extras, '_fetch_china', side_effect=[json.dumps(manifest).encode(), raw]):
            extras.update_china()
        self.assertNotIn('error', extras.china_info())

    def test_tailscale_distinguishes_advertisement_from_approval(self):
        status = {'BackendState': 'Running', 'Self': {'DNSName': 'router.ts.net.', 'TailscaleIPs': ['100.64.0.1']},
                  'Peer': {'id': {'DNSName': 'client.ts.net.', 'TailscaleIPs': ['100.64.0.2'], 'Online': True}}}
        prefs = {'AdvertiseRoutes': ['0.0.0.0/0', '::/0']}
        with patch('shutil.which', return_value='/usr/sbin/tailscale'), patch.object(extras, '_json_command', side_effect=[status, prefs]):
            info = extras.tailscale_status()
        self.assertEqual(info['peers'][0]['ip'], '100.64.0.2')
        self.assertTrue(info['advertised'])
        self.assertIsNone(info['approved'])


if __name__ == '__main__':
    unittest.main()

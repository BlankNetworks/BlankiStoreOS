import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'files/usr/lib/blankvpn'))
import relay


class RelayTests(unittest.TestCase):
    params = dict(enabled=True, acknowledge=True, contact='ops@example.org', address='8.8.8.8',
                  nickname='BlankRouter', port=9001, bandwidth=1250)

    def test_requires_opt_in_and_valid_host_fields(self):
        cfg = {}
        for changes in ({'acknowledge': False}, {'address': '10.1.2.3'}, {'address': '224.0.0.1'},
                        {'contact': 'x\nExitPolicy accept *:*'}, {'port': True}, {'nickname': 'A B'},
                        {'bandwidth': 1249}):
            with self.assertRaises(ValueError):
                relay.configure(cfg, dict(self.params, **changes))
            self.assertEqual(cfg, {})
        relay.configure(cfg, self.params)
        self.assertTrue(cfg['relay']['enabled'])
        self.assertNotIn('acknowledge', cfg['relay'])
        relay.configure(cfg, {'enabled': False})
        self.assertFalse(cfg['relay']['enabled'])

    def test_native_config_is_independent_and_limited_to_public_web(self):
        rc = relay.render(self.params, '192.168.20.2')
        self.assertIn('SocksPort 0', rc)
        self.assertIn('ORPort 8.8.8.8:9001 NoListen IPv4Only', rc)
        self.assertIn('ORPort 192.168.20.2:9001 NoAdvertise IPv4Only', rc)
        self.assertIn('ExitPolicy reject private:*\nExitPolicy accept *:80\nExitPolicy accept *:443\nExitPolicy reject *:*', rc)
        self.assertEqual(relay.render(self.params, '8.8.8.8').count('ORPort '), 1)

    def test_firewall_changes_only_owned_handles_and_withdraws_reload_snippet(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(relay, 'RUN', Path(tmp) / 'run'), \
             patch.object(relay, 'FWLOCK', Path(tmp) / 'fw4.lock'):
            live = ['tcp dport 2222 accept comment "other" # handle 22',
                    'tcp dport 9000 accept comment "blankvpn-tor-relay" # handle 32']
            commands = []
            def run(argv, required=True, text=None):
                if argv[1] == '-a':
                    return subprocess.CompletedProcess(argv, 0, '\n'.join(live), '')
                commands.append(text)
                return subprocess.CompletedProcess(argv, 0, '', '')
            with patch.object(relay, '_run', side_effect=run):
                relay._firewall('192.168.20.2', 9001)
                file = relay.RUN / 'firewall/relay.nft'
                self.assertIn('ip daddr 192.168.20.2 tcp dport 9001', file.read_text())
                self.assertIn('handle 32', commands[0])
                self.assertNotIn('handle 22', commands[0])
                relay._firewall()
                self.assertFalse(file.exists())
                self.assertEqual(commands[1], 'delete rule inet fw4 input_wan handle 32\n')

    @unittest.skipUnless(shutil.which('tor'), 'Tor executable required')
    def test_real_tor_parser(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(relay, 'RUN', Path(temp)), \
                patch.object(relay, 'KEYS', Path(temp) / 'keys'):
            for directory in (relay.KEYS, relay.RUN / 'data'):
                directory.mkdir(mode=0o700)
            for wan in ('192.168.20.2', '8.8.8.8'):
                rc = relay.RUN / 'torrc'
                rc.write_text(relay.render(self.params, wan).replace('User tor\n', ''))
                result = subprocess.run(['tor', '--defaults-torrc', '/dev/null', '-f', str(rc), '--verify-config'],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_disabled_default_has_no_side_effect(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(relay, 'RUN', Path(tmp) / 'missing'), \
                patch.object(relay, '_run', side_effect=AssertionError('unexpected system command')):
            relay.reconcile({})
            self.assertFalse(relay.status({})['running'])


if __name__ == '__main__':
    unittest.main()

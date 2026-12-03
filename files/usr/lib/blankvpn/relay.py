"""Independently opted-in IPv4 web exit relay, isolated from the native Tor service."""
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import subprocess
import sys
import time

from state import save

RUN = Path('/var/run/blankvpn-relay')
KEYS = Path('/etc/blankvpn-tor/relay/keys')
FWLOCK = Path('/var/run/fw4.lock')
SERVICE = '/etc/init.d/blankvpn-relay'
COMMENT = 'blankvpn-tor-relay'
DEFAULT = {'enabled': False, 'nickname': '', 'contact': '', 'address': '', 'port': 9001, 'bandwidth': 1250}


def configure(config, args):
    enabled = args.get('enabled')
    if type(enabled) is not bool:
        raise ValueError('Choose whether to host a public Tor exit relay.')
    if not enabled:
        config['relay'] = {**config.get('relay', {}), 'enabled': False}
        return {}
    if args.get('acknowledge') is not True:
        raise ValueError('Acknowledge that public exit traffic will use your public IPv4 address.')
    record = _validate(args)
    config['relay'] = dict(record, enabled=True)
    return {}


def _validate(args):
    nick, email = args.get('nickname'), args.get('contact')
    if not isinstance(nick, str) or not re.fullmatch(r'[A-Za-z0-9]{1,19}', nick):
        raise ValueError('The relay nickname must contain 1–19 letters or digits.')
    if (not isinstance(email, str) or len(email) > 254
            or not re.fullmatch(r'[A-Za-z0-9_.+%-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}', email)):
        raise ValueError('Enter a contact email for this public relay.')
    address = ipaddress.IPv4Address(args.get('address') or '')
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise ValueError('Enter a publicly routable unicast IPv4 address.')
    port, bandwidth = args.get('port'), args.get('bandwidth')
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError('Enter a TCP relay port between 1 and 65535.')
    if type(bandwidth) is not int or not 1250 <= bandwidth <= 1000000:
        raise ValueError('Enter a relay bandwidth limit between 1250 and 1000000 KBytes/s.')
    return dict(nickname=nick, contact=email, address=str(address), port=port, bandwidth=bandwidth)


def _run(args, required=True, text=None):
    p = subprocess.run(args, capture_output=True, text=True, timeout=25, input=text)
    if required and p.returncode:
        # Tor and nft diagnostics refer to the relay configuration only.
        raise ValueError((p.stderr or p.stdout or 'Relay operation failed.').strip()[-350:])
    return p


def _wan():
    value = json.loads(_run(['ubus', 'call', 'network.interface.wan', 'status']).stdout)
    addresses = [entry['address'] for entry in value.get('ipv4-address', []) if 'address' in entry]
    if not value.get('up') or not addresses:
        raise ValueError('Tor hosting requires an active IPv4 wan interface.')
    return str(ipaddress.IPv4Address(addresses[0]))


def render(record, wan):
    # Separate listen and advertised endpoints support upstream NAT while binding only to the WAN IP.
    r = _validate(record)
    wan = str(ipaddress.IPv4Address(wan))
    return '\n'.join([
        'RunAsDaemon 0', 'User tor', 'SocksPort 0', 'ClientOnly 0', 'ExitRelay 1', 'IPv6Exit 0',
        'DataDirectory ' + str(RUN / 'data'), 'KeyDirectory ' + str(KEYS),
        'ControlSocket ' + str(RUN / 'data/control.sock'), 'CookieAuthentication 1',
        'Address ' + r['address'], 'Nickname ' + r['nickname'], 'ContactInfo ' + r['contact'],
        *(['ORPort %s:%d IPv4Only' % (wan, r['port'])] if wan == r['address'] else
          ['ORPort %s:%d NoListen IPv4Only' % (r['address'], r['port']),
           'ORPort %s:%d NoAdvertise IPv4Only' % (wan, r['port'])]),
        'RelayBandwidthRate %d KBytes' % r['bandwidth'], 'RelayBandwidthBurst %d KBytes' % r['bandwidth'],
        'ExitPolicyRejectPrivate 1', 'ExitPolicyRejectLocalInterfaces 1', 'ExitPolicy reject private:*',
        'ExitPolicy accept *:80', 'ExitPolicy accept *:443', 'ExitPolicy reject *:*', 'Log notice stdout', ''
    ])


def _notice(message):
    save(RUN / 'error.json', {'error': message})


def _chmod_directory(path, uid, gid):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise ValueError('Unsafe Tor relay data directory.')
    current = path.stat()
    if (current.st_uid, current.st_gid) != (uid, gid):
        os.chown(path, uid, gid)
    if current.st_mode & 0o777 != 0o700:
        os.chmod(path, 0o700)


def _write(path, text):
    tmp = path.with_suffix('.next')
    with tmp.open('w', encoding='utf-8') as out:
        out.write(text)
    os.replace(tmp, path)


def _rule(wan, port):
    return f'ip daddr {ipaddress.IPv4Address(wan)} tcp dport {int(port)} counter accept comment "{COMMENT}"'


def _firewall(wan=None, port=None):
    rules_dir = RUN / 'firewall'
    rules_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    snippet = rules_dir / 'relay.nft'
    # Serialize live edits with fw4's own atomic reload, so a disable cannot race an old include.
    with FWLOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        out = _run(['nft', '-a', 'list', 'chain', 'inet', 'fw4', 'input_wan'], required=False)
        handles = re.findall(r'comment "' + COMMENT + r'"\s+# handle (\d+)', out.stdout)
        if wan is None:
            snippet.unlink(missing_ok=True)
            if out.returncode:
                if 'No such file or directory' not in out.stderr:
                    raise ValueError('Unable to inspect the firewall WAN chain during relay shutdown.')
                return
        elif out.returncode:
            raise ValueError('Tor hosting requires the firewall4 input_wan chain.')
        rule = _rule(wan, port) if wan else None
        expected = (rule + '\n') if rule else ''
        if rule and len(handles) == 1 and snippet.is_file() and snippet.read_text() == expected:
            return
        commands = ['delete rule inet fw4 input_wan handle ' + h for h in handles]
        if rule:
            commands.append('insert rule inet fw4 input_wan ' + rule)
        if commands:
            _run(['nft', '-f', '-'], text='\n'.join(commands) + '\n')
        if rule:
            _write(snippet, expected)


def _pid():
    response = _run(['ubus', 'call', 'service', 'list', '{"name":"blankvpn-relay"}'], required=False)
    if response.returncode:
        return None
    row = json.loads(response.stdout or '{}').get('blankvpn-relay', {}).get('instances', {}).get('relay', {})
    return row.get('pid') if row.get('running') else None


def _owns_listener(pid, wan, port):
    if not pid:
        return False
    try:
        inodes = set()
        for fd in Path(f'/proc/{int(pid)}/fd').iterdir():
            try:
                inodes.add(os.readlink(fd))
            except FileNotFoundError:
                continue
        host = socket.inet_aton(wan)[::-1].hex().upper()
        endpoint = f'{host}:{port:04X}'
        for line in Path('/proc/net/tcp').read_text().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 10 and parts[1] == endpoint and parts[3] == '0A' and 'socket:[' + parts[9] + ']' in inodes:
                return True
    except (FileNotFoundError, PermissionError, ProcessLookupError):
        pass
    # Some kernels restrict /proc/pid/fd after Tor drops privileges. Its private,
    # cookie-authenticated control socket reports this same process's bound ORPorts.
    listeners = _control('net/listeners/or') or ''
    return f'"{wan}:{port}"' in listeners.split()


def _control(field):
    try:
        cookie = (RUN / 'data/control_auth_cookie').read_bytes()
        if len(cookie) != 32:
            return None
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(1)
            sock.connect(str(RUN / 'data/control.sock'))
            with sock.makefile('rwb', buffering=0) as conn:
                conn.write(b'AUTHENTICATE ' + cookie.hex().encode() + b'\r\n')
                if conn.readline(128).strip() != b'250 OK':
                    return None
                query = field.encode('ascii')
                conn.write(b'GETINFO ' + query + b'\r\n')
                line = conn.readline(4096).strip()
                prefix = b'250-' + query + b'='
                if line.startswith(prefix):
                    return line[len(prefix):].decode('ascii')
    except OSError:
        pass
    return None


def status(cfg):
    conf = {**DEFAULT, **cfg.get('relay', {})}
    result = {**conf, 'running': False, 'reachable': None, 'error': ''}
    if conf['enabled']:
        try:
            result['running'] = bool(_pid())
            answer = _control('status/reachability-succeeded/or') if result['running'] else None
            result['reachable'] = (answer == '1') if answer in ('0', '1') else None
            if (RUN / 'error.json').exists():
                result['error'] = json.loads((RUN / 'error.json').read_bytes())['error']
        except (OSError, ValueError, subprocess.SubprocessError):
            result['error'] = 'Unable to read the relay status.'
    return result


def stop():
    if not RUN.exists():
        return
    # Close the listener before withdrawing the exception, even if fw4 is restarting.
    _run([SERVICE, 'stop'], required=False)
    (RUN / 'torrc').unlink(missing_ok=True)
    _firewall()
    (RUN / 'error.json').unlink(missing_ok=True)
    (RUN / 'active').unlink(missing_ok=True)


def reconcile(cfg):
    record = cfg.get('relay', {})
    if record.get('enabled') is not True:
        if (RUN / 'torrc').exists() or (RUN / 'active').exists() or (RUN / 'error.json').exists():
            stop()
        return
    try:
        wan = _wan()
        torrc = render(record, wan)
        tor = shutil.which('tor')
        if not tor:
            raise ValueError('Install the native tor package to host a relay.')
        account = pwd.getpwnam('tor')
        RUN.mkdir(parents=True, exist_ok=True, mode=0o755)
        # Tor needs traversal to its runtime and key directories after dropping root.
        os.chmod(RUN, 0o711)
        for ancestor in (KEYS.parent.parent, KEYS.parent):
            ancestor.mkdir(mode=0o711, exist_ok=True)
            if ancestor.is_symlink() or not ancestor.is_dir():
                raise ValueError('Unsafe Tor relay key directory.')
            if ancestor.stat().st_mode & 0o777 != 0o711:
                os.chmod(ancestor, 0o711)
        _chmod_directory(KEYS, account.pw_uid, account.pw_gid)
        _chmod_directory(RUN / 'data', account.pw_uid, account.pw_gid)
        path = RUN / 'torrc'
        new = not path.is_file() or path.read_text() != torrc
        if new or not _pid():
            modules = _run([tor, '--list-modules'], required=False)
            if re.search(r'^relay:\s*no\s*$', modules.stdout, re.M | re.I):
                raise ValueError('Public relay hosting requires the full tor package. This tor-basic build supports the Tor client only.')
            _firewall()
            _run([SERVICE, 'stop'], required=False)
            _write(path, torrc)
            check = _run([tor, '--defaults-torrc', '/dev/null', '-f', str(path), '--verify-config'], required=False)
            if check.returncode:
                detail = (check.stderr or check.stdout or '').strip()[-200:]
                raise ValueError('Tor rejected the relay configuration. Hosting requires the full tor package. ' + detail)
            _run([SERVICE, 'start'])
            for _ in range(25):
                if _owns_listener(_pid(), wan, record['port']):
                    break
                time.sleep(0.2)
        if not _owns_listener(_pid(), wan, record['port']):
            raise ValueError('Tor did not bind the selected WAN port. Check for a conflicting service and inspect logread.')
        _firewall(wan, record['port'])
        (RUN / 'active').touch(exist_ok=True)
        (RUN / 'error.json').unlink(missing_ok=True)
    except (KeyError, ValueError, OSError, subprocess.SubprocessError) as exc:
        # A failed configuration must never leave an old WAN exception accepted.
        try:
            stop()
        finally:
            _notice(str(exc))
        raise ValueError('Tor relay hosting: ' + str(exc)) from exc


if __name__ == '__main__' and sys.argv[1:] == ['stop']:
    stop()

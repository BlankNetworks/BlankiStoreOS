"""Router-scoped backups, managed China destinations, and optional Tailscale integration."""
import base64
import binascii
import copy
import gzip
import hashlib
import hmac
import io
from functools import lru_cache
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import list_store
import relay
import state
import shutil
import subprocess
import tempfile
import time
from urllib.error import URLError
from urllib.request import urlopen

STATE = Path('/etc/blankvpn')
POLICY = ('network', 'default_connection', 'tailscale_network', 'devices', 'lists', 'groups')
PRIVATE = ('servers', 'subscriptions', 'subscription_tunnel', 'providers')
SESSION_NAME = re.compile(r'(?:mullvad-account-binding|(?:mullvad-login|mullvad-registration|mysterium|ivpn|urnetwork|azire-registration|vpn-login-(?:azire|nord|pia))-[a-f0-9]{64})\.json\Z')
MAX_BACKUP = 32 * 1024 * 1024
# A full 32 MiB of destinations gains JSON delimiters and the signed routing envelope.
MAX_ROUTING_BACKUP = 40 * 1024 * 1024
KDF_ROUNDS = 600000
CHINA_SOURCE = 'https://raw.githubusercontent.com/BlankNetworks/OPNSenseBlankVPN/main/data/china-rules/'
YOUTUBE_SOURCE = 'https://raw.githubusercontent.com/BlankNetworks/OPNSenseBlankVPN/main/data/youtube-rules/'
YOUTUBE_BUNDLE = Path('/usr/share/blankvpn/youtube-rules')
NETFLIX_SOURCE = 'https://raw.githubusercontent.com/BlankNetworks/OPNSenseBlankVPN/main/data/netflix-rules/'
NETFLIX_BUNDLE = Path('/usr/share/blankvpn/netflix-rules')
STATIC_BUNDLE = Path(__file__).resolve().parents[2] / 'share/blankvpn'
STATIC_DIGESTS = {
    'apple': '2ab0ca4c71db3ed0c63b9e3131054598f0e9c1c55e8e564f69a04ebd9c7b75b1',
    'google': 'bf831f6a3d2c837a125fabec25ed1e82d90ca3966a797ede61bf3c0eeeaf3d8d',
}


def static_rules(kind):
    if kind not in STATIC_DIGESTS:
        raise ValueError('Unknown bundled Multi-Path list.')
    manifest = state.read(STATE / (kind + '-rules-info.json'))
    if manifest is None:
        raw = (STATIC_BUNDLE / (kind + '-rules.txt')).read_bytes()
        if len(raw) > 131072 or hashlib.sha256(raw).hexdigest() != STATIC_DIGESTS[kind]:
            raise ValueError('Bundled ' + kind + ' rules failed their integrity check.')
    else:
        raw = (STATE / (kind + '-rules.txt')).read_bytes()
        _check_static(kind, manifest, raw)
    entries = [line.strip() for line in raw.decode('ascii').splitlines() if line.strip() and not line.startswith('#')]
    domains = [entry for entry in entries if '/' not in entry]
    cidrs = [entry for entry in entries if '/' in entry]
    normalized = list_store.normalize(domains, cidrs)
    if len(normalized['domains']) + len(normalized['cidrs']) != len(entries):
        raise ValueError('Bundled ' + kind + ' rules contain duplicate entries.')
    return normalized


def static_info(kind):
    values = static_rules(kind)
    manifest = state.read(STATE / (kind + '-rules-info.json'))
    return {'available': True, 'domains': len(values['domains']),
            'ipv4': sum(':' not in item for item in values['cidrs']),
            'ipv6': sum(':' in item for item in values['cidrs']),
            'updated': manifest.get('updated') if isinstance(manifest, dict) else None,
            'source': 'repository' if manifest else 'bundled'}


def _check_static(kind, manifest, raw):
    if (not isinstance(manifest, dict) or manifest.get('format') != 1 or
            manifest.get('kind') != kind or manifest.get('bytes') != len(raw) or
            len(raw) > 262144 or hashlib.sha256(raw).hexdigest() != manifest.get('sha256')):
        raise ValueError('The ' + kind + ' repository list failed its checksum check.')
    entries = raw.decode('ascii').splitlines()
    if (not entries or len(entries) != manifest.get('entries') or
            len(entries) != len(set(entries)) or any(not item or item.startswith('#') for item in entries)):
        raise ValueError('The ' + kind + ' repository list has invalid entries.')
    parsed = list_store.normalize([item for item in entries if '/' not in item],
                                  [item for item in entries if '/' in item])
    if (len(parsed['domains']) != manifest.get('domains') or
            sum(':' not in item for item in parsed['cidrs']) != manifest.get('ipv4') or
            sum(':' in item for item in parsed['cidrs']) != manifest.get('ipv6') or
            len(parsed['domains']) + len(parsed['cidrs']) != len(entries)):
        raise ValueError('The ' + kind + ' repository list has invalid destinations.')
    return parsed


def update_static(kind, config=None):
    if kind not in STATIC_DIGESTS:
        raise ValueError('Unknown built-in list.')
    base = 'https://raw.githubusercontent.com/BlankNetworks/OPNSenseBlankVPN/main/data/' + kind + '-rules/'
    with urlopen(base + 'manifest.json', timeout=15) as stream:
        if stream.geturl() != base + 'manifest.json':
            raise ValueError('Unexpected built-in list manifest location.')
        manifest_raw = stream.read(8193)
    with urlopen(base + 'rules.txt', timeout=15) as stream:
        if stream.geturl() != base + 'rules.txt':
            raise ValueError('Unexpected built-in list location.')
        raw = stream.read(262145)
    if len(manifest_raw) > 8192 or len(raw) > 262144:
        raise ValueError('The built-in list download is oversized.')
    manifest = json.loads(manifest_raw)
    parsed = _check_static(kind, manifest, raw)
    if len(parsed['domains']) + len(parsed['cidrs']) < (20 if kind == 'apple' else 1000):
        raise ValueError('The built-in list is incomplete.')
    if config is not None:
        assigned = [row for row in config.get('lists', []) if row.get('server') and row.get('enabled', True)]
        if any(row.get('builtin') == kind for row in assigned):
            expanded = expand_lists({'lists': assigned}, static_override={kind: parsed})['lists']
            for row in expanded:
                if row.get('builtin') == kind:
                    list_store.check_overlap(expanded, row['id'])
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if shutil.disk_usage(STATE).free < 2 * len(raw) + 1024 * 1024:
        raise ValueError('Insufficient writable storage for the built-in list.')
    _install(STATE / (kind + '-rules.txt'), raw)
    manifest['updated'] = int(time.time())
    _install(STATE / (kind + '-rules-info.json'), _encode(manifest))
    return static_info(kind)
DOMAIN = re.compile(r'(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')


def _encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()


def _install(path, data):
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.blankvpn-', delete=False) as stream:
        tmp = stream.name
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            os.replace(tmp, path)
            directory = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def _key(create=False):
    # Called under the service operation lock. A restore may never create a new identity.
    path = STATE / 'backup.key'
    if not path.exists():
        if not create:
            raise ValueError('This router has no backup identity. Restore its saved configuration and backup key first.')
        _install(path, secrets.token_bytes(32))
    if path.is_symlink() or path.stat().st_mode & 0o077:
        raise ValueError('The backup identity must be a private router file.')
    key = path.read_bytes()
    if len(key) != 32:
        raise ValueError('The router backup identity is damaged.')
    return key


def _sign(key, context, value):
    return hmac.new(key, context.encode() + b'\x00' + _encode(value), hashlib.sha256).hexdigest()


def _bounded_gzip(raw, size):
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            decoded = stream.read(size + 1)
    except (OSError, EOFError) as exc:
        raise ValueError('Damaged compressed data.') from exc
    if len(decoded) > size:
        raise ValueError('Expanded data exceeds the size limit.')
    return decoded


def _json_command(*argv, timeout=4):
    try:
        result = subprocess.run(argv, capture_output=True, timeout=timeout, check=True)
        value = json.loads(result.stdout)
        return value if isinstance(value, dict) else {}
    except (subprocess.SubprocessError, OSError, ValueError):
        return {}


def _addresses(node):
    result = []
    for value in node.get('TailscaleIPs') or []:
        try:
            address = str(ipaddress.ip_address(value))
        except ValueError:
            continue
        result.append(address)
    return result


def tailscale_status():
    binary = shutil.which('tailscale')
    info = {'installed': bool(binary), 'running': False, 'state': 'Unavailable', 'interface': None,
            'ips': [], 'hostname': '', 'advertised': None, 'approved': None, 'peers': []}
    if not binary:
        return info
    state = _json_command(binary, 'status', '--json')
    own = state.get('Self') or {}
    info.update(state=state.get('BackendState', 'Daemon unavailable'), ips=_addresses(own),
                running=state.get('BackendState') == 'Running', hostname=(own.get('DNSName') or '').rstrip('.'))
    if Path('/sys/class/net/tailscale0').is_dir():
        info['interface'] = 'tailscale0'
    if not info['running']:
        return info
    prefs = _json_command(binary, 'debug', 'prefs')
    if prefs:
        routes = prefs.get('AdvertiseRoutes') or []
        info['advertised'] = '0.0.0.0/0' in routes and '::/0' in routes
    # Control-plane approval cannot be inferred solely from locally advertised routes.
    if isinstance(own.get('AllowedIPs'), list):
        info['approved'] = all(prefix in own['AllowedIPs'] for prefix in ('0.0.0.0/0', '::/0'))
    for peer in (state.get('Peer') or {}).values():
        if not isinstance(peer, dict):
            continue
        ips = _addresses(peer)
        ip = next((addr for addr in ips if ':' not in addr), '')
        if ip:
            name = (peer.get('DNSName') or peer.get('HostName') or ip).rstrip('.')
            info['peers'].append({'name': name, 'ip': ip, 'ips': ips, 'online': bool(peer.get('Online'))})
    info['peers'].sort(key=lambda p: (p['name'].lower(), p['ip']))
    return info


def _advertise(enabled):
    if type(enabled) is not bool:
        raise ValueError('Choose whether to advertise the router as an exit node.')
    info = tailscale_status()
    if not info['running'] or not info['interface']:
        raise ValueError('Sign in to Tailscale and enable the tailscale0 kernel interface first.')
    if enabled and Path('/proc/sys/net/ipv4/ip_forward').read_text().strip() != '1':
        raise ValueError('Enable IPv4 forwarding on the router first.')
    try:
        subprocess.run(['tailscale', 'set', '--advertise-exit-node=' + str(enabled).lower()],
                       capture_output=True, check=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError('Tailscale could not save the exit-node preference. Check the installed client and daemon.') from exc
    return {'tailscale': tailscale_status()}


def _fetch_china(name, limit):
    # Both files always come from the same project and fixed paths.
    try:
        with urlopen(CHINA_SOURCE + name, timeout=25) as stream:
            if stream.geturl() != CHINA_SOURCE + name:
                raise ValueError('Unexpected China snapshot download location.')
            raw = stream.read(limit + 1)
    except URLError as error:
        if isinstance(error.reason, socket.gaierror):
            raise ValueError('Router DNS cannot resolve raw.githubusercontent.com. Check the router DNS or use the browser-assisted China update.') from error
        raise ValueError('The router cannot reach the OPNsense China snapshot. Check its internet connection or use the browser-assisted update.') from error
    if len(raw) > limit:
        raise ValueError('China routing data exceeds the download limit.')
    return raw


def _check_china(manifest, raw):
    if (not isinstance(manifest, dict) or manifest.get('format') != 1 or manifest.get('available') is not True
            or len(raw) != manifest.get('bytes') or hashlib.sha256(raw).hexdigest() != manifest.get('artifactSha256')):
        raise ValueError('The China snapshot does not match the published manifest.')
    plain = _bounded_gzip(raw, 24 * 1024 * 1024)
    if hashlib.sha256(plain).hexdigest() != manifest.get('sha256'):
        raise ValueError('The unpacked China snapshot failed verification.')
    snapshot = json.loads(plain)
    domains, networks = snapshot['domains'], snapshot['networks']
    if (not isinstance(domains, list) or not 10000 <= len(domains) <= 300000
            or len(domains) != manifest.get('domains') or not isinstance(networks, list)
            or not 1500 <= len(networks) <= 100000):
        raise ValueError('The China snapshot has unexpected destination counts.')
    if not all(isinstance(item, str) and DOMAIN.fullmatch(item) for item in domains):
        raise ValueError('Invalid domain in the China snapshot.')
    counts = {4: 0, 6: 0}
    for cidr in networks:
        parsed = ipaddress.ip_network(cidr)
        if not isinstance(cidr, str) or parsed.prefixlen == 0 or str(parsed) != cidr:
            raise ValueError('Invalid network in the China snapshot.')
        counts[parsed.version] += 1
    if counts[4] != manifest.get('ipv4') or counts[6] != manifest.get('ipv6'):
        raise ValueError('Unexpected address family counts in the China snapshot.')
    return {'domains': len(domains), 'ipv4': counts[4], 'ipv6': counts[6]}


@lru_cache(maxsize=1)
def _china_info(path, inode, stamp, size):
    # Older installations contain only the verified gzip. Derive their metadata once.
    raw = path.read_bytes()
    try:
        info = json.loads((path.parent / 'china-rules-info.json').read_bytes())
        if info['digest'] == hashlib.sha256(raw).hexdigest():
            keys = ('available', 'domains', 'ipv4', 'ipv6', 'updated', 'geoDomains', 'geoNetworks',
                    'regexSuffixDomains', 'unsupportedGeoRules', 'nextUpdateAt', 'sources')
            return {key: info[key] for key in keys if key in info}
    except (OSError, ValueError, TypeError, KeyError):
        pass
    snapshot = json.loads(_bounded_gzip(raw, 24 * 1024 * 1024))
    nets = snapshot['networks']
    ipv6 = sum(':' in value for value in nets)
    return {'available': True, 'domains': len(snapshot['domains']), 'ipv4': len(nets) - ipv6, 'ipv6': ipv6,
            'updated': int(stamp / 1_000_000_000)}


def china_info():
    path = STATE / 'china-rules.json.gz'
    failure = STATE / 'china-rules-last-error.txt'
    try:
        st = path.stat()
        result = dict(_china_info(path, st.st_ino, st.st_mtime_ns, st.st_size))
    except FileNotFoundError:
        result = {'available': False, 'domains': 0, 'ipv4': 0, 'ipv6': 0, 'updated': 0}
    except (ValueError, OSError, TypeError, KeyError):
        return {'available': False, 'domains': 0, 'ipv4': 0, 'ipv6': 0, 'updated': 0,
                'error': 'The stored China snapshot is unreadable. Download it again.'}
    try:
        result['error'] = failure.read_text()[:240]
    except FileNotFoundError:
        pass
    except OSError:
        pass
    return result


def _youtube_files():
    current = STATE / 'youtube-rules.json.gz'
    return (STATE / 'youtube-rules-info.json', current) if current.is_file() else (
        YOUTUBE_BUNDLE / 'manifest.json', YOUTUBE_BUNDLE / 'current.json.gz')


def _netflix_files():
    current = STATE / 'netflix-rules.json.gz'
    return (STATE / 'netflix-rules-info.json', current) if current.is_file() else (
        NETFLIX_BUNDLE / 'manifest.json', NETFLIX_BUNDLE / 'current.json.gz')


def youtube_info():
    manifest_path, snapshot_path = _youtube_files()
    try:
        manifest_stat, snapshot_stat = manifest_path.stat(), snapshot_path.stat()
        result = dict(_youtube_info(manifest_path, manifest_stat.st_mtime_ns,
                                    snapshot_path, snapshot_stat.st_mtime_ns))
    except (OSError, ValueError, KeyError, TypeError):
        result = {'available': False, 'domains': 0, 'ipv4': 0, 'ipv6': 0, 'updated': 0}
    failure = STATE / 'youtube-rules-last-error.txt'
    if failure.is_file():
        result['error'] = failure.read_text()[:240]
    return result


@lru_cache(maxsize=2)
def _youtube_info(manifest_path, manifest_stamp, snapshot_path, snapshot_stamp):
    manifest = json.loads(manifest_path.read_bytes())
    raw = snapshot_path.read_bytes()
    _check_youtube(manifest, raw)
    result = {key: manifest[key] for key in ('domains', 'ipv4', 'ipv6', 'updated')}
    result['available'] = True
    return result


def netflix_info():
    manifest_path, snapshot_path = _netflix_files()
    try:
        manifest_stat, snapshot_stat = manifest_path.stat(), snapshot_path.stat()
        result = dict(_netflix_info(manifest_path, manifest_stat.st_mtime_ns,
                                    snapshot_path, snapshot_stat.st_mtime_ns))
    except (OSError, ValueError, KeyError, TypeError):
        result = {'available': False, 'domains': 0, 'ipv4': 0, 'ipv6': 0, 'updated': 0}
    failure = STATE / 'netflix-rules-last-error.txt'
    if failure.is_file():
        result['error'] = failure.read_text()[:240]
    return result


@lru_cache(maxsize=2)
def _netflix_info(manifest_path, manifest_stamp, snapshot_path, snapshot_stamp):
    manifest = json.loads(manifest_path.read_bytes())
    raw = snapshot_path.read_bytes()
    _check_netflix(manifest, raw)
    return {key: manifest[key] for key in ('domains', 'ipv4', 'ipv6', 'updated')} | {'available': True}


def _check_netflix(manifest, raw):
    if (not isinstance(manifest, dict) or manifest.get('format') != 1 or
            len(raw) != manifest.get('bytes') or
            hashlib.sha256(raw).hexdigest() != manifest.get('artifactSha256')):
        raise ValueError('The Netflix snapshot does not match its published manifest.')
    plain = _bounded_gzip(raw, 8 * 1024 * 1024)
    if hashlib.sha256(plain).hexdigest() != manifest.get('sha256'):
        raise ValueError('The Netflix snapshot failed its integrity check.')
    data = json.loads(plain)
    domains, networks = data['domains'], data['networks']
    if (not 200 <= len(domains) <= 100000 or len(domains) != manifest.get('domains') or
            not 40 <= len(networks) <= 100000 or len(networks) != len(set(networks)) or
            len(networks) != manifest.get('ipv4', 0) + manifest.get('ipv6', 0) or
            not all(isinstance(item, str) and DOMAIN.fullmatch(item) for item in domains)):
        raise ValueError('The Netflix snapshot has unexpected destinations.')
    ipv6 = 0
    for item in networks:
        net = ipaddress.ip_network(item, strict=True)
        if str(net) != item or not net.is_global:
            raise ValueError('The Netflix snapshot has an invalid IP range.')
        ipv6 += net.version == 6
    if ipv6 != manifest['ipv6']:
        raise ValueError('The Netflix snapshot address-family counts do not match.')
    return data


def update_netflix(config=None):
    failure = STATE / 'netflix-rules-last-error.txt'
    try:
        with urlopen(NETFLIX_SOURCE + 'manifest.json', timeout=25) as stream:
            if stream.geturl() != NETFLIX_SOURCE + 'manifest.json':
                raise ValueError('Unexpected Netflix manifest location.')
            manifest_raw = stream.read(65537)
        with urlopen(NETFLIX_SOURCE + 'current.json.gz', timeout=25) as stream:
            if stream.geturl() != NETFLIX_SOURCE + 'current.json.gz':
                raise ValueError('Unexpected Netflix snapshot location.')
            raw = stream.read(4 * 1024 * 1024 + 1)
        if len(manifest_raw) > 65536 or len(raw) > 4 * 1024 * 1024:
            raise ValueError('The Netflix snapshot is oversized.')
        manifest = json.loads(manifest_raw)
        data = _check_netflix(manifest, raw)
        if config is not None:
            assigned = [row for row in config.get('lists', []) if row.get('server') and row.get('enabled', True)]
            for row in assigned:
                if row.get('builtin') == 'netflix':
                    expanded = expand_lists({'lists': assigned}, netflix_snapshot=data)['lists']
                    list_store.check_overlap(expanded, row['id'])
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if shutil.disk_usage(STATE).free < 8 * 1024 * 1024 + 3 * len(raw):
            raise ValueError('Insufficient writable storage for the Netflix snapshot.')
        _install(STATE / 'netflix-rules-info.json', manifest_raw)
        _install(STATE / 'netflix-rules.json.gz', raw)
    except Exception as error:
        _install(failure, (str(error) or type(error).__name__).encode()[:240])
        raise
    failure.unlink(missing_ok=True)
    return netflix_info()


def _check_youtube(manifest, raw):
    if (not isinstance(manifest, dict) or manifest.get('format') != 1 or
            len(raw) != manifest.get('bytes') or
            hashlib.sha256(raw).hexdigest() != manifest.get('artifactSha256')):
        raise ValueError('The YouTube snapshot does not match its published manifest.')
    plain = _bounded_gzip(raw, 8 * 1024 * 1024)
    if hashlib.sha256(plain).hexdigest() != manifest.get('sha256'):
        raise ValueError('The YouTube snapshot failed its integrity check.')
    data = json.loads(plain)
    expected = {'youtube.com', 'youtu.be', 'youtube-nocookie.com', 'googlevideo.com',
                'ytimg.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'yt3.ggpht.com'}
    domains, networks = data['domains'], data['networks']
    if (set(domains) != expected or len(domains) != manifest.get('domains') or
            not 32000 <= len(networks) <= 100000 or len(networks) != len(set(networks)) or
            len(networks) != manifest.get('ipv4', 0) + manifest.get('ipv6', 0)):
        raise ValueError('The YouTube snapshot has unexpected destinations.')
    ipv6 = 0
    for item in networks:
        net = ipaddress.ip_network(item, strict=True)
        if str(net) != item or not net.is_global:
            raise ValueError('The YouTube snapshot has an invalid IP range.')
        ipv6 += net.version == 6
    if ipv6 != manifest['ipv6']:
        raise ValueError('The YouTube snapshot address-family counts do not match.')
    return data


def update_youtube(config=None):
    failure = STATE / 'youtube-rules-last-error.txt'
    try:
        with urlopen(YOUTUBE_SOURCE + 'manifest.json', timeout=25) as stream:
            if stream.geturl() != YOUTUBE_SOURCE + 'manifest.json':
                raise ValueError('Unexpected YouTube manifest location.')
            manifest_raw = stream.read(65537)
        with urlopen(YOUTUBE_SOURCE + 'current.json.gz', timeout=25) as stream:
            if stream.geturl() != YOUTUBE_SOURCE + 'current.json.gz':
                raise ValueError('Unexpected YouTube snapshot location.')
            raw = stream.read(4 * 1024 * 1024 + 1)
        if len(manifest_raw) > 65536 or len(raw) > 4 * 1024 * 1024:
            raise ValueError('The YouTube snapshot is oversized.')
        manifest = json.loads(manifest_raw)
        data = _check_youtube(manifest, raw)
        if config is not None:
            assigned = [row for row in config.get('lists', []) if row.get('server') and row.get('enabled', True)]
            for row in assigned:
                if row.get('builtin') == 'youtube':
                    expanded = expand_lists({'lists': assigned}, youtube_snapshot=data)['lists']
                    list_store.check_overlap(expanded, row['id'])
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if shutil.disk_usage(STATE).free < 8 * 1024 * 1024 + 3 * len(raw):
            raise ValueError('Insufficient writable storage for the YouTube snapshot.')
        _install(STATE / 'youtube-rules-info.json', manifest_raw)
        _install(STATE / 'youtube-rules.json.gz', raw)
    except Exception as error:
        _install(failure, (str(error) or type(error).__name__).encode()[:240])
        raise
    failure.unlink(missing_ok=True)
    return youtube_info()


def update_china(config=None, manifest_raw=None, raw=None):
    failure = STATE / 'china-rules-last-error.txt'
    try:
        if manifest_raw is None and raw is None:
            manifest_raw = _fetch_china('manifest.json', 65536)
            raw = _fetch_china('current.json.gz', 4 * 1024 * 1024)
        if not isinstance(manifest_raw, bytes) or len(manifest_raw) > 65536 or not isinstance(raw, bytes) or len(raw) > 4 * 1024 * 1024:
            raise ValueError('Invalid China snapshot upload size.')
        manifest = json.loads(manifest_raw)
        counts = _check_china(manifest, raw)
        # Keep enough overlay for an atomic replacement and later settings writes.
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if shutil.disk_usage(STATE).free < 8 * 1024 * 1024 + 3 * len(raw):
            raise ValueError('Insufficient writable storage for the China snapshot. Free at least 8 MiB plus three times the download size.')
        if config is not None:
            assigned = [row for row in config.get('lists', []) if row.get('enabled', True) and row.get('server')]
            managed = [row for row in assigned if row.get('builtin') == 'china']
            if managed and len(assigned) > 1:
                snapshot = json.loads(_bounded_gzip(raw, 24 * 1024 * 1024))
                rows = expand_lists({'lists': assigned}, snapshot)['lists']
                for row in managed:
                    list_store.check_overlap(rows, row['id'])
        info = {'available': True, **counts, 'updated': int(manifest.get('updated', 0))}
        for key in ('geoDomains', 'geoNetworks', 'regexSuffixDomains', 'unsupportedGeoRules', 'nextUpdateAt'):
            if type(manifest.get(key)) is int and manifest[key] >= 0:
                info[key] = manifest[key]
        if isinstance(manifest.get('sources'), list):
            info['sources'] = [{'url': source['url'], 'entries': source['entries']}
                               for source in manifest['sources'] if isinstance(source, dict)
                               and isinstance(source.get('url'), str) and type(source.get('entries')) is int]
        # The snapshot is the commit point. Old snapshots ignore sidecars with a different digest.
        _install(STATE / 'china-rules-info.json', _encode(dict(info, digest=manifest['artifactSha256'])))
        _install(STATE / 'china-rules.json.gz', raw)
    except Exception as error:
        try:
            _install(failure, (str(error) or type(error).__name__).encode()[:240])
        except OSError:
            pass
        raise
    try:
        failure.unlink(missing_ok=True)
    except OSError:
        pass
    return info


def import_china(config, args):
    manifest = args.get('manifest')
    snapshot = args.get('snapshot')
    if not isinstance(manifest, str) or len(manifest.encode()) > 65536 or not isinstance(snapshot, str) or len(snapshot) > 6 * 1024 * 1024:
        raise ValueError('Invalid browser-assisted China snapshot.')
    try:
        raw = base64.b64decode(snapshot, validate=True)
    except binascii.Error as error:
        raise ValueError('Invalid browser-assisted China snapshot encoding.') from error
    return update_china(config, manifest.encode(), raw)


def expand_lists(config, snapshot=None, youtube_snapshot=None, netflix_snapshot=None, static_override=None):
    rows = config.get('lists', [])
    expanded = []
    for stored in rows:
        row = list_store.content(stored, STATE)
        if row.get('builtin') == 'china':
            if snapshot is None:
                path = STATE / 'china-rules.json.gz'
                if not path.is_file():
                    if row.get('server') and row.get('enabled', True):
                        raise ValueError('Download China Rules before assigning this managed list.')
                    expanded.append(row)
                    continue
                snapshot = json.loads(_bounded_gzip(path.read_bytes(), 24 * 1024 * 1024))
            row = list_store.apply_managed_edits(row, [*row.get('domains', []), *snapshot['domains']],
                                                [*row.get('cidrs', []), *snapshot['networks']])
        elif row.get('builtin') == 'youtube':
            if youtube_snapshot is None:
                _, path = _youtube_files()
                if not path.is_file():
                    if row.get('server') and row.get('enabled', True):
                        raise ValueError('Get YouTube rules before assigning this managed list.')
                    expanded.append(row)
                    continue
                youtube_snapshot = json.loads(_bounded_gzip(path.read_bytes(), 8 * 1024 * 1024))
            row = list_store.apply_managed_edits(row, [*row.get('domains', []), *youtube_snapshot['domains']],
                                                [*row.get('cidrs', []), *youtube_snapshot['networks']])
        elif row.get('builtin') in STATIC_DIGESTS:
            bundled = (static_override or {}).get(row['builtin']) or static_rules(row['builtin'])
            row = list_store.apply_managed_edits(row, [*row.get('domains', []), *bundled['domains']],
                                                [*row.get('cidrs', []), *bundled['cidrs']])
        elif row.get('builtin') == 'netflix':
            if netflix_snapshot is None:
                _, path = _netflix_files()
                if not path.is_file():
                    if row.get('server') and row.get('enabled', True):
                        raise ValueError('Get Netflix rules before assigning this managed list.')
                    expanded.append(row)
                    continue
                netflix_snapshot = json.loads(_bounded_gzip(path.read_bytes(), 8 * 1024 * 1024))
            row = list_store.apply_managed_edits(row, [*row.get('domains', []), *netflix_snapshot['domains']],
                                                [*row.get('cidrs', []), *netflix_snapshot['networks']])
        expanded.append(row)
    return {**config, 'lists': expanded}


def status(config):
    return {'tailscale': tailscale_status(), 'relay': relay.status(config), 'china': china_info(),
            'youtube': youtube_info(), 'netflix': netflix_info()}


def router_address():
    """Read the router's WAN IP without using a browser or a saved VPN route."""
    def interface(name):
        return _json_command('ubus', 'call', 'network.interface.' + name, 'status', timeout=2)

    def ipv4(info):
        for row in info.get('ipv4-address', []):
            try:
                return str(ipaddress.IPv4Address(row['address']))
            except (KeyError, ValueError, TypeError):
                continue
        return ''

    local = ipv4(interface('lan'))
    wan = interface('wan')
    address = ipv4(wan)
    if address and ipaddress.IPv4Address(address).is_global:
        return {'address': address, 'scope': 'public'}
    if address and shutil.which('curl'):
        try:
            response = subprocess.run(
                ['curl', '-4', '--fail', '--silent', '--show-error', '--max-time', '3',
                 '--interface', address, '--noproxy', '*', 'https://api.ipify.org'],
                capture_output=True, text=True, timeout=4, check=True)
            candidate = response.stdout.strip()
            if ipaddress.IPv4Address(candidate).is_global:
                return {'address': candidate, 'scope': 'public'}
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return {'address': local, 'scope': 'local'}


def _selected(config, keys):
    return {name: config[name] for name in keys if name in config}


def _route_ids(policy):
    rows = [policy.get('network', {}), policy.get('default_connection', {}), policy.get('tailscale_network', {}),
            *policy.get('devices', []), *policy.get('lists', [])]
    ids = {row[key] for row in rows for key in ('server', 'backup', 'backup_server')
            if isinstance(row.get(key), str) and row[key] not in ('', 'direct', 'blocked', 'bypass', 'wan')}
    for group in policy.get('groups', []):
        ids.discard(group.get('id'))
        ids.update(member for member in group.get('servers', []) if isinstance(member, str))
    return ids


def _route_fingerprints(policy, config, key):
    servers = {row['id']: row for row in config.get('servers', [])}
    manifest = {}
    for server_id in sorted(_route_ids(policy)):
        if server_id not in servers:
            raise ValueError('A routing policy refers to a missing saved server.')
        # Include private identity fields only as an authenticated digest in the export.
        server = {k: v for k, v in servers[server_id].items() if k not in ('name', 'enabled')}
        manifest[server_id] = _sign(key, 'server', server)
    return manifest


def _interfaces(policy):
    names = set(policy.get('network', {}).get('interfaces', []))
    names.update(row['interface'] for row in policy.get('devices', []) if row.get('interface'))
    tail = policy.get('tailscale_network', {})
    if tail.get('enabled') or tail.get('server'):
        names.add('tailscale0')
    devices = {}
    for name in sorted(names):
        if name == 'tailscale0':
            device = 'tailscale0' if Path('/sys/class/net/tailscale0').is_dir() else ''
        else:
            current = _json_command('ubus', 'call', 'network.interface.' + name, 'status')
            device = current.get('device') or current.get('l3_device')
        if not device:
            raise ValueError('Routing interface ' + name + ' is unavailable.')
        devices[name] = device
    return devices


def _signed(key, kind, payload):
    result = {'format': 'blankvpn-istoreos-' + kind, 'version': 1, 'payload': copy.deepcopy(payload)}
    result['signature'] = _sign(key, 'backup', result)
    return result


def _verified(key, envelope, kind):
    if (not isinstance(envelope, dict) or set(envelope) != {'format', 'version', 'payload', 'signature'}
            or envelope['format'] != 'blankvpn-istoreos-' + kind or envelope['version'] != 1):
        raise ValueError('Unsupported iStoreOS backup format.')
    plain = {k: v for k, v in envelope.items() if k != 'signature'}
    if not isinstance(envelope['signature'], str) or not hmac.compare_digest(_sign(key, 'backup', plain), envelope['signature']):
        raise ValueError('The backup was changed or belongs to another router.')
    return envelope['payload']


def _crypto():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as exc:
        raise ValueError('Install python3-cryptography to use encrypted private backups.') from exc
    return AESGCM


def _derive(password, salt):
    if not isinstance(password, str) or not 12 <= len(password) <= 1024:
        raise ValueError('Use a backup passphrase between 12 and 1024 characters.')
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, KDF_ROUNDS, dklen=32)


def _seal(signed, password):
    if not isinstance(password, str) or not 16 <= len(password) <= 256:
        raise ValueError('Use a backup password between 16 and 256 characters for a new export.')
    aes = _crypto()
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    raw = _encode(signed)
    if len(raw) > MAX_BACKUP:
        raise ValueError('Private data exceeds the backup size limit.')
    packed = aes(_derive(password, salt)).encrypt(nonce, gzip.compress(raw), b'blankvpn-istoreos-private:v1')
    return dict(format='blankvpn-istoreos-encrypted', version=1,
                salt=base64.b64encode(salt).decode(), nonce=base64.b64encode(nonce).decode(),
                data=base64.b64encode(packed).decode())


def _open(envelope, password):
    aes = _crypto()
    from cryptography.exceptions import InvalidTag
    if (not isinstance(envelope, dict) or set(envelope) != {'format', 'version', 'salt', 'nonce', 'data'}
            or envelope['format'] != 'blankvpn-istoreos-encrypted' or envelope['version'] != 1):
        raise ValueError('Unsupported encrypted backup format.')
    try:
        salt, nonce, data = [base64.b64decode(envelope[k], validate=True) for k in ('salt', 'nonce', 'data')]
    except (ValueError, TypeError) as exc:
        raise ValueError('Invalid encrypted backup encoding.') from exc
    if len(salt) != 16 or len(nonce) != 12 or len(data) < 16:
        raise ValueError('Invalid encrypted backup.')
    try:
        packed = aes(_derive(password, salt)).decrypt(nonce, data, b'blankvpn-istoreos-private:v1')
    except InvalidTag as exc:
        raise ValueError('Incorrect passphrase or damaged encrypted backup.') from exc
    return json.loads(_bounded_gzip(packed, MAX_BACKUP))


def _provider_sessions():
    directory = STATE / 'providers'
    if not directory.exists():
        return {}
    if directory.is_symlink() or directory.stat().st_mode & 0o077:
        raise ValueError('The provider session directory must be private.')
    sessions = {}
    total = 0
    for path in sorted(directory.iterdir()):
        if not SESSION_NAME.fullmatch(path.name):
            continue
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
            raise ValueError('A provider session file has unsafe permissions.')
        total += path.stat().st_size
        if total > MAX_BACKUP or len(sessions) >= 256:
            raise ValueError('Saved sessions exceed the backup limit.')
        value = json.loads(path.read_bytes())
        if not isinstance(value, dict):
            raise ValueError('A provider session file contains invalid data.')
        sessions[path.name] = value
    return sessions


def recover_private(config):
    # The atomic config file is the commit record. Replay an interrupted restore
    # idempotently before the service accepts another configuration operation.
    journal = STATE / 'private-restore-pending.json'
    if not journal.exists():
        return
    if journal.is_symlink() or journal.stat().st_mode & 0o077:
        raise ValueError('The private restore journal has unsafe permissions.')
    pending = _verified(_key(), json.loads(journal.read_bytes()), 'journal')
    if config.get('_private_restore_id') == pending['id']:
        directory = STATE / 'providers'
        existing = _provider_sessions()
        for name, value in pending['sessions'].items():
            if not SESSION_NAME.fullmatch(name) or not isinstance(value, dict):
                raise ValueError('Unsupported provider session in the restore journal.')
            _install(directory / name, _encode(value))
        for name in existing.keys() - pending['sessions'].keys():
            (directory / name).unlink()
        if directory.exists():
            fd = os.open(str(directory), os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    journal.unlink()


def _export(config, private, args):
    key = _key(create=True)
    if private:
        private_data = {'settings': _selected(config, PRIVATE), 'sessions': _provider_sessions()}
        backup = _seal(_signed(key, 'private', private_data), args.get('password'))
    else:
        policy = _selected(config, POLICY)
        if "lists" in policy:
            policy["lists"] = [list_store.content(row, STATE) for row in policy["lists"]]
        backup = _signed(key, 'routing', {'settings': policy, 'routes': _route_fingerprints(policy, config, key),
                                          'interfaces': _interfaces(policy)})
    if len(_encode(backup)) > (MAX_BACKUP if private else MAX_ROUTING_BACKUP):
        raise ValueError('Backup exceeds the size limit.')
    return {'backup': backup}


def _restore(config, private, args, preview):
    if config.get('enabled') or any(config.get(scope, {}).get('enabled') for scope in ('network', 'tailscale_network')):
        raise ValueError('Disable routing before previewing or restoring a backup.')
    key = _key()
    envelope = args.get('backup')
    if len(_encode(envelope)) > (MAX_BACKUP if private else MAX_ROUTING_BACKUP):
        raise ValueError('Backup exceeds the size limit.')
    if private:
        data = _verified(key, _open(envelope, args.get('password')), 'private')
        patch = data['settings']
        current_sessions = _provider_sessions()
        if not isinstance(data['sessions'], dict) or any(not SESSION_NAME.fullmatch(name) or not isinstance(value, dict)
                                                        for name, value in data['sessions'].items()):
            raise ValueError('Backup contains an unsupported provider session.')
        fields = PRIVATE
        # An old catalog must still contain every exit currently used by routing policies.
        _route_fingerprints(_selected(config, POLICY), patch, key)
        summary = {'servers': len(patch.get('servers', [])), 'subscriptions': len(patch.get('subscriptions', [])),
                   'provider_records': len(data['sessions'])}
    else:
        payload = _verified(key, envelope, 'routing')
        patch = payload['settings']
        fields = POLICY
        if payload['routes'] != _route_fingerprints(patch, config, key):
            raise ValueError('A saved server used by this backup has changed.')
        if payload['interfaces'] != _interfaces(patch):
            raise ValueError('A routing interface used by this backup has changed.')
        summary = {'devices': len(patch.get('devices', [])), 'lists': len(patch.get('lists', [])),
                   'interfaces': list(payload['interfaces']), 'servers': len(payload['routes'])}
    if not isinstance(patch, dict) or set(patch).difference(fields):
        raise ValueError('Backup contains unsupported configuration fields.')
    confirmation = _sign(key, 'confirm', [_sign(key, 'file', envelope), _sign(key, 'current', config),
                                          _sign(key, 'sessions', current_sessions) if private else ''])
    if preview:
        return {'summary': summary, 'confirmation': confirmation}
    provided = args.get('confirmation')
    if not isinstance(provided, str) or not hmac.compare_digest(confirmation, provided):
        raise ValueError('Preview the backup again. The backup or router configuration has changed.')
    for field in fields:
        config.pop(field, None)
    config.update(copy.deepcopy(patch))
    config.setdefault('default_connection', {'mode': 'off', 'server': '', 'kill_switch': False})
    config['enabled'] = False
    for scope in ('network', 'tailscale_network'):
        if scope in config:
            config[scope]['enabled'] = False
    if private:
        config['_private_restore_id'] = secrets.token_hex(16)
        journal = {'id': config['_private_restore_id'], 'sessions': data['sessions']}
        _install(STATE / 'private-restore-pending.json', _encode(_signed(key, 'journal', journal)))
    return {'summary': summary}


ACTIONS = {'relay_save', 'tailscale_advertise', 'china_update', 'backup_export', 'backup_preview', 'backup_restore',
           'private_export', 'private_preview', 'private_restore'}


def action(config, name, args):
    if name == 'relay_save':
        return relay.configure(config, args)
    if name == 'tailscale_advertise':
        return _advertise(args.get('enabled'))
    if name == 'china_update':
        return update_china(config)
    if name not in ACTIONS:
        raise ValueError('Unknown extra action.')
    private = name.startswith('private_')
    if name.endswith('_export'):
        return _export(config, private, args)
    return _restore(config, private, args, name.endswith('_preview'))

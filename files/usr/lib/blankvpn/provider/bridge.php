<?php
declare(strict_types=1);
namespace OPNsense\BlankVpn;

use DomainException;
use RuntimeException;
use Throwable;

require_once __DIR__ . '/Mullvad.php';
require_once __DIR__ . '/Ivpn.php';
require_once __DIR__ . '/MystVpn.php';
require_once __DIR__ . '/VpnProviders.php';
require_once __DIR__ . '/OpenVpnConfig.php';
require_once __DIR__ . '/Urnetwork.php';

final class Policy
{
    public const STATE_DIR = '/etc/blankvpn/providers';

    public static function stateDirectory(): void
    {
        $dir = self::STATE_DIR;
        if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new RuntimeException('Cannot create the private VPN provider directory.');
        }
        if (is_link($dir) || (fileperms($dir) & 0077) !== 0) {
            throw new RuntimeException('The VPN provider directory must be private.');
        }
    }

    public static function writeState(string $name, string $data): void
    {
        self::stateDirectory();
        if (basename($name) !== $name) throw new RuntimeException('Invalid provider state filename.');
        $tmp = tempnam(self::STATE_DIR, '.write-');
        if ($tmp === false) throw new RuntimeException('Cannot save VPN credentials.');
        try {
            if (file_put_contents($tmp, $data) !== strlen($data) || !rename($tmp, self::STATE_DIR . '/' . $name)) {
                throw new RuntimeException('Cannot save VPN credentials.');
            }
        } finally {
            if (is_file($tmp)) unlink($tmp);
        }
    }

    public static function contains(string $network, string $ip): bool
    {
        [$addr, $bits] = explode('/', $network);
        $mask = -1 << (32 - (int)$bits);
        return (ip2long($ip) & $mask) === (ip2long($addr) & $mask);
    }
}

final class Resolver
{
    public static function command(array $argv): string
    {
        $proc = proc_open($argv, [['file','/dev/null','r'], ['pipe','w'], ['file','/dev/null','w']], $pipes);
        if (!is_resource($proc)) throw new RuntimeException('Router utility is unavailable.');
        $out = stream_get_contents($pipes[1], 16384);
        fclose($pipes[1]);
        if (proc_close($proc) !== 0 || $out === false) throw new RuntimeException('Router utility failed.');
        return $out;
    }
}

final class WireGuard
{
    public static function preflight(string $endpoint): void
    {
        $route = Resolver::command(['/sbin/ip', '-4', 'route', 'get', $endpoint]);
        if (!preg_match('/\bdev\s+([^\s]+)/', $route, $m) || preg_match('/^(?:lo$|bv|wg|tun|tailscale)/', $m[1])) {
            throw new DomainException('The VPN endpoint must be reachable over the router uplink.');
        }
    }
}

function catalogue(string $provider, array $args, Mullvad $mullvad, Ivpn $ivpn, MystVpn $myst, VpnProviders $other, array $auth): array
{
    $country = $args['country'] ?? '';
    $refresh = (bool)($args['refresh'] ?? false);
    if ($provider === 'mullvad') {
        $result = $mullvad->relays($refresh);
        $rows = [];
        foreach ($result['relays'] as $r) {
            if (!$r['active'] || ($country !== '' && strcasecmp($country, $r['countryCode']) !== 0)) continue;
            $rows[$r['id']] = $r + ['name' => $r['country'] . ' · ' . $r['city'] . ' · ' . $r['hostname']];
        }
        if (!$rows && $result['error']) throw new RuntimeException($result['error']);
        return $rows;
    }
    if ($provider === 'mysterium') {
        $result = $myst->locations($args['ipType'] ?? 'hosting', $refresh);
        if (!$result['locations'] && $result['error']) throw new RuntimeException($result['error']);
        return array_column($result['locations'], null, 'id');
    }
    if ($provider === 'ivpn') return $ivpn->servers($country);
    return $other->servers($provider, $auth, $country);
}

function tunnelProfile(array $identity, array $relay): array
{
    return ['name' => $relay['name'], 'profile' => ['privateKey' => $identity['privateKey'],
        'accountBinding' => $identity['accountBinding'] ?? '', 'address' => $identity['address'],
        'address6' => $identity['address6'] ?? '', 'dns' => $identity['dns'], 'publicKey' => $relay['publicKey'],
        'host' => $relay['ipv4'], 'port' => (int)$relay['port'], 'keepalive' => 25]];
}

function dispatch(string $verb, array $a): array
{
    if (str_starts_with($verb, 'urnetwork_')) {
        $ur = new Urnetwork('router');
        return match ($verb) {
            'urnetwork_status' => $ur->status(),
            'urnetwork_login' => $ur->login((string)($a['key'] ?? '')),
            'urnetwork_logout' => $ur->logout(),
            'urnetwork_locations' => $ur->locations((string)($a['query'] ?? '')),
            'urnetwork_proxies' => $ur->proxies(),
            'urnetwork_import' => $ur->import((string)($a['id'] ?? ''), (string)($a['protocol'] ?? 'https')),
            'urnetwork_create' => $ur->create((string)($a['location'] ?? ''), (string)($a['name'] ?? ''),
                (string)($a['mode'] ?? 'auto'), (string)($a['protocol'] ?? 'https')),
            'urnetwork_tunnel' => !empty($a['existing'])
                ? $ur->tunnelFromExisting((string)$a['existing'])
                : $ur->createTunnel((string)($a['location'] ?? ''), (string)($a['name'] ?? ''), (string)($a['mode'] ?? 'auto')),
            default => throw new DomainException('Unknown URnetwork operation.'),
        };
    }
    $provider = VpnProviders::validate($a['provider'] ?? 'other');
    $user = 'router';
    $mullvad = new Mullvad();
    $ivpn = new Ivpn($user);
    $myst = new MystVpn($user);
    $other = new VpnProviders();
    if ($verb === 'vpn_import') {
        if ($a['type'] === 'wireguard') return $mullvad->parseConfig($a['config'], $a['dns'] ?? '', $provider === 'proton');
        if ($a['type'] !== 'openvpn') throw new DomainException('Select WireGuard or OpenVPN.');
        return isset($a['manual']) ? OpenVpnConfig::manual(OpenVpnConfig::providerDefaults($provider, $a['manual']))
            : OpenVpnConfig::parse($a['config'], array_intersect_key($a, array_flip(['dns','username','password','port'])), $provider);
    }
    Policy::stateDirectory();
    if ($verb === 'provider_status') {
        if ($provider === 'mullvad') return ['authenticated' => $mullvad->hasSavedAccount($user)];
        if ($provider === 'ivpn') return $ivpn->authStatus(!empty($a['refresh']));
        if ($provider === 'mysterium') return $myst->authStatus();
        return ['authenticated' => in_array($provider, VpnProviders::LOGIN_PROVIDERS, true) && $other->hasSaved($provider, $user)];
    }
    if ($verb === 'provider_login') {
        if ($provider === 'ivpn') return $ivpn->login($a['secret'], $a['confirmation'] ?? '');
        if ($provider === 'mysterium') return $myst->beginAuth();
        if ($provider === 'mullvad') {
            $account = $mullvad->account($a['secret']);
            $mullvad->saveAccount($user, $a['secret']);
            return ['authenticated' => true, 'account' => $account];
        }
        $creds = array_intersect_key($a, array_flip(['secret','username']));
        $other->authenticate($provider, $creds);
        $other->save($provider, $user, $creds);
        return ['authenticated' => true];
    }
    if ($verb === 'provider_poll' && $provider === 'mysterium') return $myst->pollAuth();
    if ($verb === 'provider_logout') {
        match ($provider) {
            'mullvad' => $mullvad->saveAccount($user, null),
            'ivpn' => $ivpn->logout(),
            'mysterium' => $myst->logout(),
            default => $other->save($provider, $user, null),
        };
        return ['authenticated' => false];
    }
    if (!in_array($verb, ['provider_servers','provider_add','provider_add_many'], true)) throw new DomainException('Unknown provider operation.');
    $auth = [];
    if (in_array($provider, VpnProviders::LOGIN_PROVIDERS, true)) {
        $credentials = $other->saved($provider, $user);
        if (!$credentials) throw new DomainException('Sign in before choosing a server.');
        $auth = $other->authenticate($provider, $credentials);
    }
    $catalog = catalogue($provider, $a, $mullvad, $ivpn, $myst, $other, $auth);
    if ($verb === 'provider_servers') {
        $list = [];
        foreach ($catalog as $id => $row) {
            $list[] = ['id' => (string)$id, 'name' => $row['name'], 'country' => $row['country'] ?? $row['countryCode'] ?? '',
                'city' => $row['city'] ?? ''];
        }
        return ['servers' => $list];
    }
    $bulk = $verb === 'provider_add_many';
    if ($bulk) {
        $ids = $a['server_ids'] ?? [];
        if ($provider !== 'mullvad' || count($ids) < 1 || count($ids) > 1024) throw new DomainException('Select up to 1024 Mullvad servers.');
        foreach ($ids as $id) if (!isset($catalog[$id])) throw new DomainException('Refresh the list. One of the selected servers is no longer available.');
    }
    $id = $bulk ? $ids[0] : ($a['server_id'] ?? '');
    $r = $catalog[$id] ?? null;
    if (!$r) throw new DomainException('Select an available server from the provider catalog.');
    if ($provider === 'mysterium') {
        $wg = $myst->provision($r['countryCode'], $r['ipType'], $r['region'], $a['dns'] ?? '');
        return ['name' => $r['name'], 'profile' => $wg];
    }
    if ($provider === 'ivpn') {
        [$identity, $r] = $ivpn->configuration($id, $a['country'] ?? '');
    } elseif ($provider === 'mullvad') {
        $account = $mullvad->savedAccount($user);
        if (!$account) throw new DomainException('Sign in to Mullvad before adding a server.');
        $port = (int)($a['port'] ?? 51820);
        if (!in_array($port, Mullvad::WIREGUARD_PORTS, true)) throw new DomainException('Select Mullvad port 51820 or 53.');
        $r['port'] = $port;
        // Retain the upstream registration record to reuse one slot for this router.
        $token = $mullvad->tokenForRecovery($account);
        if (isset($a['expected_binding'])) $mullvad->verifyBindingWithToken($token, $a['expected_binding']);
        $identity = $mullvad->registerRouterWithToken($token, $id);
        if ($bulk) {
            $profiles = [];
            foreach ($ids as $selected) {
                $relay = $catalog[$selected];
                $relay['port'] = $port;
                $profiles[$selected] = tunnelProfile($identity, $relay);
            }
            return ['profiles' => $profiles];
        }
    } else {
        [$identity, $r] = $other->configuration($provider, $auth, $id, $r);
    }
    return tunnelProfile($identity, $r);
}

if (PHP_SAPI !== 'cli') exit(1);
umask(0077);
try {
    [$verb, $args] = json_decode(stream_get_contents(STDIN, 524288), true, 64, JSON_THROW_ON_ERROR);
    echo json_encode(['result' => dispatch($verb, $args)], JSON_THROW_ON_ERROR);
} catch (Throwable $error) {
    echo json_encode(['error' => $error instanceof DomainException || $error instanceof RuntimeException ||
        $error instanceof \InvalidArgumentException ? $error->getMessage() : 'Invalid provider request.'], JSON_INVALID_UTF8_SUBSTITUTE);
    exit(1);
}

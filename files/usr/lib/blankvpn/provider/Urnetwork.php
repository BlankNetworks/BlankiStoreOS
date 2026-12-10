<?php
declare(strict_types=1);
namespace OPNsense\BlankVpn;

use DomainException;
use RuntimeException;

/** URnetwork Operator API: hosted HTTPS proxies and WireGuard profiles. */
final class Urnetwork
{
    private const BASE = 'https://api.bringyour.com';
    private string $user;

    public function __construct(string $user) { $this->user = $user; }

    private function path(): string
    {
        return Policy::STATE_DIR . '/urnetwork-' . hash('sha256', $this->user) . '.json';
    }

    private function savedKey(): ?string
    {
        $path = $this->path();
        if (!file_exists($path) && !is_link($path)) return null;
        Policy::stateDirectory();
        $mode = @fileperms($path);
        if (is_link($path) || !is_file($path) || $mode === false || ($mode & 0077) !== 0) {
            throw new RuntimeException('Saved URnetwork credentials have unsafe permissions.');
        }
        $data = json_decode((string)file_get_contents($path, false, null, 0, 4096), true);
        if (!is_array($data) || !is_string($data['apiKey'] ?? null)) {
            throw new RuntimeException('Saved URnetwork credentials could not be read.');
        }
        return $data['apiKey'];
    }

    public function status(): array { return ['authenticated' => $this->savedKey() !== null]; }

    public function login(string $key): array
    {
        $key = trim($key);
        if (!preg_match('/^urn_[A-Za-z0-9_-]{16,512}$/D', $key)) {
            throw new DomainException('Enter the complete URnetwork API key from your account.');
        }
        self::request('GET', '/network/proxies', null, $key);
        Policy::writeState(basename($this->path()), json_encode(['apiKey' => $key], JSON_THROW_ON_ERROR));
        return ['authenticated' => true];
    }

    public function logout(): array
    {
        $path = $this->path();
        if (is_link($path)) throw new RuntimeException('Saved URnetwork credentials have unsafe permissions.');
        if (is_file($path) && !@unlink($path)) throw new RuntimeException('Could not remove the URnetwork API key.');
        return ['authenticated' => false];
    }

    private function key(): string
    {
        return $this->savedKey() ?? throw new DomainException('Save a URnetwork API key first.');
    }

    public function locations(string $query): array
    {
        $query = trim($query);
        if (strlen($query) > 64 || preg_match('/[\x00-\x1f\x7f]/', $query)) {
            throw new DomainException('Enter a location search of up to 64 characters.');
        }
        $data = self::request('POST', '/network/find-provider-locations', ['query' => $query]);
        $rows = [];
        foreach (($data['locations'] ?? []) as $item) {
            if (!is_array($item) || !self::uuid($item['location_id'] ?? '') ||
                !in_array($item['location_type'] ?? '', ['country', 'region', 'city'], true)) continue;
            $rows[] = ['id' => $item['location_id'], 'name' => (string)($item['name'] ?? ''),
                'type' => $item['location_type'], 'city' => (string)($item['city'] ?? ''),
                'country' => (string)($item['country'] ?? ''),
                'region' => (string)($item['region'] ?? ''), 'providers' => (int)($item['provider_count'] ?? 0)];
            if (count($rows) >= 150) break;
        }
        return ['locations' => $rows];
    }

    public function proxies(): array
    {
        $data = self::request('GET', '/network/proxies', null, $this->key());
        $rows = [];
        $pro = !empty($data['plan']['pro']);
        $enforced = !empty($data['plan']['pro_features_enforced']);
        foreach (($data['clients'] ?? []) as $item) {
            if (!is_array($item) || !self::uuid($item['client_id'] ?? '') ||
                empty($item['proxy_client']['https_proxy_url'])) continue;
            $rows[] = ['id' => $item['client_id'],
                'name' => substr((string)(($item['description'] ?? '') ?: ($item['device_name'] ?? 'URnetwork connection')), 0, 80),
                'wireguard' => is_array($item['proxy_client']['wg_config'] ?? null) && ($pro || !$enforced),
                'socks5' => !empty($item['proxy_client']['socks_proxy_url']) &&
                    !empty($item['proxy_client']['auth_token']) && ($pro || !$enforced)];
        }
        return ['proxies' => $rows, 'hostedCount' => count($data['clients'] ?? []),
            'pro' => $pro, 'proFeaturesEnforced' => $enforced];
    }

    public function import(string $id, string $protocol = 'https'): array
    {
        if (!self::uuid($id)) throw new DomainException('Choose a URnetwork proxy from the account list.');
        $data = self::request('GET', '/network/proxies', null, $this->key());
        foreach (($data['clients'] ?? []) as $item) {
            if (($item['client_id'] ?? '') === $id) {
                return self::proxyEndpoint($item['proxy_client'] ?? [],
                    (string)(($item['description'] ?? '') ?: ($item['device_name'] ?? 'URnetwork proxy')), $protocol,
                    !empty($data['plan']['pro']) || empty($data['plan']['pro_features_enforced']));
            }
        }
        throw new DomainException('This hosted HTTPS proxy is no longer available in the URnetwork account.');
    }

    public function create(string $locationId, string $name, string $mode = 'auto', string $protocol = 'https'): array
    {
        if (!in_array($protocol, ['https', 'socks5'], true)) throw new DomainException('Choose HTTPS or SOCKS5.');
        $data = $this->createConnection($locationId, $name, $mode, false, $protocol === 'socks5');
        return self::proxyEndpoint($data['proxy_config_result'] ?? [], trim($name), $protocol);
    }

    public function createTunnel(string $locationId, string $name, string $mode = 'auto'): array
    {
        $data = $this->createConnection($locationId, $name, $mode, true, false);
        return self::tunnelResult($data['proxy_config_result']['wg_config']['config'] ?? null, trim($name));
    }

    public function tunnelFromExisting(string $id): array
    {
        if (!self::uuid($id)) throw new DomainException('Choose an existing URnetwork connection.');
        $data = self::request('GET', '/network/proxies', null, $this->key());
        if (!empty($data['plan']['pro_features_enforced']) && empty($data['plan']['pro'])) {
            throw new DomainException('URnetwork requires Pro for hosted WireGuard on this account.');
        }
        foreach (($data['clients'] ?? []) as $item) {
            if (!is_array($item) || ($item['client_id'] ?? '') !== $id) continue;
            if (!is_array($item['proxy_client']['wg_config'] ?? null)) {
                throw new DomainException('This hosted connection is HTTPS-only. URnetwork cannot add WireGuard to it. Remove it manually on URnetwork to free a slot, or use a plan that allows another hosted connection.');
            }
            $issued = self::request('POST', '/network/proxy/wg-config',
                ['client_id' => $id, 'revoke_previous' => false], $this->key());
            $name = (string)(($item['description'] ?? '') ?: ($item['device_name'] ?? 'URnetwork VPN'));
            return self::tunnelResult($issued['wg_config']['config'] ?? null, $name);
        }
        throw new DomainException('The selected URnetwork connection is no longer available. Refresh connections.');
    }

    private static function tunnelResult(mixed $config, string $name): array
    {
        if (!is_string($config) || strlen($config) > 16384 ||
            !str_contains($config, '[Interface]') || !str_contains($config, '[Peer]') ||
            !preg_match('/^PresharedKey\s*=\s*\S+/mi', $config)) {
            throw new DomainException('URnetwork did not issue a WireGuard configuration for this connection. Check whether your plan includes hosted WireGuard.');
        }
        return ['config' => $config, 'name' => substr(trim($name), 0, 64)];
    }

    private function createConnection(string $locationId, string $name, string $mode, bool $wireguard, bool $socks): array
    {
        if ($locationId !== 'best' && !self::uuid($locationId)) throw new DomainException('Choose Best Available or a location from the URnetwork search results.');
        if (!in_array($mode, ['auto', 'quality', 'speed'], true)) throw new DomainException('Choose Auto, Web or Streaming connection mode.');
        $name = trim($name);
        if ($name === '' || strlen($name) > 64 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
            throw new DomainException('Enter a connection name of up to 64 characters.');
        }
        $key = $this->key();
        $inventory = self::request('GET', '/network/proxies', null, $key);
        $pro = !empty($inventory['plan']['pro']);
        if (!$pro && count($inventory['clients'] ?? []) >= 1) {
            throw new DomainException('This free account already has a hosted connection. Choose it above, or remove it manually at ur.io/app/proxies before creating another.');
        }
        if (($wireguard || $socks) && !$pro) {
            throw new DomainException('URnetwork requires Pro for new hosted WireGuard and SOCKS5 connections. The free app VPN uses a different protocol.');
        }
        // The API validates the location ID independently; it may have changed since search.
        $connectLocation = $locationId === 'best' ? ['best_available' => true] : ['location_id' => $locationId];
        return self::request('POST', '/network/auth-client', [
            'description' => $name,
            'proxy_config' => ['enable_wg' => $wireguard, 'wg_preshared_key' => $wireguard,
                'initial_device_state' => ['location' => [
                'connect_location_id' => $connectLocation],
                'performance_profile' => ['window_type' => $mode, 'allow_direct' => false]]],
        ], $key);
    }

    private static function proxyEndpoint(mixed $client, string $name, string $protocol, bool $featureAllowed = true): array
    {
        if (!is_array($client) || !in_array($protocol, ['https', 'socks5'], true)) {
            throw new DomainException('Choose an available URnetwork proxy protocol.');
        }
        if ($protocol === 'https') return self::endpoint((string)($client['https_proxy_url'] ?? ''), $name);
        if (!$featureAllowed || empty($client['socks_proxy_url']) || empty($client['auth_token'])) {
            throw new DomainException('SOCKS5 is unavailable for this URnetwork connection or account. Choose HTTPS.');
        }
        $url = (string)$client['socks_proxy_url'];
        $parts = parse_url($url);
        $host = is_array($parts) ? (string)($parts['host'] ?? '') : '';
        $port = is_array($parts) ? (int)($parts['port'] ?? 0) : 0;
        $token = (string)$client['auth_token'];
        if (!is_array($parts) || !in_array($parts['scheme'] ?? '', ['tcp', 'socks5', 'socks5h'], true) ||
            isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment']) ||
            !in_array($parts['path'] ?? '', ['', '/'], true) ||
            !preg_match('/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/D', $host) ||
            $port < 1 || $port > 65535 || strlen($token) > 512 ||
            preg_match('/[\x00-\x20\x7f]/', $token)) {
            throw new RuntimeException('URnetwork did not return a usable SOCKS5 proxy.');
        }
        $label = self::endpoint((string)($client['https_proxy_url'] ?? ''), $name)['name'];
        return ['host' => $host, 'port' => $port, 'name' => $label,
            'protocol' => 'socks5', 'username' => $token];
    }

    private static function endpoint(string $url, string $name): array
    {
        $parts = parse_url($url);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https' ||
            isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment']) ||
            !in_array($parts['path'] ?? '', ['', '/'], true)) {
            throw new RuntimeException('URnetwork did not return a usable HTTPS proxy.');
        }
        $host = (string)($parts['host'] ?? '');
        $port = (int)($parts['port'] ?? 443);
        if (!preg_match('/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/D', $host) || $port < 1 || $port > 65535) {
            throw new RuntimeException('URnetwork did not return a usable HTTPS proxy.');
        }
        $name = preg_replace('/[\x00-\x1f\x7f<>]/u', ' ', $name) ?? '';
        $name = trim($name);
        if (str_starts_with($name, 'URnetwork · ')) $name = substr($name, strlen('URnetwork · '));
        preg_match('/^.{1,50}/us', $name, $match);
        return ['host' => $host, 'port' => $port,
            'name' => 'URnetwork · ' . ($match[0] ?? 'Hosted HTTPS proxy')];
    }

    private static function uuid($id): bool
    {
        return is_string($id) && preg_match('/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iD', $id) === 1;
    }

    private static function request(string $method, string $path, ?array $body = null, ?string $key = null): array
    {
        if (!function_exists('curl_init')) throw new RuntimeException('The router needs PHP cURL for URnetwork.');
        $curl = curl_init(self::BASE . $path);
        if ($curl === false) throw new RuntimeException('Could not start the URnetwork request.');
        $headers = ['Accept: application/json'];
        if ($key !== null) $headers[] = 'Authorization: Bearer ' . $key;
        $answer = '';
        $options = [CURLOPT_RETURNTRANSFER => true, CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 8, CURLOPT_TIMEOUT => 20, CURLOPT_HTTPHEADER => $headers,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_PROXY => '',
            CURLOPT_WRITEFUNCTION => static function ($handle, $bytes) use (&$answer) {
                $answer = ($answer ?? '') . $bytes;
                return strlen($answer) > 1048576 ? 0 : strlen($bytes);
            }];
        if ($method === 'POST') {
            $headers[] = 'Content-Type: application/json';
            $options[CURLOPT_HTTPHEADER] = $headers;
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = json_encode($body ?? [], JSON_THROW_ON_ERROR);
        }
        curl_setopt_array($curl, $options);
        $result = curl_exec($curl);
        $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        curl_close($curl);
        if ($result === false || !is_string($answer ?? null)) throw new RuntimeException('Could not reach the URnetwork API. Check router WAN and DNS.');
        if ($status === 401 || $status === 403) throw new DomainException('URnetwork rejected this API key. Check it in your URnetwork account.');
        if ($status !== 200) throw new RuntimeException('URnetwork returned HTTP ' . $status . '.');
        $data = json_decode($answer, true);
        if (!is_array($data)) throw new RuntimeException('URnetwork returned an unreadable response.');
        if (!empty($data['error']['message'])) throw new DomainException(substr((string)$data['error']['message'], 0, 220));
        if (!empty($data['error']['rate_limited'])) throw new DomainException('URnetwork limits WireGuard configuration requests. Wait a minute, then try again.');
        if (!empty($data['error']['unavailable'])) throw new DomainException('URnetwork cannot issue a WireGuard configuration right now. The existing connection remains available.');
        if (!empty($data['error']['upgrade_required'])) throw new DomainException('URnetwork requires Pro for this hosted connection feature.');
        if (!empty($data['error']['wg_preshared_key_unavailable'])) throw new DomainException('URnetwork cannot issue a WireGuard shared secret right now. Try again later.');
        return $data;
    }
}

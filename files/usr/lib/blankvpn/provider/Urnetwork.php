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
                'type' => $item['location_type'], 'country' => (string)($item['country'] ?? ''),
                'region' => (string)($item['region'] ?? ''), 'providers' => (int)($item['provider_count'] ?? 0)];
            if (count($rows) >= 150) break;
        }
        return ['locations' => $rows];
    }

    public function proxies(): array
    {
        $data = self::request('GET', '/network/proxies', null, $this->key());
        $rows = [];
        foreach (($data['clients'] ?? []) as $item) {
            if (!is_array($item) || !self::uuid($item['client_id'] ?? '') ||
                empty($item['proxy_client']['https_proxy_url'])) continue;
            $rows[] = ['id' => $item['client_id'],
                'name' => substr((string)(($item['description'] ?? '') ?: ($item['device_name'] ?? 'URnetwork proxy')), 0, 80)];
        }
        return ['proxies' => $rows, 'pro' => !empty($data['plan']['pro'])];
    }

    public function import(string $id): array
    {
        if (!self::uuid($id)) throw new DomainException('Choose a URnetwork proxy from the account list.');
        $data = self::request('GET', '/network/proxies', null, $this->key());
        foreach (($data['clients'] ?? []) as $item) {
            if (($item['client_id'] ?? '') === $id) {
                return self::endpoint((string)($item['proxy_client']['https_proxy_url'] ?? ''),
                    (string)(($item['description'] ?? '') ?: ($item['device_name'] ?? 'URnetwork proxy')));
            }
        }
        throw new DomainException('This hosted HTTPS proxy is no longer available in the URnetwork account.');
    }

    public function create(string $locationId, string $name, string $mode = 'auto'): array
    {
        $data = $this->createConnection($locationId, $name, $mode, false);
        return self::endpoint((string)($data['proxy_config_result']['https_proxy_url'] ?? ''), trim($name));
    }

    public function createTunnel(string $locationId, string $name, string $mode = 'auto'): array
    {
        $data = $this->createConnection($locationId, $name, $mode, true);
        $config = $data['proxy_config_result']['wg_config']['config'] ?? null;
        if (!is_string($config) || strlen($config) > 16384 ||
            !str_contains($config, '[Interface]') || !str_contains($config, '[Peer]') ||
            !preg_match('/^PresharedKey\s*=\s*\S+/mi', $config)) {
            throw new RuntimeException('URnetwork did not return a complete WireGuard configuration. Open URnetwork Proxies to recover or replace the created profile.');
        }
        return ['config' => $config, 'name' => trim($name)];
    }

    private function createConnection(string $locationId, string $name, string $mode, bool $wireguard): array
    {
        if ($locationId !== 'best' && !self::uuid($locationId)) throw new DomainException('Choose Best Available or a location from the URnetwork search results.');
        if (!in_array($mode, ['auto', 'quality', 'speed'], true)) throw new DomainException('Choose Auto, Web or Streaming connection mode.');
        $name = trim($name);
        if ($name === '' || strlen($name) > 64 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
            throw new DomainException('Enter a connection name of up to 64 characters.');
        }
        // The API validates the location ID independently; it may have changed since search.
        $connectLocation = $locationId === 'best' ? ['best_available' => true] : ['location_id' => $locationId];
        return self::request('POST', '/network/auth-client', [
            'description' => $name,
            'proxy_config' => ['enable_wg' => $wireguard, 'wg_preshared_key' => $wireguard,
                'initial_device_state' => ['location' => [
                'connect_location_id' => $connectLocation],
                'performance_profile' => ['window_type' => $mode, 'allow_direct' => false]]],
        ], $this->key());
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
        if (!empty($data['error']['upgrade_required'])) throw new DomainException('URnetwork requires UR Pro for this WireGuard tunnel.');
        if (!empty($data['error']['wg_preshared_key_unavailable'])) throw new DomainException('URnetwork cannot issue a WireGuard shared secret right now. Try again later.');
        return $data;
    }
}

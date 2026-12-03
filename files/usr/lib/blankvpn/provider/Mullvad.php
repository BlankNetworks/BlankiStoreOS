<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

class Mullvad
{
    public const DEFAULT_WIREGUARD_PORT = 51820;
    public const WIREGUARD_PORTS = [self::DEFAULT_WIREGUARD_PORT, 53];

    private const API = 'https://api.mullvad.net';
    private const TOKEN = '/auth/v1/token';
    private const DEVICE_LIMIT = 5;
    private const ROUTER_POOL_SIZE = 32;
    private const ROUTER_REGISTRATION = 'blank-vpn-router';
    private const ACCOUNT = '/accounts/v1/accounts/me';
    private const DEVICES = '/accounts/v1/devices';
    private const RELAYS = '/www/relays/all';
    private const CACHE_TTL = 21600;
    private const REFRESH_RETRY = 300;
    private const MAX_RESPONSE = 4194304;
    private const DNS = ['10.64.0.1', 'fc00:bbbb:bbbb:bb01::1'];

    public function __construct(private readonly string $dataDirectory = '/etc/blankvpn/providers')
    {
    }

    public function relays(bool $refresh = false): array
    {
        $path = $this->dataDirectory . '/mullvad-relays.json';
        $cache = $this->relayCache($path);
        $now = time();
        if (!$refresh && !$this->shouldRefresh($cache, $now)) {
            return $this->catalogStatus($cache, $now);
        }

        try {
            $lock = $this->lock('mullvad-relays');
        } catch (RuntimeException $error) {
            return $this->catalogStatus($cache, $now, $error->getMessage());
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                return $this->catalogStatus($cache, $now, 'A Mullvad catalog refresh is in progress.');
            }

            $cache = $this->relayCache($path);
            if (!$refresh && !$this->shouldRefresh($cache, $now)) {
                return $this->catalogStatus($cache, $now);
            }
            try {
                $relays = $this->normalizeRelays($this->request(self::RELAYS));
                $cache = ['relays' => $relays, 'fetchedAt' => time(), 'attemptedAt' => $now, 'error' => null];
                $this->writeJson($path, $cache);
            } catch (RuntimeException $error) {
                $cache['attemptedAt'] = $now;
                $cache['error'] = $error->getMessage();
                try {
                    $this->writeJson($path, $cache);
                } catch (RuntimeException) {
                    // A read-only or full filesystem can still serve the in-memory catalog.
                }
            }
            return $this->catalogStatus($cache, time());
        } finally {
            fclose($lock);
        }
    }

    public function account(string $account): array
    {
        return $this->authenticate($account)['account'];
    }

    public function authenticate(string $account): array
    {
        $auth = $this->authorization($account);
        return $auth + ['account' => $this->accountWithToken($auth['token'])];
    }

    /** Obtain a short-lived token for the root recovery worker without an extra account listing. */
    public function tokenForRecovery(string $account): string
    {
        return $this->authorization($account)['token'];
    }

    public function accountWithToken(string $token): array
    {
        $details = $this->accountDetails($token);
        unset($details['id']);
        $devices = $this->devices($token);
        $details['devices'] = array_map(static fn (array $device): array =>
            array_intersect_key($device, array_flip(['name', 'created'])), $devices);
        $details['availableSlots'] = max(0, $details['maxDevices'] - count($devices));
        $details['canAddDevices'] = $details['canAddDevices'] && $details['availableSlots'] > 0 && !$details['expired'];
        return $details;
    }

    public function hasSavedAccount(string $user): bool
    {
        return is_file($this->savedLoginPath($user));
    }

    public function savedAccount(string $user): ?string
    {
        $path = $this->savedLoginPath($user);
        if (!file_exists($path) && !is_link($path)) {
            return null;
        }
        $mode = @fileperms($path);
        $dirMode = @fileperms($this->dataDirectory);
        if (!is_file($path) || is_link($path) || is_link($this->dataDirectory) || $mode === false || $dirMode === false ||
            ($mode & 0077) !== 0 || ($dirMode & 0077) !== 0) {
            throw new RuntimeException('The saved Mullvad login has unsafe permissions.');
        }
        $account = $this->readJson($path)['account'] ?? null;
        if (!is_string($account) || !preg_match('/^[0-9]{16}$/D', $account)) {
            throw new RuntimeException('The saved Mullvad login could not be read. Sign in again.');
        }
        return $account;
    }

    /** Protected accounts opted in through Save login, for the root recovery worker. */
    public function savedAccountsForRecovery(): array
    {
        if (!is_dir($this->dataDirectory)) {
            return [];
        }
        $mode = @fileperms($this->dataDirectory);
        if (is_link($this->dataDirectory) || $mode === false || ($mode & 0077) !== 0) {
            throw new RuntimeException('The saved Mullvad login directory has unsafe permissions.');
        }
        $paths = glob($this->dataDirectory . '/mullvad-login-*.json');
        if ($paths === false || count($paths) > 16) {
            throw new RuntimeException('The saved Mullvad login list could not be checked safely.');
        }
        $accounts = [];
        foreach ($paths as $path) {
            $fileMode = @fileperms($path);
            if (!preg_match('/^mullvad-login-[a-f0-9]{64}\.json$/D', basename($path)) || !is_file($path) ||
                is_link($path) || $fileMode === false || ($fileMode & 0077) !== 0) {
                throw new RuntimeException('A saved Mullvad login has unsafe permissions.');
            }
            $account = $this->readJson($path)['account'] ?? null;
            if (!is_string($account) || !preg_match('/^[0-9]{16}$/D', $account)) {
                throw new RuntimeException('A saved Mullvad login could not be read.');
            }
            if (!in_array($account, $accounts, true)) {
                $accounts[] = $account;
            }
        }
        return $accounts;
    }

    public function saveAccount(string $user, ?string $account): void
    {
        $path = $this->savedLoginPath($user);
        if ($account === null) {
            if ((file_exists($path) || is_link($path)) && !@unlink($path)) {
                throw new RuntimeException('The saved Mullvad login could not be removed.');
            }
            return;
        }
        $account = self::accountNumber($account);
        $lock = $this->lock('mullvad-saved-login');
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new RuntimeException('Another Mullvad login is being saved. Try again.');
            }
            $this->writeJson($path, ['account' => $account]);
        } finally {
            fclose($lock);
        }
    }

    private function savedLoginPath(string $user): string
    {
        return $this->dataDirectory . '/mullvad-login-' . hash('sha256', $user) . '.json';
    }

    public function verifyBinding(string $account, string $binding): void
    {
        $this->verifyBindingWithToken($this->token($account), $binding);
    }

    public function verifyBindingWithToken(string $token, string $binding): void
    {
        $details = $this->accountDetails($token);
        if (!hash_equals($binding, $this->binding($details['id']))) {
            throw new RuntimeException('That exit is linked to a different Mullvad account.');
        }
        if ($details['expired']) {
            throw new RuntimeException('The Mullvad account has expired. Add time before reusing the exit.');
        }
    }

    private function binding(string $id): string
    {
        $path = $this->dataDirectory . '/mullvad-account-binding.json';
        $lock = $this->lock('mullvad-account-binding');
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new RuntimeException('Another Mullvad account operation is running.');
            }
            if (!file_exists($path) && !is_link($path)) {
                $this->writeJson($path, ['key' => bin2hex(random_bytes(32))]);
            }
            $mode = @fileperms($path);
            $key = !is_link($path) && $mode !== false && ($mode & 0077) === 0
                ? ($this->readJson($path)['key'] ?? '') : '';
            if (!is_string($key) || !preg_match('/^[a-f0-9]{64}$/D', $key)) {
                throw new RuntimeException('Blank VPN & Proxy could not read its account binding key.');
            }
            return hash_hmac('sha256', $id, hex2bin($key));
        } finally {
            fclose($lock);
        }
    }

    public function routerProfiles(string $token, array $profiles): array
    {
        $details = $this->accountDetails($token);
        if ($details['expired']) {
            throw new RuntimeException('The Mullvad account has expired. Add time before enabling a server.');
        }
        $binding = $this->binding($details['id']);
        $devices = $this->devices($token);
        $matched = [];
        foreach ($profiles as $id => $profile) {
            if ($profile['relay'] === '') {
                continue;
            }
            $savedBinding = $profile['accountBinding'] ?? '';
            $device = $this->findDevice($devices, $profile['identityKey'] ?? '');
            if ($device !== null || hash_equals($binding, $savedBinding)) {
                $matched[$id] = array_replace($profile, ['accountBinding' => $binding]);
                $matched[$id]['registered'] = $device !== null && $device['id'] === $profile['identity'];
                $matched[$id]['registeredAddress'] = $device['address'] ?? '';
                $matched[$id]['registeredAddress6'] = $device['address6'] ?? '';
            } elseif ($savedBinding === '') {
                throw new RuntimeException('A saved Mullvad tunnel has no account binding. Check which Mullvad account registered it.');
            }
        }
        return $matched;
    }

    /** Restore a deleted Mullvad device using the saved tunnel's existing public key. */
    public function restoreDeviceWithToken(string $token, array $profile): array
    {
        $details = $this->accountDetails($token);
        if (!hash_equals((string)($profile['accountBinding'] ?? ''), $this->binding($details['id']))) {
            throw new RuntimeException('This tunnel belongs to a different Mullvad account.');
        }
        if ($details['expired']) {
            throw new RuntimeException('The Mullvad account has expired. Add time before restoring its device.');
        }
        $key = (string)($profile['identityKey'] ?? '');
        if (!$this->validKey($key)) {
            throw new RuntimeException('The saved tunnel has no valid WireGuard public key.');
        }
        $devices = $this->devices($token);
        $device = $this->findDevice($devices, $key);
        if ($device === null) {
            if (count($devices) >= $details['maxDevices'] || !$details['canAddDevices']) {
                throw new RuntimeException('Mullvad has no free device slot. Remove an unused device in your Mullvad account.');
            }
            // If the response is lost after Mullvad accepts the key, the next retry finds it above.
            $device = $this->normalizeDevice($this->request(self::DEVICES, $token,
                ['pubkey' => $key, 'hijack_dns' => false]));
            if (!hash_equals($key, $device['publicKey'])) {
                throw new RuntimeException('Mullvad returned an unexpected device key.');
            }
        }
        if ($device['address'] === '' || $device['address6'] === '') {
            $device = $this->normalizeDevice($this->request(self::DEVICES . '/' . $device['id'], $token));
            if (!hash_equals($key, $device['publicKey']) || $device['address'] === '' || $device['address6'] === '') {
                throw new RuntimeException('Mullvad did not provide this device’s WireGuard addresses. Retry restoration.');
            }
        }
        return array_intersect_key($device, array_flip(['id', 'publicKey', 'address', 'address6']));
    }

    public function registerRouterWithToken(string $token, string $relay, array $occupiedKeys = []): array
    {
        return $this->registerWithToken($token, self::ROUTER_REGISTRATION, $relay, $occupiedKeys);
    }

    /** Reuse this router's registered device for another relay on the same account. */
    public function registeredRouterIdentity(string $token, array $profiles, ?callable $ownedPrivateKey = null): ?array
    {
        foreach ($this->routerProfiles($token, $profiles) as $profile) {
            if (empty($profile['registered'])) {
                continue;
            }
            if ($profile['address'] !== $profile['registeredAddress'] ||
                $profile['address6'] !== $profile['registeredAddress6']) {
                throw new RuntimeException('Restore this router’s registered Mullvad address before adding another server.');
            }
            $privateKey = $ownedPrivateKey === null ? WireGuard::ownedPrivateKey($profile) : $ownedPrivateKey($profile);
            if (!hash_equals($profile['identityKey'], $this->derivePublicKey($privateKey))) {
                throw new RuntimeException('The saved Mullvad key does not match its native WireGuard instance.');
            }
            return [
                'id' => $profile['identity'], 'publicKey' => $profile['identityKey'],
                'privateKey' => $privateKey, 'address' => $profile['registeredAddress'],
                'address6' => $profile['registeredAddress6'], 'dns' => self::DNS,
                'accountBinding' => $profile['accountBinding'],
            ];
        }
        return null;
    }

    public function rememberRouterKey(string $binding, string $privateKey): void
    {
        if (!preg_match('/^[a-f0-9]{64}$/D', $binding) || !$this->validKey($privateKey)) {
            throw new InvalidArgumentException('Invalid Mullvad router identity.');
        }
        $lock = $this->lock($this->routerSlot($binding, 1));
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new RuntimeException('The Mullvad router identity is being saved. Try again.');
            }
            $key = $this->derivePublicKey($privateKey);
            $available = null;
            for ($slot = 1; $slot <= self::ROUTER_POOL_SIZE; $slot++) {
                $path = $this->dataDirectory . '/' . $this->routerSlot($binding, $slot) . '.json';
                $saved = $this->pendingKey($path);
                if ($saved === null) {
                    $available ??= $path;
                } elseif (hash_equals($key, $this->derivePublicKey($saved))) {
                    return;
                }
            }
            if ($available !== null) {
                $this->writeJson($available, ['privateKey' => $privateKey]);
            }
        } finally {
            fclose($lock);
        }
    }

    private function routerSlot(string $binding, int $slot): string
    {
        $id = $slot === 1 ? self::ROUTER_REGISTRATION : self::ROUTER_REGISTRATION . ':' . $slot;
        return $this->registrationName($binding, $id);
    }

    private function registrationName(string $binding, string $registrationId): string
    {
        return 'mullvad-registration-' . hash('sha256', $binding . "\0" . $registrationId);
    }

    public function register(string $account, string $registrationId = ''): array
    {
        return $this->registerWithToken($this->token($account), $registrationId);
    }

    public function registerWithToken(
        string $token,
        string $registrationId = '',
        ?string $previousRelay = null,
        array $occupiedKeys = []
    ): array {
        if (strlen($registrationId) > 256) {
            throw new InvalidArgumentException('Invalid WireGuard registration identifier.');
        }
        $details = $this->accountDetails($token);
        $binding = $this->binding($details['id']);
        $name = $registrationId === self::ROUTER_REGISTRATION ? $this->registrationName($binding, $registrationId)
            : 'mullvad-registration-' . hash('sha256', $details['id'] . "\0" . $registrationId);
        $scope = substr($name, strlen('mullvad-registration-'));
        $path = $this->dataDirectory . '/' . $name . '.json';
        $lock = $this->lock($name);
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new RuntimeException('A WireGuard registration for this profile is in progress.');
            }
            if ($details['expired']) {
                throw new RuntimeException('The Mullvad account has expired. Add time before registering a device.');
            }
            $devices = $this->devices($token);
            if ($registrationId === self::ROUTER_REGISTRATION) {
                [$name, $privateKey] = $this->routerRegistration(
                    $details, $binding, $devices, $occupiedKeys, $previousRelay
                );
                $scope = substr($name, strlen('mullvad-registration-'));
                $path = $this->dataDirectory . '/' . $name . '.json';
            } else {
                $privateKey = $this->pendingKey($path);
            }
            if ($privateKey !== null) {
                $publicKey = $this->derivePublicKey($privateKey);
                $registered = $this->findDevice($devices, $publicKey);
                if ($registered !== null) {
                    return $this->identity($token, $scope, $privateKey, $registered) + ['accountBinding' => $binding];
                }
            }
            if (count($devices) >= $details['maxDevices'] || !$details['canAddDevices']) {
                throw new RuntimeException(sprintf('Mullvad cannot register this router. %d of %d device slots are in use.',
                    count($devices), $details['maxDevices']));
            }
            if ($privateKey === null) {
                $privateKey = $this->wireGuardKey('genkey');
                $publicKey = $this->derivePublicKey($privateKey);
                $this->writeJson($path, ['privateKey' => $privateKey]);
            }

            try {
                $response = $this->request(self::DEVICES, $token, ['pubkey' => $publicKey, 'hijack_dns' => false]);
                $registered = $this->normalizeDevice($response);
                if (!hash_equals($publicKey, $registered['publicKey'])) {
                    throw new RuntimeException('Mullvad returned an unexpected device key.');
                }
            } catch (RuntimeException $error) {
                // A timeout may arrive after Mullvad accepted the key. Preserve it and reconcile on retry.
                throw new RuntimeException(
                    $error->getMessage() . ' The local key is available for retrying this registration.',
                    (int)$error->getCode()
                );
            }
            return $this->identity($token, $scope, $privateKey, $registered) + ['accountBinding' => $binding];
        } finally {
            fclose($lock);
        }
    }

    private function routerRegistration(
        array $details,
        string $binding,
        array $devices,
        array $occupiedKeys,
        ?string $previousRelay
    ): array {
        $available = null;
        $pending = null;
        for ($slot = 1; $slot <= self::ROUTER_POOL_SIZE; $slot++) {
            $name = $this->routerSlot($binding, $slot);
            $path = $this->dataDirectory . '/' . $name . '.json';
            $privateKey = $this->pendingKey($path);
            if ($privateKey === null) {
                $available ??= $name;
                continue;
            }
            $key = $this->derivePublicKey($privateKey);
            if (in_array($key, $occupiedKeys, true)) {
                continue;
            }
            if ($this->findDevice($devices, $key) !== null) {
                return [$name, $privateKey];
            }
            $pending ??= [$name, $privateKey];
        }

        // Recover an interrupted registration from a release that stored keys by relay.
        if ($available !== null && $previousRelay !== null) {
            $previousScope = hash('sha256', $details['id'] . "\0" . $previousRelay);
            $privateKey = $this->pendingKey($this->dataDirectory . '/mullvad-registration-' . $previousScope . '.json');
            if ($privateKey !== null) {
                $key = $this->derivePublicKey($privateKey);
                if (!in_array($key, $occupiedKeys, true) && $this->findDevice($devices, $key) !== null) {
                    $this->writeJson($this->dataDirectory . '/' . $available . '.json', ['privateKey' => $privateKey]);
                    return [$available, $privateKey];
                }
            }
        }
        if ($pending !== null) {
            return $pending;
        }
        if ($available === null) {
            throw new RuntimeException('All of this router’s Mullvad registrations are used by saved tunnels. Remove an unused tunnel to add another server.');
        }
        return [$available, null];
    }

    public function completeRegistration(string $receipt): void
    {
        if (!preg_match('/^([a-f0-9]{64})\.([a-f0-9]{64})$/D', $receipt, $matches)) {
            throw new InvalidArgumentException('Invalid WireGuard registration receipt.');
        }
        $name = 'mullvad-registration-' . $matches[1];
        $path = $this->dataDirectory . '/' . $name . '.json';
        $lock = $this->lock($name);
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                throw new RuntimeException('A WireGuard registration for this profile is in progress.');
            }
            $privateKey = $this->pendingKey($path);
            if (
                $privateKey !== null
                && hash_equals($matches[2], hash('sha256', $this->derivePublicKey($privateKey)))
                && !@unlink($path)
            ) {
                throw new RuntimeException('Could not remove the completed local WireGuard registration record.');
            }
        } finally {
            fclose($lock);
        }
    }

    public function parseConfig(string $text, string $dnsOverride = '', bool $protonIpv4 = false): array
    {
        if (strlen($text) > 16384 || str_contains($text, "\0")) {
            throw new InvalidArgumentException('Invalid WireGuard configuration size or format.');
        }
        $text = preg_replace('/^\xEF\xBB\xBF/', '', $text);
        $fields = [
            'interface' => ['privatekey', 'address', 'dns', 'mtu'],
            'peer' => ['publickey', 'presharedkey', 'allowedips', 'endpoint', 'persistentkeepalive'],
        ];
        $config = [];
        $section = '';
        foreach (preg_split('/\r\n|\n|\r/', $text) as $line) {
            $line = trim(explode('#', $line, 2)[0]);
            if ($line === '' || str_starts_with($line, ';')) {
                continue;
            }
            if (preg_match('/^\[(Interface|Peer)\]$/iD', $line, $match)) {
                $section = strtolower($match[1]);
                if (isset($config[$section])) {
                    throw new InvalidArgumentException('Import requires one WireGuard interface and one peer.');
                }
                $config[$section] = [];
                continue;
            }
            if ($section === '' || !preg_match('/^([a-z]+)\s*=\s*(.+)$/iD', $line, $match)) {
                throw new InvalidArgumentException('Invalid WireGuard configuration line or section.');
            }
            $key = strtolower($match[1]);
            if (!in_array($key, $fields[$section], true) || isset($config[$section][$key])) {
                throw new InvalidArgumentException('The WireGuard configuration includes an unsupported or duplicate directive.');
            }
            $config[$section][$key] = trim($match[2]);
        }

        $interface = $config['interface'] ?? [];
        $peer = $config['peer'] ?? [];
        $privateKey = $this->importedKey($interface['privatekey'] ?? '');
        $publicKey = $this->importedKey($peer['publickey'] ?? '');
        $presharedKey = $this->importedKey($peer['presharedkey'] ?? '');
        if (!$this->validKey($privateKey)) {
            throw new InvalidArgumentException($privateKey === ''
                ? 'WireGuard PrivateKey is missing from [Interface]. Choose the complete downloaded .conf file.'
                : 'WireGuard PrivateKey is invalid (' . strlen($privateKey) . ' characters after removing copy whitespace; expected a 32-byte Base64 key). Choose a fresh downloaded .conf file.');
        }
        if (!$this->validKey($publicKey)) {
            throw new InvalidArgumentException($publicKey === ''
                ? 'WireGuard peer PublicKey is missing from [Peer]. Choose the complete downloaded .conf file.'
                : 'WireGuard peer PublicKey is invalid (' . strlen($publicKey) . ' characters after removing copy whitespace; expected a 32-byte Base64 key). Choose a fresh downloaded .conf file.');
        }
        if ($presharedKey !== '' && !$this->validKey($presharedKey)) {
            throw new InvalidArgumentException('WireGuard peer PresharedKey is invalid (' . strlen($presharedKey) . ' characters after removing copy whitespace).');
        }
        $addresses = [4 => '', 6 => ''];
        foreach ($this->commaList($interface['address'] ?? '') as $item) {
            $version = str_contains($item, ':') ? 6 : 4;
            $cidr = $this->cidr($item, $version);
            if ($cidr === '' || $addresses[$version] !== '') {
                throw new InvalidArgumentException('Import supports one tunnel address per IP family in CIDR format.');
            }
            $addresses[$version] = explode('/', $cidr, 2)[0] . ($version === 4 ? '/32' : '/128');
        }
        $allowed = array_unique($this->commaList($peer['allowedips'] ?? ''));
        sort($allowed);
        $v4 = ['0.0.0.0/0'];
        $dual = ['0.0.0.0/0', '::/0'];
        // Proton can advertise ::/0 in an IPv4-only profile. Keep the stricter
        // check for other providers, including Mysterium's issued templates.
        if ($addresses[4] === '' || ($addresses[6] !== '' ? $allowed !== $dual :
            ($allowed !== $v4 && (!$protonIpv4 || $allowed !== $dual)))) {
            throw new InvalidArgumentException('Import requires an IPv4 tunnel address and full-tunnel AllowedIPs for each configured family.');
        }

        [$host, $port] = $this->endpoint($peer['endpoint'] ?? '');
        $dns = $this->commaList($dnsOverride !== '' ? $dnsOverride : ($interface['dns'] ?? ''));
        foreach ($dns as $server) {
            if (filter_var($server, FILTER_VALIDATE_IP, $dnsOverride !== '' ? FILTER_FLAG_IPV4 : 0) === false) {
                throw new InvalidArgumentException($dnsOverride !== ''
                    ? 'Enter an IPv4 DNS resolver reachable through this tunnel.'
                    : 'WireGuard DNS entries must be IP addresses.');
            }
        }
        return [
            'privateKey' => $privateKey,
            'publicKey' => $publicKey,
            'address' => $addresses[4],
            'address6' => $addresses[6],
            'host' => $host,
            'port' => $port,
            'presharedKey' => $presharedKey,
            'dns' => array_values(array_unique($dns)),
            'keepalive' => strtolower($peer['persistentkeepalive'] ?? '') === 'off'
                ? 0 : $this->integer($peer['persistentkeepalive'] ?? '0', 0, 65535, 'keepalive'),
            'mtu' => isset($interface['mtu']) ? $this->integer($interface['mtu'], 1280, 9000, 'MTU') : null,
        ];
    }

    private function token(string $account): string
    {
        return $this->authorization($account)['token'];
    }

    private static function accountNumber(string $account): string
    {
        $account = preg_replace('/[ \t\r\n-]+/', '', $account);
        if (!preg_match('/^[0-9]{16}$/D', $account)) {
            throw new InvalidArgumentException('Enter the 16-digit Mullvad account number.');
        }
        return $account;
    }

    private function authorization(string $account): array
    {
        $account = self::accountNumber($account);
        $response = $this->request(self::TOKEN, null, ['account_number' => $account]);
        $token = $response['access_token'] ?? null;
        if (!is_string($token) || !preg_match('/^[A-Za-z0-9._~+\/=\-]{10,2048}$/D', $token)) {
            throw new RuntimeException('Mullvad returned an unexpected authorization response.');
        }
        $expiry = is_string($response['expiry'] ?? null) ? strtotime($response['expiry']) : false;
        if ($expiry === false || $expiry <= time()) {
            throw new RuntimeException('Mullvad returned an expired or invalid authorization token.');
        }
        return ['token' => $token, 'expires' => $expiry];
    }

    private function accountDetails(string $token): array
    {
        $data = $this->request(self::ACCOUNT, $token);
        $expiresAt = $data['expiry'] ?? null;
        $expires = is_string($expiresAt) ? strtotime($expiresAt) : false;
        $maxDevices = $data['max_devices'] ?? self::DEVICE_LIMIT;
        $canAdd = $data['can_add_devices'] ?? true;
        $id = $data['id'] ?? '';
        if (!is_string($id) || !preg_match('/^[a-zA-Z0-9_-]{1,128}$/D', $id) || $expires === false || !is_int($maxDevices) || $maxDevices < 1 || !is_bool($canAdd)) {
            throw new RuntimeException('Mullvad returned an unexpected account status.');
        }
        return [
            'id' => $id,
            'expired' => $expires <= time(),
            'expiresAt' => gmdate(DATE_ATOM, $expires),
            'maxDevices' => $maxDevices,
            'canAddDevices' => $canAdd,
        ];
    }

    private function devices(string $token): array
    {
        $devices = $this->request(self::DEVICES, $token);
        if (!array_is_list($devices)) {
            throw new RuntimeException('Mullvad returned an unexpected device list.');
        }
        return array_map($this->normalizeDevice(...), $devices);
    }

    private function normalizeDevice(mixed $device): array
    {
        if (!is_array($device)) {
            throw new RuntimeException('Mullvad returned an unexpected device record.');
        }
        $id = $device['id'] ?? '';
        $publicKey = $device['pubkey'] ?? '';
        if (!is_string($id) || !$this->uuid($id) || !$this->validKey($publicKey)) {
            throw new RuntimeException('Mullvad returned an unexpected device record.');
        }
        return [
            'id' => $id,
            'name' => $this->label($device['name'] ?? null) ?: 'Unnamed device',
            'publicKey' => $publicKey,
            'address' => $this->cidr($device['ipv4_address'] ?? '', 4),
            'address6' => $this->cidr($device['ipv6_address'] ?? '', 6),
            'created' => $this->label($device['created'] ?? null),
        ];
    }

    private function findDevice(array $devices, string $key): ?array
    {
        foreach ($devices as $device) {
            if (hash_equals($key, $device['publicKey'])) {
                return $device;
            }
        }
        return null;
    }

    private function identity(string $token, string $scope, string $privateKey, array $device): array
    {
        if ($device['address'] === '' || $device['address6'] === '') {
            $current = $this->normalizeDevice($this->request(self::DEVICES . '/' . $device['id'], $token));
            if (!hash_equals($device['publicKey'], $current['publicKey']) || $current['address'] === '' || $current['address6'] === '') {
                throw new RuntimeException('Mullvad did not provide the assigned WireGuard addresses. Retry this registration.');
            }
            $device = $current;
        }
        return $device + [
            'privateKey' => $privateKey,
            'dns' => self::DNS,
            'registrationReceipt' => $scope . '.' . hash('sha256', $device['publicKey']),
        ];
    }

    public function derivePublicKey(string $privateKey): string
    {
        if (!$this->validKey($privateKey)) {
            throw new InvalidArgumentException('Invalid WireGuard private key.');
        }
        return $this->wireGuardKey('pubkey', $privateKey);
    }

    protected function wireGuardKey(string $command, string $privateKey = ''): string
    {
        $process = @proc_open(
            ['/usr/bin/wg', $command],
            [['pipe', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']],
            $pipes
        );
        if (!is_resource($process)) {
            throw new RuntimeException('Could not run the native WireGuard key utility.');
        }
        $input = $privateKey === '' ? '' : $privateKey . "\n";
        $written = $input === '' ? 0 : @fwrite($pipes[0], $input);
        fclose($pipes[0]);
        $output = stream_get_contents($pipes[1], 128);
        fclose($pipes[1]);
        $result = proc_close($process);
        $key = is_string($output) ? trim($output) : '';
        if ($result !== 0 || $written !== strlen($input) || !$this->validKey($key)) {
            throw new RuntimeException('The native WireGuard key utility could not generate the requested key.');
        }
        return $key;
    }

    private function normalizeRelays(array $data): array
    {
        if (!array_is_list($data)) {
            throw new RuntimeException('Mullvad returned an unexpected relay catalog.');
        }
        $relays = [];
        foreach ($data as $relay) {
            if (!is_array($relay) || !is_string($relay['type'] ?? null)) {
                throw new RuntimeException('Mullvad returned an unexpected relay record.');
            }
            if ($relay['type'] !== 'wireguard') {
                continue;
            }
            $hostname = $relay['hostname'] ?? null;
            $publicKey = $relay['pubkey'] ?? null;
            $ipv4 = $relay['ipv4_addr_in'] ?? null;
            $ipv6 = $relay['ipv6_addr_in'] ?? '';
            $ipv6 = is_string($ipv6) ? trim($ipv6, '[]') : '';
            $active = $relay['active'] ?? null;
            if (
                !is_string($hostname) || !preg_match('/^[a-z0-9][a-z0-9-]{0,62}$/D', $hostname)
                || isset($relays[$hostname]) || !$this->validKey($publicKey) || !is_bool($active)
                || !is_string($ipv4) || filter_var($ipv4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_GLOBAL_RANGE) === false
                || ($ipv6 !== '' && filter_var($ipv6, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_GLOBAL_RANGE) === false)
            ) {
                throw new RuntimeException('Mullvad returned an invalid WireGuard relay record.');
            }
            $countryCode = $this->label($relay['country_code'] ?? null);
            $cityCode = $this->label($relay['city_code'] ?? null);
            $relays[$hostname] = [
                'id' => $hostname,
                'hostname' => $hostname,
                'country' => $this->label($relay['country_name'] ?? null) ?: $countryCode,
                'countryCode' => $countryCode,
                'city' => $this->label($relay['city_name'] ?? null) ?: $cityCode,
                'cityCode' => $cityCode,
                'ipv4' => $ipv4,
                'ipv6' => $ipv6,
                'publicKey' => $publicKey,
                'port' => self::DEFAULT_WIREGUARD_PORT,
                'active' => $active,
            ];
        }
        if ($relays === []) {
            throw new RuntimeException('Mullvad returned no WireGuard relays.');
        }
        ksort($relays, SORT_STRING);
        return array_values($relays);
    }

    protected function request(string $path, ?string $token = null, ?array $body = null): array
    {
        if (!function_exists('curl_init')) {
            throw new RuntimeException('The PHP curl extension is required for Mullvad API requests.');
        }
        $curl = curl_init(self::API . $path);
        $headers = ['Accept: application/json'];
        if ($token !== null) {
            $headers[] = 'Authorization: Bearer ' . $token;
        }
        $response = '';
        $options = [
            CURLOPT_PROTOCOLS_STR => 'https',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_TIMEOUT => 10,
            CURLOPT_PROXY => '',
            CURLOPT_ENCODING => '',
            CURLOPT_USERAGENT => 'Blank VPN (iStoreOS)',
            CURLOPT_WRITEFUNCTION => static function ($handle, string $data) use (&$response): int {
                if (strlen($response) + strlen($data) > self::MAX_RESPONSE) {
                    return 0;
                }
                $response .= $data;
                return strlen($data);
            },
        ];
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = json_encode($body, JSON_THROW_ON_ERROR);
        }
        $options[CURLOPT_HTTPHEADER] = $headers;
        if ($curl === false || !curl_setopt_array($curl, $options) || curl_exec($curl) === false) {
            throw new RuntimeException('Could not reach Mullvad. Check the router’s DNS, WAN connectivity, and clock.');
        }
        $status = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        if ($path === self::RELAYS && $token === null && $body === null && in_array($status, [301, 302, 307, 308], true)) {
            return $this->request(self::RELAYS . '/');
        }
        $data = json_decode($response, true, 32);
        if ($status < 200 || $status >= 300) {
            $code = $data['code'] ?? $data['type'] ?? '';
            $code = is_string($code) ? strtoupper(str_replace('-', '_', basename($code))) : '';
            $message = match ($code) {
                'INVALID_ACCOUNT' => 'Mullvad rejected the account number.',
                'ACCOUNT_EXPIRED' => 'The Mullvad account has expired.',
                'MAX_DEVICES_REACHED' => 'The Mullvad account has no available device slots.',
                'PUBKEY_IN_USE' => 'Mullvad reports that the WireGuard public key is in use.',
                default => match ($status) {
                    401, 403 => 'Mullvad rejected account authorization.',
                    429 => 'Mullvad is rate limiting requests. Try again shortly.',
                    default => 'Mullvad returned HTTP ' . $status . '.',
                },
            };
            throw new RuntimeException($message, $status);
        }
        if (!is_array($data)) {
            throw new RuntimeException('Mullvad returned an unreadable API response.');
        }
        return $data;
    }

    private function relayCache(string $path): array
    {
        $data = $this->readJson($path);
        if (
            $data === null || !is_array($data['relays'] ?? null) || !is_int($data['attemptedAt'] ?? null)
            || !array_key_exists('fetchedAt', $data) || ($data['fetchedAt'] !== null && !is_int($data['fetchedAt']))
            || !array_key_exists('error', $data) || ($data['error'] !== null && !is_string($data['error']))
        ) {
            return ['relays' => [], 'fetchedAt' => null, 'attemptedAt' => 0, 'error' => null];
        }
        return $data;
    }

    private function shouldRefresh(array $cache, int $now): bool
    {
        if ($cache['error'] !== null && $cache['attemptedAt'] + self::REFRESH_RETRY > $now) {
            return false;
        }
        return $cache['fetchedAt'] === null || $cache['fetchedAt'] + self::CACHE_TTL <= $now;
    }

    private function catalogStatus(array $cache, int $now, ?string $error = null): array
    {
        $error ??= $cache['error'];
        return [
            'relays' => $cache['relays'],
            'fetchedAt' => $cache['fetchedAt'],
            'stale' => $error !== null || $cache['fetchedAt'] === null || $cache['fetchedAt'] + self::CACHE_TTL <= $now,
            'error' => $error,
        ];
    }

    private function lock(string $name)
    {
        if (!is_dir($this->dataDirectory) && !@mkdir($this->dataDirectory, 0700, true) && !is_dir($this->dataDirectory)) {
            throw new RuntimeException('Could not create the Blank VPN & Proxy data directory.');
        }
        $permissions = @fileperms($this->dataDirectory);
        if ($permissions === false || ($permissions & 0077) !== 0 || is_link($this->dataDirectory)) {
            throw new RuntimeException('The Blank VPN & Proxy data directory must be private.');
        }
        $path = $this->dataDirectory . '/' . $name . '.lock';
        $lock = is_link($path) ? false : @fopen($path, 'c');
        if ($lock === false || !@chmod($path, 0600)) {
            if (is_resource($lock)) {
                fclose($lock);
            }
            throw new RuntimeException('Could not open the Blank VPN & Proxy data lock.');
        }
        return $lock;
    }

    private function pendingKey(string $path): ?string
    {
        if (!file_exists($path) && !is_link($path)) {
            return null;
        }
        $permissions = @fileperms($path);
        $key = !is_link($path) && $permissions !== false && ($permissions & 0077) === 0
            ? $this->readJson($path)['privateKey'] ?? null : null;
        if (!$this->validKey($key)) {
            throw new RuntimeException('The pending WireGuard key could not be read. Check the Blank VPN & Proxy data directory.');
        }
        return $key;
    }

    private function readJson(string $path): ?array
    {
        $bytes = @file_get_contents($path, false, null, 0, self::MAX_RESPONSE + 1);
        if ($bytes === false || strlen($bytes) > self::MAX_RESPONSE) {
            return null;
        }
        $data = json_decode($bytes, true, 32);
        return is_array($data) ? $data : null;
    }

    private function writeJson(string $path, array $data): void
    {
        try {
            $bytes = json_encode($data, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
        } catch (JsonException) {
            throw new RuntimeException('Could not encode Blank VPN & Proxy data.');
        }
        $temporary = @tempnam($this->dataDirectory, '.mullvad-');
        if ($temporary === false) {
            throw new RuntimeException('Could not create the Blank VPN & Proxy data file.');
        }
        try {
            if (
                realpath(dirname($temporary)) !== realpath($this->dataDirectory) || !@chmod($temporary, 0600)
                || @file_put_contents($temporary, $bytes) !== strlen($bytes) || !@rename($temporary, $path)
            ) {
                throw new RuntimeException('Could not save Blank VPN & Proxy data.');
            }
        } finally {
            if (file_exists($temporary)) {
                @unlink($temporary);
            }
        }
    }

    /** Normalize only copy artifacts; never change decoded WireGuard key bytes. */
    private function importedKey(string $key): string
    {
        $key = trim($key, " \t\r\n\"'");
        $compact = preg_replace('/[\p{Z}\p{Cf}\s]+/u', '', $key);
        $key = $compact ?? $key;
        return strlen($key) === 43 ? $key . '=' : $key;
    }

    private function validKey(mixed $key): bool
    {
        if (!is_string($key) || strlen($key) !== 44) {
            return false;
        }
        $raw = base64_decode($key, true);
        return $raw !== false && strlen($raw) === 32 && base64_encode($raw) === $key && $raw !== str_repeat("\0", 32);
    }

    private function cidr(mixed $value, int $version): string
    {
        if (!is_string($value) || !preg_match('/^([^\/]+)\/([0-9]{1,3})$/D', $value, $parts)) {
            return '';
        }
        $maximum = $version === 4 ? 32 : 128;
        $flag = $version === 4 ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6;
        $prefix = (int)$parts[2];
        if ($prefix < 1 || $prefix > $maximum || filter_var($parts[1], FILTER_VALIDATE_IP, $flag) === false) {
            return '';
        }
        return inet_ntop(inet_pton($parts[1])) . '/' . $prefix;
    }

    private function endpoint(string $value): array
    {
        if (!preg_match('/^(.+):([0-9]{1,5})$/D', $value, $parts)) {
            throw new InvalidArgumentException('The WireGuard peer needs an endpoint host and UDP port.');
        }
        $host = strtolower($parts[1]);
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            $host = substr($host, 1, -1);
            if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
                throw new InvalidArgumentException('Invalid WireGuard IPv6 endpoint.');
            }
        }
        if (
            filter_var($host, FILTER_VALIDATE_IP) === false
            && (!str_contains($host, '.') || preg_match('/^[0-9.]+$/D', $host)
                || filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) === false)
        ) {
            throw new InvalidArgumentException('Invalid WireGuard endpoint host.');
        }
        return [$host, $this->integer($parts[2], 1, 65535, 'UDP port')];
    }

    private function integer(string $value, int $minimum, int $maximum, string $label): int
    {
        if (!preg_match('/^[0-9]{1,5}$/D', $value) || (int)$value < $minimum || (int)$value > $maximum) {
            throw new InvalidArgumentException('Invalid WireGuard ' . $label . '.');
        }
        return (int)$value;
    }

    private function commaList(string $value): array
    {
        return $value === '' ? [] : array_map('trim', explode(',', $value));
    }

    private function uuid(string $value): bool
    {
        return preg_match('/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/iD', $value) === 1;
    }

    private function label(mixed $value): string
    {
        return is_string($value) && strlen($value) <= 128 && !preg_match('/[\x00-\x1F\x7F]/', $value)
            ? $value
            : '';
    }
}

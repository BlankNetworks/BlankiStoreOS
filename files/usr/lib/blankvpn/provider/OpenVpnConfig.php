<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

use DomainException;

/** A deliberately bounded importer for client profiles that OPNsense can represent natively. */
final class OpenVpnConfig
{
    public static function providerDefaults(string $provider, array $fields): array
    {
        if ($provider === 'ivpn' && trim((string)($fields['dns'] ?? '')) === '') {
            $fields['dns'] = '10.0.254.1';
        }
        return $fields;
    }

    public static function parse(string $text, array $overrides = [], string $provider = ''): array
    {
        if ($text === '' || strlen($text) > 131072 || str_contains($text, "\0")) {
            throw new DomainException('Choose a complete OpenVPN client profile under 128 KiB.');
        }
        $text = str_replace(["\r\n", "\r"], "\n", $text);
        $blocks = [];
        $text = preg_replace_callback('~<([a-z-]+)>\s*\n(.*?)\n</\1>~is', static function ($match) use (&$blocks) {
            $tag = strtolower($match[1]);
            if (!in_array($tag, ['ca', 'cert', 'key', 'tls-auth', 'tls-crypt', 'tls-crypt-v2'], true) || isset($blocks[$tag])) {
                throw new DomainException('This OpenVPN inline section is unsupported or duplicated: ' . $tag);
            }
            $blocks[$tag] = trim($match[2]) . "\n";
            return '';
        }, $text);
        if (preg_match('~</?[a-z-]+>~i', $text)) {
            throw new DomainException('Use an .ovpn profile with embedded CA, certificate, key, and TLS key sections.');
        }
        $settings = ['proto' => 'udp', 'port' => 1194, 'auth' => '', 'cipher' => '', 'verify' => '',
            'mtu' => '', 'reneg' => '', 'keepaliveInterval' => 10, 'keepaliveTimeout' => 60];
        $ignored = ['client', 'pull', 'nobind', 'persist-key', 'persist-tun', 'auth-nocache', 'tls-client',
            'resolv-retry', 'verb', 'mute', 'remote-random', 'explicit-exit-notify', 'float', 'fast-io',
            'setenv', 'sndbuf', 'rcvbuf', 'connect-retry', 'connect-retry-max', 'connect-timeout',
            'remote-random-hostname', 'persist-remote-ip'];
        foreach (explode("\n", $text) as $raw) {
            $line = trim(preg_replace('/\s+[;#].*$/', '', $raw));
            if ($line === '' || $line[0] === '#' || $line[0] === ';') continue;
            $parts = preg_split('/\s+/', $line);
            $directive = ltrim(strtolower(array_shift($parts)), '-');
            if (in_array($directive, $ignored, true)) continue;
            switch ($directive) {
                case 'dev':
                case 'dev-type':
                    if (($parts[0] ?? '') !== 'tun' && !preg_match('/^tun[0-9]+$/D', $parts[0] ?? '')) {
                        throw new DomainException('Only OpenVPN TUN client profiles are supported.');
                    }
                    break;
                case 'proto': $settings['proto'] = strtolower($parts[0] ?? ''); break;
                case 'remote':
                    if (count($settings['remotes'] ?? []) >= 8) throw new DomainException('An OpenVPN profile can use at most eight fallback remotes.');
                    $settings['remotes'][] = ['host' => $parts[0] ?? '', 'port' => $parts[1] ?? $settings['port']];
                    if (isset($parts[2]) && strtolower($parts[2]) !== $settings['proto']) {
                        throw new DomainException('OpenVPN fallback remotes must use the same transport.');
                    }
                    break;
                case 'remote-cert-tls':
                    if (($parts[0] ?? '') !== 'server') throw new DomainException('The OpenVPN profile must verify the server certificate.');
                    $settings['remoteCertTls'] = true;
                    break;
                case 'verify-x509-name': $settings['verify'] = implode(' ', $parts); break;
                case 'auth-user-pass':
                    if ($parts !== []) throw new DomainException('Enter OpenVPN username and password in the fields; credential files are not imported.');
                    $settings['needsCredentials'] = true;
                    break;
                case 'auth': $settings['auth'] = strtoupper($parts[0] ?? ''); break;
                case 'cipher':
                case 'data-ciphers-fallback': $settings['cipher'] = strtoupper($parts[0] ?? ''); break;
                case 'data-ciphers': $settings['dataCiphers'] = strtoupper($parts[0] ?? ''); break;
                case 'tun-mtu': $settings['mtu'] = $parts[0] ?? ''; break;
                case 'reneg-sec': $settings['reneg'] = $parts[0] ?? ''; break;
                case 'keepalive':
                    $settings['keepaliveInterval'] = $parts[0] ?? '';
                    $settings['keepaliveTimeout'] = $parts[1] ?? '';
                    break;
                case 'ping': $settings['keepaliveInterval'] = $parts[0] ?? ''; break;
                case 'ping-restart': $settings['keepaliveTimeout'] = $parts[0] ?? ''; break;
                case 'key-direction':
                    if (($parts[0] ?? '') !== '1') throw new DomainException('The OpenVPN TLS auth key must use client direction 1.');
                    break;
                case 'dhcp-option':
                    if (strtoupper($parts[0] ?? '') === 'DNS' && !isset($settings['dns'])) $settings['dns'] = $parts[1] ?? '';
                    break;
                case 'redirect-gateway':
                case 'route':
                case 'route-ipv6':
                case 'pull-filter':
                    // Blank VPN owns policy routes. Never import a router-wide route.
                    break;
                default:
                    throw new DomainException('Unsupported OpenVPN directive: ' . $directive . '. Use the manual form or attach a existing tunnel interface.');
            }
        }
        foreach (['host', 'port', 'proto', 'dns', 'username', 'password', 'ca', 'cert', 'key', 'tlsKey', 'tlsMode', 'verify', 'auth', 'cipher', 'dataCiphers', 'mtu', 'reneg', 'keepaliveInterval', 'keepaliveTimeout'] as $field) {
            if (array_key_exists($field, $overrides) && $overrides[$field] !== '') $settings[$field] = $overrides[$field];
        }
        if (isset($settings['remotes'])) {
            if (($overrides['port'] ?? '') !== '') {
                foreach ($settings['remotes'] as &$remote) $remote['port'] = $overrides['port'];
                unset($remote);
            }
            $settings['host'] = $settings['remotes'][0]['host'];
            $settings['port'] = $settings['remotes'][0]['port'];
        }
        foreach (['ca', 'cert', 'key'] as $field) $settings[$field] = $settings[$field] ?? ($blocks[$field] ?? '');
        foreach (['tls-auth' => 'auth', 'tls-crypt' => 'crypt', 'tls-crypt-v2' => 'crypt-v2'] as $field => $mode) {
            if (isset($blocks[$field])) {
                if (isset($settings['tlsMode'])) throw new DomainException('Choose one OpenVPN TLS key mode.');
                $settings['tlsMode'] = $mode;
                $settings['tlsKey'] = $blocks[$field];
            }
        }
        return self::validate(self::providerDefaults($provider, $settings));
    }

    public static function manual(array $settings): array
    {
        $settings['remoteCertTls'] = true;
        $settings['keepaliveInterval'] = $settings['keepaliveInterval'] ?? 10;
        $settings['keepaliveTimeout'] = $settings['keepaliveTimeout'] ?? 60;
        return self::validate($settings);
    }

    private static function validate(array $s): array
    {
        $remotes = $s['remotes'] ?? [['host' => $s['host'] ?? '', 'port' => $s['port'] ?? '']];
        foreach ($remotes as $remote) {
            $host = (string)($remote['host'] ?? '');
            if (strlen($host) > 253 || (!filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) &&
                !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME))) {
                throw new DomainException('Enter a valid OpenVPN server hostname or IP address.');
            }
            if (filter_var($remote['port'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1, 'max_range' => 65535]]) === false) {
                throw new DomainException('Enter an OpenVPN server port from 1 to 65535.');
            }
        }
        $s['remoteList'] = implode(',', array_map(static fn (array $remote): string => $remote['host'] . ':' . $remote['port'], $remotes));
        $proto = strtolower((string)($s['proto'] ?? ''));
        $s['proto'] = match ($proto) { 'udp', 'udp4' => 'udp4', 'tcp', 'tcp-client', 'tcp4' => 'tcp4', default => throw new DomainException('Choose OpenVPN UDP or TCP over IPv4.') };
        $dns = (string)($s['dns'] ?? '');
        if (!filter_var($dns, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) || Policy::contains('127.0.0.0/8', $dns) ||
            Policy::contains('224.0.0.0/4', $dns) || in_array($dns, ['0.0.0.0', '255.255.255.255'], true)) {
            throw new DomainException('Enter an IPv4 DNS resolver supplied by this VPN service.');
        }
        if (empty($s['remoteCertTls'])) throw new DomainException('OpenVPN server certificate verification is required.');
        if (!@openssl_x509_read((string)($s['ca'] ?? ''))) throw new DomainException('Add the VPN service CA certificate in PEM format.');
        if ((string)($s['cert'] ?? '') !== '' || (string)($s['key'] ?? '') !== '') {
            if (!@openssl_x509_read((string)($s['cert'] ?? '')) || !@openssl_pkey_get_private((string)($s['key'] ?? ''))) {
                throw new DomainException('Add a matching client certificate and private key in PEM format.');
            }
            $public = @openssl_pkey_get_public((string)$s['cert']);
            $private = @openssl_pkey_get_private((string)$s['key']);
            if (!$public || !$private || openssl_pkey_get_details($public)['key'] !== openssl_pkey_get_details($private)['key']) {
                throw new DomainException('The OpenVPN client certificate and private key do not match.');
            }
        }
        $user = (string)($s['username'] ?? '');
        $password = (string)($s['password'] ?? '');
        if (($user === '') !== ($password === '') || !empty($s['needsCredentials']) && $user === '' ||
            ($user === '' && (string)($s['cert'] ?? '') === '')) {
            throw new DomainException('Enter both OpenVPN username and password, or a client certificate and key.');
        }
        if (strpbrk($user . $password, "\r\n\0") !== false || strlen($user) > 256 || strlen($password) > 1024) {
            throw new DomainException('OpenVPN credentials must each be a single line.');
        }
        foreach (['ca', 'cert', 'key', 'tlsKey'] as $field) {
            if (strlen((string)($s[$field] ?? '')) > 32768) throw new DomainException('An OpenVPN certificate or key is too large.');
        }
        $mode = (string)($s['tlsMode'] ?? '');
        if (!in_array($mode, ['', 'auth', 'crypt', 'crypt-v2'], true) || ($mode === '') !== (empty($s['tlsKey']))) {
            throw new DomainException('Choose a valid OpenVPN TLS key mode and key together.');
        }
        foreach (['mtu' => [60, 65535], 'reneg' => [0, 86400]] as $field => [$min, $max]) {
            if (($s[$field] ?? '') !== '' && filter_var($s[$field], FILTER_VALIDATE_INT, ['options' => ['min_range' => $min, 'max_range' => $max]]) === false) {
                throw new DomainException('The OpenVPN ' . $field . ' value is invalid.');
            }
        }
        $interval = filter_var($s['keepaliveInterval'] ?? null, FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => 3600]]);
        $timeout = filter_var($s['keepaliveTimeout'] ?? null, FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 2, 'max_range' => 7200]]);
        if ($interval === false || $timeout === false || $timeout < $interval * 2) {
            throw new DomainException('OpenVPN keepalive timeout must be at least twice the interval.');
        }
        $s['keepaliveInterval'] = $interval;
        $s['keepaliveTimeout'] = $timeout;
        if ((string)($s['verify'] ?? '') !== '' && !preg_match('/^[A-Za-z0-9._ *:-]{1,255}$/D', (string)$s['verify'])) {
            throw new DomainException('The OpenVPN server certificate name is invalid.');
        }
        foreach (['auth', 'cipher', 'dataCiphers'] as $field) {
            if ((string)($s[$field] ?? '') !== '' && !preg_match('/^[A-Z0-9:-]{1,128}$/D', (string)$s[$field])) {
                throw new DomainException('The OpenVPN cipher or digest is invalid.');
            }
        }
        $s['host'] = $remotes[0]['host'];
        $s['port'] = (int)$remotes[0]['port'];
        $s['dns'] = $dns;
        return $s;
    }
}

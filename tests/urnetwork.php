<?php
declare(strict_types=1);
require __DIR__ . '/../files/usr/lib/blankvpn/provider/Urnetwork.php';

use OPNsense\BlankVpn\Urnetwork;

$method = new ReflectionMethod(Urnetwork::class, 'endpoint');
$endpoint = $method->invoke(null, 'https://token.proxy.example:443', 'Canada');
if ($endpoint !== ['host' => 'token.proxy.example', 'port' => 443, 'name' => 'URnetwork · Canada']) {
    throw new RuntimeException('URnetwork HTTPS proxy URL was parsed incorrectly.');
}
foreach (['http://token.proxy.example:443', 'https://user@proxy.example:443',
    'https://token.proxy.example:443/path', 'https://token.proxy.example:443/?key=secret'] as $unsafe) {
    try {
        $method->invoke(null, $unsafe, 'Canada');
        throw new RuntimeException('Unsafe URnetwork URL was accepted.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'Unsafe URnetwork URL was accepted.') throw $error;
    }
}
$proxy = new ReflectionMethod(Urnetwork::class, 'proxyEndpoint');
$socks = $proxy->invoke(null, [
    'https_proxy_url' => 'https://token.proxy.example:443',
    'socks_proxy_url' => 'tcp://socks.proxy.example:1080',
    'auth_token' => 'secret-token',
], 'Canada', 'socks5');
if ($socks !== ['host' => 'socks.proxy.example', 'port' => 1080,
    'name' => 'URnetwork · Canada', 'protocol' => 'socks5', 'username' => 'secret-token']) {
    throw new RuntimeException('URnetwork SOCKS5 proxy mapping failed.');
}
try {
    $proxy->invoke(null, ['https_proxy_url' => 'https://token.proxy.example:443'], 'Canada', 'socks5');
    throw new RuntimeException('Unavailable URnetwork SOCKS5 was accepted.');
} catch (DomainException $expected) { /* The account did not issue SOCKS5. */ }
echo "URnetwork proxy URL checks passed.\n";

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
echo "URnetwork proxy URL checks passed.\n";

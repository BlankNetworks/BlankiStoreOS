<?php
declare(strict_types=1);

require __DIR__ . '/ProxyImport.php';

use OPNsense\BlankVpn\ProxyImport;

try {
    $raw = file_get_contents('php://stdin', false, null, 0, ProxyImport::MAX_BYTES + 1);
    if ($raw === false || strlen($raw) > ProxyImport::MAX_BYTES) {
        throw new DomainException('Proxy input exceeds 4 MiB.');
    }
    if (($argv[1] ?? '') === 'manual') {
        $args = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
        $fields = ['name', 'protocol', 'host', 'port', 'username', 'secret', 'cipher', 'parameters'];
        $node = ProxyImport::manual(...array_map(static fn ($field) => (string)($args[$field] ?? ''), $fields));
        $result = ['nodes' => [$node['id'] => $node], 'skipped' => 0];
    } else {
        $result = ProxyImport::parse($raw);
    }
    echo json_encode($result, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
} catch (DomainException $e) {
    fwrite(STDERR, $e->getMessage());
    exit(1);
} catch (Throwable $e) {
    fwrite(STDERR, 'Unable to parse the proxy entry. Check the fields and installed PHP modules.');
    exit(1);
}

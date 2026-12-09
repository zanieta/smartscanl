<?php
// Call inside a trusted deployment smoke request; do not publish a diagnostic route.
function security360_web_sample(string $lockFile): array {
    if (!in_array(PHP_SAPI, ['fpm-fcgi', 'apache2handler', 'cgi-fcgi', 'litespeed'], true)) {
        throw new RuntimeException('Web SAPI required; CLI is not deployment evidence.');
    }
    $hash = hash_file('sha256', $lockFile);
    if ($hash === false) {
        throw new RuntimeException('Cannot read deployment lockfile.');
    }
    return ['sha256' => $hash, 'sapi' => PHP_SAPI, 'version' => PHP_VERSION, 'at' => time()];
}

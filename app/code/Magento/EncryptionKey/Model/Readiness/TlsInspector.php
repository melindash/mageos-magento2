<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * Reports whether the runtime's TLS libraries offer hybrid post-quantum key exchange by default.
 */
class TlsInspector
{
    /**
     * First OpenSSL release whose default TLS keyshares include X25519MLKEM768.
     */
    private const OPENSSL_HYBRID_DEFAULT = '3.5.0';

    private const LIBRARY_PATTERN =
        '/(OpenSSL|LibreSSL|BoringSSL|AWS-LC|GnuTLS|wolfSSL|mbedTLS|rustls|Schannel|SecureTransport)'
        . '(?:[\/ ]v?(\d+(?:\.\d+)*))?/i';

    /**
     * @return Check[]
     */
    public function inspect(): array
    {
        return [
            $this->evaluateCurl(function_exists('curl_version') ? (curl_version() ?: null) : null),
            $this->evaluateOpenSslExtension(defined('OPENSSL_VERSION_TEXT') ? OPENSSL_VERSION_TEXT : null),
            $this->evaluateSodium(defined('SODIUM_LIBRARY_VERSION') ? SODIUM_LIBRARY_VERSION : null),
        ];
    }

    /**
     * @param array|null $curlVersion Result of curl_version()
     * @return Check
     */
    public function evaluateCurl(?array $curlVersion): Check
    {
        $area = 'Outbound TLS (libcurl)';
        if ($curlVersion === null) {
            return new Check($area, Check::STATUS_WARN, 'ext-curl is not loaded.');
        }
        $library = (string)($curlVersion['ssl_version'] ?? '');

        return $this->evaluateLibrary(
            $area,
            $library,
            sprintf('libcurl %s with %s', $curlVersion['version'] ?? '?', $library !== '' ? $library : 'no TLS library')
        );
    }

    /**
     * @param string|null $versionText OPENSSL_VERSION_TEXT
     * @return Check
     */
    public function evaluateOpenSslExtension(?string $versionText): Check
    {
        $area = 'Outbound TLS (PHP streams, SOAP)';
        if ($versionText === null) {
            return new Check($area, Check::STATUS_WARN, 'ext-openssl is not loaded.');
        }

        return $this->evaluateLibrary($area, $versionText, 'ext-openssl with ' . $versionText);
    }

    /**
     * @param string|null $version SODIUM_LIBRARY_VERSION
     * @return Check
     */
    public function evaluateSodium(?string $version): Check
    {
        $area = 'Stored-data encryption';
        if ($version === null) {
            return new Check($area, Check::STATUS_WARN, 'ext-sodium is not loaded, so ChaCha20-Poly1305 is unavailable.');
        }

        return new Check(
            $area,
            Check::STATUS_PASS,
            sprintf('libsodium %s. ChaCha20-Poly1305 with a 256-bit key is quantum-safe.', $version)
        );
    }

    /**
     * @param string $area
     * @param string $libraryText
     * @param string $detail
     * @return Check
     */
    private function evaluateLibrary(string $area, string $libraryText, string $detail): Check
    {
        // Multi-SSL libcurl builds list their inactive backends in parentheses.
        $active = trim((string)preg_replace('/\([^)]*\)/', '', $libraryText));
        if (!preg_match(self::LIBRARY_PATTERN, $active, $match)) {
            return new Check(
                $area,
                Check::STATUS_WARN,
                $detail . '. Unrecognised TLS library: post-quantum key exchange unknown.'
            );
        }
        $library = strtolower($match[1]);
        $version = $match[2] ?? '';

        if ($library === 'openssl') {
            if ($version !== '' && version_compare($version, self::OPENSSL_HYBRID_DEFAULT, '>=')) {
                return new Check($area, Check::STATUS_PASS, $detail . '. Offers hybrid X25519MLKEM768 by default.');
            }

            return new Check(
                $area,
                Check::STATUS_WARN,
                $detail . '. Upgrade to OpenSSL 3.5 or later for hybrid post-quantum key exchange.'
            );
        }
        if ($library === 'boringssl' || $library === 'aws-lc') {
            return new Check(
                $area,
                Check::STATUS_INFO,
                $detail . '. Supports X25519MLKEM768; whether it is on by default depends on the build.'
            );
        }

        return new Check(
            $area,
            Check::STATUS_WARN,
            $detail . '. No hybrid post-quantum key exchange by default.'
        );
    }
}

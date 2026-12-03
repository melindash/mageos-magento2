<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * TLS library versions of the running PHP process.
 */
class TlsRuntime
{
    /**
     * Get the libcurl version and the TLS backend it was built with.
     *
     * @return string[]|null 'version' and 'ssl_version', or null when ext-curl is not loaded
     */
    public function getCurlVersion(): ?array
    {
        if (!function_exists('curl_version')) {
            return null;
        }
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        $version = curl_version();

        if (!is_array($version)) {
            return null;
        }

        return [
            'version' => (string)($version['version'] ?? ''),
            'ssl_version' => (string)($version['ssl_version'] ?? ''),
        ];
    }

    /**
     * Get the OpenSSL version ext-openssl was compiled against.
     *
     * @return string|null Null when ext-openssl is not loaded
     */
    public function getOpenSslHeaderVersionText(): ?string
    {
        return defined('OPENSSL_VERSION_TEXT') ? OPENSSL_VERSION_TEXT : null;
    }

    /**
     * Get the version of the OpenSSL library the process loaded.
     *
     * PHP exposes it only in the extension's info table. Every OpenSSL 3.x shares one soname, so it
     * can be older or newer than the version PHP was compiled against.
     *
     * @return string|null Null when it cannot be read
     */
    public function getOpenSslLibraryVersionText(): ?string
    {
        if (!extension_loaded('openssl')) {
            return null;
        }
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        ob_start();
        try {
            (new \ReflectionExtension('openssl'))->info();
        } finally {
            $info = (string)ob_get_clean();
        }

        return $this->parseOpenSslLibraryVersion($info);
    }

    /**
     * Read the library version from the extension's info table, which is text in the CLI and HTML elsewhere.
     *
     * @param string $info
     * @return string|null
     */
    public function parseOpenSslLibraryVersion(string $info): ?string
    {
        return preg_match('/OpenSSL Library Version\s*(?:=>|<\/td>\s*<td[^>]*>)\s*([^\r\n<]+)/', $info, $match)
            ? trim($match[1])
            : null;
    }
}

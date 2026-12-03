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
    public function getOpenSslVersionText(): ?string
    {
        return defined('OPENSSL_VERSION_TEXT') ? OPENSSL_VERSION_TEXT : null;
    }
}

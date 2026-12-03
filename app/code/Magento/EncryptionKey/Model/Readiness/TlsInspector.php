<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * Reports whether the CLI runtime's TLS libraries offer hybrid post-quantum key exchange by default.
 */
class TlsInspector implements InspectorInterface
{
    private const AREA_CURL = 'Outbound TLS, CLI runtime (libcurl)';
    private const AREA_STREAMS = 'Outbound TLS, CLI runtime (PHP streams, SOAP)';

    /**
     * First OpenSSL release line whose default TLS keyshares include X25519MLKEM768: major, minor.
     */
    private const OPENSSL_HYBRID_DEFAULT = [3, 5];

    private const LIBRARY_PATTERN =
        '/(?<![A-Za-z0-9])(OpenSSL|LibreSSL|BoringSSL|AWS-LC|GnuTLS|wolfSSL|mbedTLS|rustls|Schannel|SecureTransport)'
        . '(?:[\/ ]v?(\d+)\.(\d+)[0-9.]*(-(?:alpha|beta|dev|pre|rc)[0-9]*)?)?/i';

    /**
     * @param TlsRuntime $runtime
     */
    public function __construct(
        private readonly TlsRuntime $runtime
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        return [$this->inspectCurl(), $this->inspectOpenSslExtension()];
    }

    /**
     * Check the TLS library libcurl uses.
     *
     * @return CheckResult
     */
    private function inspectCurl(): CheckResult
    {
        $curl = $this->runtime->getCurlVersion();
        if ($curl === null) {
            return new CheckResult(self::AREA_CURL, CheckStatus::Warn, 'ext-curl is not loaded.');
        }
        if ($curl['ssl_version'] === '') {
            return new CheckResult(
                self::AREA_CURL,
                CheckStatus::Warn,
                sprintf('libcurl %s was built without a TLS library.', $curl['version'])
            );
        }

        return $this->evaluateLibrary(
            self::AREA_CURL,
            // Multi-SSL libcurl builds list their inactive backends in parentheses.
            trim((string)preg_replace('/\([^)]*\)/', '', $curl['ssl_version'])),
            sprintf('libcurl %s with %s', $curl['version'], $curl['ssl_version'])
        );
    }

    /**
     * Check the OpenSSL library behind PHP streams.
     *
     * @return CheckResult
     */
    private function inspectOpenSslExtension(): CheckResult
    {
        $header = $this->runtime->getOpenSslHeaderVersionText();
        if ($header === null) {
            return new CheckResult(self::AREA_STREAMS, CheckStatus::Warn, 'ext-openssl is not loaded.');
        }
        $library = $this->runtime->getOpenSslLibraryVersionText();
        if ($library === null) {
            // The header version alone gives no verdict: the library loaded at run time can be older or newer.
            return new CheckResult(
                self::AREA_STREAMS,
                CheckStatus::Info,
                'ext-openssl built against ' . $header . '. The library loaded at run time was not determined, '
                . 'so post-quantum key exchange is not determined.'
            );
        }

        return $this->evaluateLibrary(self::AREA_STREAMS, $library, 'ext-openssl running ' . $library);
    }

    /**
     * Judge a TLS library by name and version.
     *
     * Only OpenSSL gets a verdict: for the other libraries hybrid key exchange depends on build
     * options or on versions this check does not track.
     *
     * @param string $area
     * @param string $libraryText
     * @param string $detail
     * @return CheckResult
     */
    private function evaluateLibrary(string $area, string $libraryText, string $detail): CheckResult
    {
        if (!preg_match(self::LIBRARY_PATTERN, $libraryText, $match)) {
            return new CheckResult(
                $area,
                CheckStatus::Info,
                $detail . '. Unrecognised TLS library; post-quantum key exchange not determined.'
            );
        }
        if (strtolower($match[1]) !== 'openssl') {
            return new CheckResult(
                $area,
                CheckStatus::Info,
                $detail . '. Post-quantum key exchange not determined for this library; check its documentation.'
            );
        }
        if (!isset($match[2], $match[3]) || $match[2] === '') {
            return new CheckResult($area, CheckStatus::Info, $detail . '. OpenSSL version not determined.');
        }

        $version = [(int)$match[2], (int)$match[3]];
        if ($version < self::OPENSSL_HYBRID_DEFAULT) {
            return new CheckResult(
                $area,
                CheckStatus::Warn,
                $detail . '. Upgrade to OpenSSL 3.5 or later for hybrid post-quantum key exchange.'
            );
        }
        if ($version === self::OPENSSL_HYBRID_DEFAULT && ($match[4] ?? '') !== '') {
            return new CheckResult(
                $area,
                CheckStatus::Info,
                $detail . '. Pre-release of OpenSSL 3.5; default key exchange not determined.'
            );
        }

        return new CheckResult(
            $area,
            CheckStatus::Pass,
            $detail . '. Offers hybrid X25519MLKEM768 by default, unless openssl.cnf restricts the groups.'
        );
    }
}

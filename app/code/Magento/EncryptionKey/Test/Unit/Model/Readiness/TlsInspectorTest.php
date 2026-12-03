<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CheckStatus;
use Magento\EncryptionKey\Model\Readiness\TlsInspector;
use Magento\EncryptionKey\Model\Readiness\TlsRuntime;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class TlsInspectorTest extends TestCase
{
    private const HYBRID = 'X25519MLKEM768 by default';
    private const UPGRADE = 'Upgrade to OpenSSL 3.5';
    private const UNDETERMINED = 'not determined';

    /**
     * @param string $sslVersion
     * @param CheckStatus $status
     * @param string $fragment
     * @return void
     */
    #[DataProvider('curlProvider')]
    public function testCurl(string $sslVersion, CheckStatus $status, string $fragment): void
    {
        $result = $this->inspect(['version' => '8.11.1', 'ssl_version' => $sslVersion], null, null)[0];

        $this->assertSame($status, $result->getStatus(), $result->getDetail());
        $this->assertStringContainsString($fragment, $result->getDetail());
        $this->assertSame('Outbound TLS, CLI runtime (libcurl)', $result->getArea());
    }

    /**
     * @return array
     */
    public static function curlProvider(): array
    {
        $pass = CheckStatus::Pass;
        $info = CheckStatus::Info;
        $warn = CheckStatus::Warn;

        return [
            'openssl 3.5.0' => ['OpenSSL/3.5.0', $pass, self::HYBRID],
            'openssl 3.5, two parts' => ['OpenSSL/3.5', $pass, self::HYBRID],
            'openssl 3.6.1' => ['OpenSSL/3.6.1', $pass, self::HYBRID],
            'openssl 3.10.0' => ['OpenSSL/3.10.0', $pass, self::HYBRID],
            'openssl 4.0.0' => ['OpenSSL/4.0.0', $pass, self::HYBRID],
            'lower case' => ['openssl/3.5.1', $pass, self::HYBRID],
            'openssl 3.4.1' => ['OpenSSL/3.4.1', $warn, self::UPGRADE],
            'openssl 3.0.13' => ['OpenSSL/3.0.13', $warn, self::UPGRADE],
            'openssl 1.1.1w' => ['OpenSSL/1.1.1w', $warn, self::UPGRADE],
            'quictls build' => ['OpenSSL/3.1.5+quic', $warn, self::UPGRADE],
            'openssl 3.5.0 pre-release' => ['OpenSSL/3.5.0-alpha1', $info, 'Pre-release'],
            'openssl 3.6.0 pre-release' => ['OpenSSL/3.6.0-beta1', $pass, self::HYBRID],
            'openssl, no version' => ['OpenSSL', $info, 'version ' . self::UNDETERMINED],
            'name embedded in another' => ['NotOpenSSL/3.5.0', $info, 'Unrecognised TLS library'],
            'libressl' => ['LibreSSL/3.3.6', $info, self::UNDETERMINED . ' for this library'],
            'boringssl' => ['BoringSSL', $info, self::UNDETERMINED . ' for this library'],
            'aws-lc' => ['AWS-LC/1.40.0', $info, self::UNDETERMINED . ' for this library'],
            'gnutls' => ['GnuTLS/3.8.3', $info, self::UNDETERMINED . ' for this library'],
            'securetransport' => ['SecureTransport', $info, self::UNDETERMINED . ' for this library'],
            'multi-ssl, openssl active' => ['(SecureTransport) OpenSSL/3.5.2', $pass, self::HYBRID],
            'multi-ssl, openssl inactive' => ['SecureTransport (OpenSSL/3.5.2)', $info, 'for this library'],
            'multi-ssl, old openssl active' => ['(GnuTLS/3.8.3) OpenSSL/3.0.2', $warn, self::UPGRADE],
            'unrecognised' => ['Mystery/1.0', $info, 'Unrecognised TLS library'],
            'no tls library' => ['', $warn, 'without a TLS library'],
        ];
    }

    public function testCurlNotLoaded(): void
    {
        $result = $this->inspect(null, null, null)[0];

        $this->assertSame(CheckStatus::Warn, $result->getStatus());
        $this->assertStringContainsString('ext-curl is not loaded', $result->getDetail());
    }

    /**
     * @param string|null $header
     * @param string|null $library
     * @param CheckStatus $status
     * @param string $fragment
     * @return void
     */
    #[DataProvider('openSslTextProvider')]
    public function testOpenSslExtension(?string $header, ?string $library, CheckStatus $status, string $fragment): void
    {
        $result = $this->inspect(null, $header, $library)[1];

        $this->assertSame('Outbound TLS, CLI runtime (PHP streams, SOAP)', $result->getArea());
        $this->assertSame($status, $result->getStatus(), $result->getDetail());
        $this->assertStringContainsString($fragment, $result->getDetail());
    }

    /**
     * @return array
     */
    public static function openSslTextProvider(): array
    {
        $new = 'OpenSSL 3.5.0 8 Apr 2025';
        $old = 'OpenSSL 3.0.13 30 Jan 2024';

        return [
            'openssl 3.5' => [$new, $new, CheckStatus::Pass, 'ext-openssl running OpenSSL 3.5.0'],
            'openssl 3.0' => [$old, $old, CheckStatus::Warn, self::UPGRADE],
            // The verdict follows the library the process loaded, whatever PHP was compiled against.
            'built against 3.5, running 3.0' => [$new, $old, CheckStatus::Warn, self::UPGRADE],
            'built against 3.0, running 3.5' => [$old, $new, CheckStatus::Pass, self::HYBRID],
            'runtime library unknown' => [$new, null, CheckStatus::Info, 'built against OpenSSL 3.5.0'],
            'libressl' => ['LibreSSL 3.3.6', 'LibreSSL 3.3.6', CheckStatus::Info, self::UNDETERMINED],
            // Only libcurl lists inactive backends in parentheses, so here they are not stripped.
            'parenthesised' => [$new, '(OpenSSL 3.5.0)', CheckStatus::Pass, self::HYBRID],
            'empty' => ['', '', CheckStatus::Info, 'Unrecognised TLS library'],
            'not loaded' => [null, null, CheckStatus::Warn, 'ext-openssl is not loaded'],
        ];
    }

    /**
     * @param string[]|null $curlVersion
     * @param string|null $openSslHeader
     * @param string|null $openSslLibrary
     * @return CheckResult[]
     */
    private function inspect(?array $curlVersion, ?string $openSslHeader, ?string $openSslLibrary): array
    {
        $runtime = $this->createStub(TlsRuntime::class);
        $runtime->method('getCurlVersion')->willReturn($curlVersion);
        $runtime->method('getOpenSslHeaderVersionText')->willReturn($openSslHeader);
        $runtime->method('getOpenSslLibraryVersionText')->willReturn($openSslLibrary);

        return (new TlsInspector($runtime))->inspect();
    }
}

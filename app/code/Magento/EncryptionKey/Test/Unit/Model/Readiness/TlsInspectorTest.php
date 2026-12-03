<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\Check;
use Magento\EncryptionKey\Model\Readiness\TlsInspector;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class TlsInspectorTest extends TestCase
{
    /**
     * @var TlsInspector
     */
    private TlsInspector $inspector;

    protected function setUp(): void
    {
        $this->inspector = new TlsInspector();
    }

    #[DataProvider('curlProvider')]
    public function testEvaluateCurl(string $sslVersion, string $expectedStatus): void
    {
        $check = $this->inspector->evaluateCurl(['version' => '8.11.1', 'ssl_version' => $sslVersion]);

        $this->assertSame($expectedStatus, $check->getStatus(), $check->getDetail());
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function curlProvider(): array
    {
        return [
            'openssl 3.5.0' => ['OpenSSL/3.5.0', Check::STATUS_PASS],
            'openssl 3.6.1' => ['OpenSSL/3.6.1', Check::STATUS_PASS],
            'openssl 3.0.13' => ['OpenSSL/3.0.13', Check::STATUS_WARN],
            'openssl 3.4.1' => ['OpenSSL/3.4.1', Check::STATUS_WARN],
            'quictls build' => ['OpenSSL/3.1.5+quic', Check::STATUS_WARN],
            'libressl' => ['LibreSSL/3.3.6', Check::STATUS_WARN],
            'boringssl' => ['BoringSSL', Check::STATUS_INFO],
            'aws-lc' => ['AWS-LC/1.40.0', Check::STATUS_INFO],
            'gnutls' => ['GnuTLS/3.8.3', Check::STATUS_WARN],
            'multi-ssl, openssl active' => ['(SecureTransport) OpenSSL/3.5.2', Check::STATUS_PASS],
            'multi-ssl, openssl inactive' => ['SecureTransport (OpenSSL/3.5.2)', Check::STATUS_WARN],
            'unrecognised' => ['Mystery/1.0', Check::STATUS_WARN],
            'no tls library' => ['', Check::STATUS_WARN],
        ];
    }

    public function testEvaluateCurlWithoutExtension(): void
    {
        $this->assertSame(Check::STATUS_WARN, $this->inspector->evaluateCurl(null)->getStatus());
    }

    #[DataProvider('openSslTextProvider')]
    public function testEvaluateOpenSslExtension(?string $versionText, string $expectedStatus): void
    {
        $this->assertSame($expectedStatus, $this->inspector->evaluateOpenSslExtension($versionText)->getStatus());
    }

    /**
     * @return array<string, array{string|null, string}>
     */
    public static function openSslTextProvider(): array
    {
        return [
            'openssl 3.5' => ['OpenSSL 3.5.0 8 Apr 2025', Check::STATUS_PASS],
            'openssl 3.0' => ['OpenSSL 3.0.13 30 Jan 2024', Check::STATUS_WARN],
            'libressl' => ['LibreSSL 3.3.6', Check::STATUS_WARN],
            'not loaded' => [null, Check::STATUS_WARN],
        ];
    }

    public function testEvaluateSodium(): void
    {
        $this->assertSame(Check::STATUS_PASS, $this->inspector->evaluateSodium('1.0.20')->getStatus());
        $this->assertSame(Check::STATUS_WARN, $this->inspector->evaluateSodium(null)->getStatus());
    }
}

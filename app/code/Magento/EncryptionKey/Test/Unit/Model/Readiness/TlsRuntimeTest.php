<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\TlsRuntime;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;
use PHPUnit\Framework\TestCase;

class TlsRuntimeTest extends TestCase
{
    /**
     * @param string $info
     * @param string|null $version
     * @return void
     */
    #[DataProvider('infoProvider')]
    public function testParseOpenSslLibraryVersion(string $info, ?string $version): void
    {
        $this->assertSame($version, (new TlsRuntime())->parseOpenSslLibraryVersion($info));
    }

    /**
     * @return array
     */
    public static function infoProvider(): array
    {
        return [
            'cli' => [
                "openssl\n\nOpenSSL support => enabled\nOpenSSL Library Version => OpenSSL 3.5.0 8 Apr 2025 \n"
                . "OpenSSL Header Version => OpenSSL 3.0.15 3 Sep 2024\n",
                'OpenSSL 3.5.0 8 Apr 2025',
            ],
            'html' => [
                '<tr><td class="e">OpenSSL Library Version </td><td class="v">OpenSSL 3.0.15 3 Sep 2024 </td></tr>'
                . '<tr><td class="e">OpenSSL Header Version </td><td class="v">OpenSSL 3.5.0 8 Apr 2025 </td></tr>',
                'OpenSSL 3.0.15 3 Sep 2024',
            ],
            'header version only' => ["OpenSSL Header Version => OpenSSL 3.5.0 8 Apr 2025\n", null],
            'empty' => ['', null],
        ];
    }

    #[RequiresPhpExtension('openssl')]
    public function testLibraryVersionOfThisProcessIsRead(): void
    {
        $version = (new TlsRuntime())->getOpenSslLibraryVersionText();

        $this->assertNotNull($version);
        $this->assertMatchesRegularExpression('/^\S+ \d+\.\d+\S*( .*\S)?$/D', $version);
    }
}

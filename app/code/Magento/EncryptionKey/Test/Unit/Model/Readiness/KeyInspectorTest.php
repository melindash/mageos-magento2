<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckStatus;
use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\EncryptionKey\Model\Readiness\KeyInspector;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class KeyInspectorTest extends TestCase
{
    /**
     * @param bool[] $strengths
     * @param CheckStatus $status
     * @param string $fragment
     * @return void
     */
    #[DataProvider('strengthProvider')]
    public function testInspect(array $strengths, CheckStatus $status, string $fragment): void
    {
        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('getStrengths')->willReturn($strengths);

        $results = (new KeyInspector($cryptKeys))->inspect();

        $this->assertCount(1, $results);
        $this->assertSame($status, $results[0]->getStatus());
        $this->assertStringContainsString($fragment, $results[0]->getDetail());
    }

    /**
     * @return array
     */
    public static function strengthProvider(): array
    {
        return [
            'no key' => [[], CheckStatus::Warn, 'No crypt/key'],
            'strong' => [[true], CheckStatus::Pass, 'key version 0, which has the format of a 256-bit random key'],
            'legacy' => [[false], CheckStatus::Warn, 'Run bin/magento encryption:key:change without --key to add'],
            'rotated to strong' => [[false, true], CheckStatus::Pass, '1 older key(s) are not in that format'],
            'newest is legacy' => [
                [true, false],
                CheckStatus::Warn,
                'key version 1, which is not a base64-encoded 32-byte random key',
            ],
        ];
    }

    public function testStrongKeyDetail(): void
    {
        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('getStrengths')->willReturn([true]);

        $this->assertSame(
            '1 key(s); new values are written with key version 0, which has the format of a 256-bit random key '
            . '(its randomness cannot be checked). ChaCha20-Poly1305 and HMAC with a 256-bit key are quantum-safe.',
            (new KeyInspector($cryptKeys))->inspect()[0]->getDetail()
        );
    }
}

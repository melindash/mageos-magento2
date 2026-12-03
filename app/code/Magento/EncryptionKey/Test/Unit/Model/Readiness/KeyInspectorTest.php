<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\EncryptionKey\Model\Readiness\KeyInspector;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class KeyInspectorTest extends TestCase
{
    /**
     * @param bool[] $strengths
     * @param string $status
     * @param string $fragment
     * @return void
     */
    #[DataProvider('strengthProvider')]
    public function testInspect(array $strengths, string $status, string $fragment): void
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
            'no key' => [[], CheckResult::STATUS_WARN, 'No crypt/key'],
            'strong' => [[true], CheckResult::STATUS_PASS, 'key version 0, a 256-bit random key'],
            'legacy' => [[false], CheckResult::STATUS_WARN, 'encryption:key:change'],
            'rotated to strong' => [[false, true], CheckResult::STATUS_PASS, '1 older key(s) are legacy'],
            'newest is legacy' => [[true, false], CheckResult::STATUS_WARN, 'key version 1, a legacy 32-character key'],
        ];
    }
}

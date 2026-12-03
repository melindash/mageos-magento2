<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckStatus;
use Magento\EncryptionKey\Model\Readiness\CiphertextClassifier;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class CiphertextClassifierTest extends TestCase
{
    /**
     * @param string $value
     * @param int $latestKeyVersion
     * @param string $bucket
     * @return void
     */
    #[DataProvider('valueProvider')]
    public function testClassify(string $value, int $latestKeyVersion, string $bucket): void
    {
        $this->assertSame($bucket, (new CiphertextClassifier())->classify($value, $latestKeyVersion));
    }

    /**
     * @return array
     */
    public static function valueProvider(): array
    {
        return [
            'current key and cipher' => ['1:3:abc=', 1, 'current/3'],
            'old key, current cipher' => ['0:3:abc=', 1, 'old/3'],
            'key not in env.php' => ['2:3:abc=', 1, 'missing/3'],
            'zero-padded key' => ['01:3:abc=', 1, 'current/3'],
            'nine-digit key' => ['000000001:3:abc=', 1, 'current/3'],
            'ten-digit key' => ['0000000001:3:abc=', 1, 'other/3'],
            'non-numeric key' => ['x:3:abc=', 1, 'other/3'],
            'key with trailing newline' => ["1\n:3:abc=", 1, 'other/3'],
            'empty key' => [':3:abc=', 1, 'other/3'],
            'zero-padded cipher' => ['1:03:abc=', 1, 'current/other'],
            'cipher with trailing space' => ['1:3 :abc=', 1, 'current/other'],
            'rijndael-256 with iv' => ['1:2:iv:abc=', 1, 'current/2'],
            'four parts with another marker' => ['1:3:iv:abc=', 1, 'current/2'],
            'more than four parts' => ['1:9:iv:ab:cd', 1, 'current/2'],
            'rijndael-128' => ['0:1:abc=', 0, 'current/1'],
            'unknown cipher' => ['0:9:abc=', 0, 'current/other'],
            'no key version' => ['2:abc=', 0, 'current/2'],
            'no key version, rotated' => ['2:abc=', 1, 'old/2'],
            'no key version, bad cipher' => ['10:30', 0, 'current/other'],
            'unversioned' => ['abc=', 0, 'current/unversioned'],
            'unversioned, rotated' => ['abc=', 3, 'old/unversioned'],
            'no key configured' => ['0:3:abc=', -1, 'missing/3'],
        ];
    }

    public function testSummariseEmpty(): void
    {
        $result = (new CiphertextClassifier())->summarise('Area', [], 'Advice.');

        $this->assertSame(CheckStatus::Info, $result->getStatus());
        $this->assertSame('No values.', $result->getDetail());
    }

    public function testSummariseCurrent(): void
    {
        $result = (new CiphertextClassifier())->summarise('Area', ['current/3' => '7'], 'Advice.');

        $this->assertSame(CheckStatus::Pass, $result->getStatus());
        $this->assertSame('7 value(s), all ChaCha20-Poly1305 under the newest key.', $result->getDetail());
    }

    public function testSummariseOldKeyWithCurrentCipherWarns(): void
    {
        $result = (new CiphertextClassifier())->summarise('Area', ['current/3' => 5, 'old/3' => 2], 'Advice.');

        $this->assertSame(CheckStatus::Warn, $result->getStatus());
        $this->assertSame('7 value(s): 2 under an older key version. Advice.', $result->getDetail());
    }

    public function testSummariseCountsCipherAndKeySeparately(): void
    {
        $result = (new CiphertextClassifier())->summarise(
            'Area',
            ['current/unversioned' => 1, 'old/0' => 3, 'old/2' => 4, 'other/other' => 5],
            'Advice.'
        );

        $this->assertSame(CheckStatus::Warn, $result->getStatus());
        $this->assertSame(
            '13 value(s): 3 Blowfish; 4 Rijndael-256; 1 unversioned (Blowfish or plaintext); '
            . '5 unrecognised cipher marker; 7 under an older key version; '
            . '5 with an unrecognised key marker. Advice.',
            $result->getDetail()
        );
    }

    public function testSummariseWarnsAgainstReEncryptingValuesWithAMissingKey(): void
    {
        $result = (new CiphertextClassifier())->summarise('Area', ['current/3' => 1, 'missing/3' => 2], 'Advice.');

        $this->assertSame(CheckStatus::Warn, $result->getStatus());
        $this->assertSame(
            '3 value(s): 2 naming a key version that is not in env.php (cannot be decrypted). '
            . 'Restore the missing key version in env.php before any re-encryption: '
            . 'bin/magento encryption:data:re-encrypt replaces a value it cannot decrypt with an empty one. Advice.',
            $result->getDetail()
        );
    }

    public function testSummariseReportsBucketsOutsideTheFixedLists(): void
    {
        $result = (new CiphertextClassifier())->summarise('Area', ['current/3 ' => 1, 'odd/3' => 1], 'Advice.');

        $this->assertSame(CheckStatus::Warn, $result->getStatus());
        $this->assertSame(
            '2 value(s): 1 unrecognised cipher marker; 1 with an unrecognised key marker. Advice.',
            $result->getDetail()
        );
    }
}

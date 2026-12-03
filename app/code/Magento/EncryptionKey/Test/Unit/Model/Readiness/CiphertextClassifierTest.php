<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CiphertextClassifier;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class CiphertextClassifierTest extends TestCase
{
    /**
     * @param string $value
     * @param int $latestKeyVersion
     * @param string $keyState
     * @param string $cipher
     * @return void
     */
    #[DataProvider('valueProvider')]
    public function testClassify(string $value, int $latestKeyVersion, string $keyState, string $cipher): void
    {
        $this->assertSame([$keyState, $cipher], (new CiphertextClassifier())->classify($value, $latestKeyVersion));
    }

    /**
     * @return array
     */
    public static function valueProvider(): array
    {
        return [
            'current key and cipher' => ['1:3:abc=', 1, 'current', '3'],
            'old key, current cipher' => ['0:3:abc=', 1, 'old', '3'],
            'key not in env.php' => ['2:3:abc=', 1, 'missing', '3'],
            'zero-padded key' => ['01:3:abc=', 1, 'current', '3'],
            'non-numeric key' => ['x:3:abc=', 1, 'other', '3'],
            'rijndael-256 with iv' => ['1:2:iv:abc=', 1, 'current', '2'],
            'more than four parts' => ['1:9:iv:ab:cd', 1, 'current', '2'],
            'rijndael-128' => ['0:1:abc=', 0, 'current', '1'],
            'unknown cipher' => ['0:9:abc=', 0, 'current', 'other'],
            'no key version' => ['2:abc=', 0, 'current', '2'],
            'no key version, rotated' => ['2:abc=', 1, 'old', '2'],
            'no key version, bad cipher' => ['10:30', 0, 'current', 'other'],
            'unversioned' => ['abc=', 0, 'current', 'unversioned'],
            'unversioned, rotated' => ['abc=', 3, 'old', 'unversioned'],
            'no key configured' => ['0:3:abc=', -1, 'missing', '3'],
        ];
    }

    public function testSummariseEmpty(): void
    {
        $result = (new CiphertextClassifier())->summarise('Area', [], 'Advice.');

        $this->assertSame(CheckResult::STATUS_INFO, $result->getStatus());
        $this->assertSame('No values.', $result->getDetail());
    }

    public function testSummariseCurrent(): void
    {
        $result = (new CiphertextClassifier())->summarise(
            'Area',
            [['key_state' => 'current', 'cipher' => '3', 'total' => '7']],
            'Advice.'
        );

        $this->assertSame(CheckResult::STATUS_PASS, $result->getStatus());
        $this->assertSame('7 value(s), all ChaCha20-Poly1305 under the newest key.', $result->getDetail());
    }

    public function testSummariseOldKeyWithCurrentCipherWarns(): void
    {
        $result = (new CiphertextClassifier())->summarise(
            'Area',
            [
                ['key_state' => 'current', 'cipher' => '3', 'total' => 5],
                ['key_state' => 'old', 'cipher' => '3', 'total' => 2],
            ],
            'Advice.'
        );

        $this->assertSame(CheckResult::STATUS_WARN, $result->getStatus());
        $this->assertSame('7 value(s): 2 under an older key version. Advice.', $result->getDetail());
    }

    public function testSummariseCountsCipherAndKeySeparately(): void
    {
        $result = (new CiphertextClassifier())->summarise(
            'Area',
            [
                ['key_state' => 'current', 'cipher' => 'unversioned', 'total' => 1],
                ['key_state' => 'missing', 'cipher' => '3', 'total' => 2],
                ['key_state' => 'old', 'cipher' => '0', 'total' => 3],
                ['key_state' => 'old', 'cipher' => '2', 'total' => 4],
                ['key_state' => 'other', 'cipher' => 'other', 'total' => 5],
            ],
            'Advice.'
        );

        $this->assertSame(CheckResult::STATUS_WARN, $result->getStatus());
        $this->assertSame(
            '15 value(s): 3 Blowfish; 4 Rijndael-256; 1 unversioned (Blowfish or plaintext); '
            . '5 unrecognised cipher marker; 7 under an older key version; '
            . '2 naming a key version that is not in env.php (cannot be decrypted); '
            . '5 with an unrecognised key marker. Advice.',
            $result->getDetail()
        );
    }
}

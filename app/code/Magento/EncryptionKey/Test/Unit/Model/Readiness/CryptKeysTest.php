<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Config\ConfigOptionsListConstants;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class CryptKeysTest extends TestCase
{
    /**
     * @param string|null $configured
     * @param bool[] $strengths
     * @param int $latest
     * @param bool $latestStrong
     * @return void
     */
    #[DataProvider('keyProvider')]
    public function testKeys(?string $configured, array $strengths, int $latest, bool $latestStrong): void
    {
        $deploymentConfig = $this->createStub(DeploymentConfig::class);
        $deploymentConfig->method('get')
            ->willReturnMap([[ConfigOptionsListConstants::CONFIG_PATH_CRYPT_KEY, null, $configured]]);
        $keys = new CryptKeys($deploymentConfig);

        $this->assertSame($strengths, $keys->getStrengths());
        $this->assertSame($latest, $keys->getLatestVersion());
        $this->assertSame($latestStrong, $keys->isLatestStrong());
    }

    /**
     * @return array
     */
    public static function keyProvider(): array
    {
        $strong = 'base64' . base64_encode(str_repeat("\xF1", 32));
        $legacy = str_repeat('a', 32);

        return [
            'none' => [null, [], -1, false],
            'blank' => [" \n", [], -1, false],
            'strong' => [$strong, [true], 0, true],
            'legacy' => [$legacy, [false], 0, false],
            'legacy then strong' => [$legacy . "\n" . $strong, [false, true], 1, true],
            'strong then legacy' => [$strong . "\n" . $legacy, [true, false], 1, false],
            'prefixed but 16 bytes' => ['base64' . base64_encode(str_repeat("\xF1", 16)), [false], 0, false],
            'prefixed legacy key' => ['base64' . base64_encode($legacy), [false], 0, false],
            'prefixed but not base64' => ['base64!!!!', [false], 0, false],
        ];
    }
}

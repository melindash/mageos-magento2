<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\EncryptionKey\Model\Readiness\JwtInspector;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Module\ModuleListInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class JwtInspectorTest extends TestCase
{
    /**
     * @param string|null $algorithm
     * @param string|null $contentAlgorithm
     * @param bool $strongKey
     * @param string[] $statuses
     * @param string $fragment
     * @return void
     */
    #[DataProvider('algorithmProvider')]
    public function testInspect(
        ?string $algorithm,
        ?string $contentAlgorithm,
        bool $strongKey,
        array $statuses,
        string $fragment
    ): void {
        $results = $this->inspect(true, $algorithm, $contentAlgorithm, $strongKey);

        $this->assertSame($statuses, array_map(fn (CheckResult $r): string => $r->getStatus(), $results));
        $this->assertStringContainsString($fragment, $results[0]->getDetail());
    }

    /**
     * @return array
     */
    public static function algorithmProvider(): array
    {
        $pass = CheckResult::STATUS_PASS;
        $info = CheckResult::STATUS_INFO;
        $warn = CheckResult::STATUS_WARN;

        return [
            'default' => ['HS256', 'A128GCM', true, [$pass], 'HMAC signature'],
            'hmac with legacy key' => ['HS512', 'A128GCM', false, [$warn], 'not a 256-bit random key'],
            'key wrap, 128-bit content' => ['A256KW', 'A128GCM', true, [$pass, $info], 'symmetric key wrapping'],
            'key wrap, 256-bit content' => ['A128GCMKW', 'A256GCM', true, [$pass, $pass], 'symmetric key wrapping'],
            'key wrap, unknown content' => ['A256KW', 'XC20P', true, [$pass, $info], 'symmetric key wrapping'],
            'key wrap with legacy key' => ['A256KW', 'A256GCM', false, [$warn, $pass], 'not a 256-bit random key'],
            'rsa signature' => ['RS256', 'A128GCM', true, [$warn], 'public-key algorithm'],
            'ecdsa signature' => ['ES384', null, true, [$warn], 'public-key algorithm'],
            'rsa key transport' => ['RSA-OAEP-256', 'A256GCM', true, [$warn], 'public-key algorithm'],
            'ecdh' => ['ECDH-ES+A256KW', 'A256GCM', true, [$warn], 'public-key algorithm'],
            'none' => ['none', null, true, [$warn], 'unsigned'],
            'none, upper case' => ['NONE', null, true, [$warn], 'unsigned'],
            'unknown' => ['ML-DSA-65', null, true, [$warn], 'review it by hand'],
            'hmac look-alike' => ['HS256X', null, true, [$warn], 'review it by hand'],
            'not configured' => [null, null, true, [$info], 'Not configured'],
        ];
    }

    public function testModuleDisabled(): void
    {
        $results = $this->inspect(false, null, null, true);

        $this->assertCount(1, $results);
        $this->assertSame(CheckResult::STATUS_INFO, $results[0]->getStatus());
        $this->assertStringContainsString('not enabled', $results[0]->getDetail());
    }

    /**
     * @param bool $moduleEnabled
     * @param string|null $algorithm
     * @param string|null $contentAlgorithm
     * @param bool $strongKey
     * @return CheckResult[]
     */
    private function inspect(bool $moduleEnabled, ?string $algorithm, ?string $contentAlgorithm, bool $strongKey): array
    {
        $scopeConfig = $this->createStub(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnMap([
            ['webapi/jwtauth/jwt_alg', ScopeConfigInterface::SCOPE_TYPE_DEFAULT, null, $algorithm],
            ['webapi/jwtauth/jwe_alg', ScopeConfigInterface::SCOPE_TYPE_DEFAULT, null, $contentAlgorithm],
        ]);
        $moduleList = $this->createStub(ModuleListInterface::class);
        $moduleList->method('has')->willReturn($moduleEnabled);
        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('isLatestStrong')->willReturn($strongKey);

        return (new JwtInspector($scopeConfig, $moduleList, $cryptKeys))->inspect();
    }
}

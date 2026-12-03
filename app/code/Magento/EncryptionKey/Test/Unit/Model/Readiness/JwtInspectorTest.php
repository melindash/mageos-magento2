<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CheckStatus;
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
     * @param CheckStatus[] $statuses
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

        $this->assertSame($statuses, array_map(fn (CheckResult $r): CheckStatus => $r->getStatus(), $results));
        $this->assertStringContainsString($fragment, $results[0]->getDetail());
    }

    /**
     * @return array
     */
    public static function algorithmProvider(): array
    {
        $pass = CheckStatus::Pass;
        $info = CheckStatus::Info;
        $warn = CheckStatus::Warn;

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
            'ecdh direct' => ['ECDH-ES', null, true, [$warn], 'public-key algorithm'],
            'rsa pss' => ['PS256', null, true, [$warn], 'public-key algorithm'],
            'secp256k1' => ['ES256K', null, true, [$warn], 'public-key algorithm'],
            'eddsa' => ['EdDSA', null, true, [$warn], 'public-key algorithm'],
            'rsa pkcs1' => ['RSA1_5', null, true, [$warn], 'public-key algorithm'],
            '192-bit key wrap' => ['A192KW', 'A256GCM', true, [$pass, $pass], 'symmetric key wrapping'],
            // Symmetric, but SecretBasedJwksFactory throws for them.
            'direct' => ['dir', 'A256GCM', true, [$warn], 'core can build a token key for'],
            'pbes2' => ['PBES2-HS256+A128KW', 'A256GCM', true, [$warn], 'core can build a token key for'],
            'padded value' => ['HS256 ', null, true, [$warn], 'core can build a token key for'],
            'trailing newline' => ["HS256\n", null, true, [$warn], 'core can build a token key for'],
            'none' => ['none', null, true, [$warn], 'Core cannot build a token key for it'],
            'none, upper case' => ['NONE', null, true, [$warn], 'unsigned'],
            'unknown' => ['ML-DSA-65', null, true, [$warn], 'core can build a token key for'],
            'hmac look-alike' => ['HS256X', null, true, [$warn], 'core can build a token key for'],
            'not configured' => [null, null, true, [$info], 'Not configured'],
        ];
    }

    /**
     * @param string $contentAlgorithm
     * @param string $detail
     * @return void
     */
    #[DataProvider('contentProvider')]
    public function testContentEncryptionDetail(string $contentAlgorithm, string $detail): void
    {
        $this->assertSame($detail, $this->inspect(true, 'A256KW', $contentAlgorithm, true)[1]->getDetail());
    }

    /**
     * @return array
     */
    public static function contentProvider(): array
    {
        $acceptable = ' is acceptable; a 256-bit variant gives a wider post-quantum margin.';

        return [
            ['A256GCM', 'A256GCM uses a 256-bit key.'],
            ['A256CBC-HS512', 'A256CBC-HS512 uses a 256-bit key.'],
            ['A192GCM', 'A192GCM' . $acceptable],
            ['A128CBC-HS256', 'A128CBC-HS256' . $acceptable],
            ['XC20P', '"XC20P" is not an algorithm this check knows.'],
            // Core reads the value as stored, so a padded one is not the algorithm it names.
            ['A256GCM ', '"A256GCM " is not an algorithm this check knows.'],
            ["A256GCM\n", "\"A256GCM\n\" is not an algorithm this check knows."],
            ['', 'Not configured.'],
        ];
    }

    public function testModuleDisabled(): void
    {
        $results = $this->inspect(false, null, null, true);

        $this->assertCount(1, $results);
        $this->assertSame(CheckStatus::Info, $results[0]->getStatus());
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
        $moduleList->method('has')->willReturnMap([['Magento_JwtUserToken', $moduleEnabled]]);
        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('isLatestStrong')->willReturn($strongKey);

        return (new JwtInspector($scopeConfig, $moduleList, $cryptKeys))->inspect();
    }
}

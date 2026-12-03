<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Module\ModuleListInterface;

/**
 * Reports whether the configured web API token algorithm relies on public-key cryptography.
 */
class JwtInspector implements InspectorInterface
{
    private const AREA = 'JWT algorithm (webapi/jwtauth/jwt_alg)';
    private const AREA_CONTENT = 'JWE content encryption (webapi/jwtauth/jwe_alg)';

    private const SYMMETRIC_SIGNATURE = '/^HS(256|384|512)$/';
    private const SYMMETRIC_ENCRYPTION = '/^(A(128|192|256)(GCM)?KW|dir|PBES2-HS(256|384|512)\+A(128|192|256)KW)$/';
    private const PUBLIC_KEY = '/^((RS|PS|ES)(256|384|512)|ES256K|EdDSA|RSA1_5|RSA-OAEP(-\d+)?|ECDH-ES(\+A\d+KW)?)$/';

    /**
     * @param ScopeConfigInterface $scopeConfig
     * @param ModuleListInterface $moduleList
     * @param CryptKeys $cryptKeys
     */
    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly ModuleListInterface $moduleList,
        private readonly CryptKeys $cryptKeys
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        // Without the module its config defaults are gone, which would otherwise read as "not configured".
        if (!$this->moduleList->has('Magento_JwtUserToken')) {
            return [new CheckResult(
                self::AREA,
                CheckResult::STATUS_INFO,
                'Magento_JwtUserToken is not enabled, so core issues no JWT tokens.'
            )];
        }
        $algorithm = trim((string)$this->scopeConfig->getValue('webapi/jwtauth/jwt_alg'));
        if ($algorithm === '') {
            return [new CheckResult(self::AREA, CheckResult::STATUS_INFO, 'Not configured.')];
        }
        if (strtolower($algorithm) === 'none') {
            return [new CheckResult(self::AREA, CheckResult::STATUS_WARN, 'Tokens are unsigned ("none").')];
        }
        if (preg_match(self::PUBLIC_KEY, $algorithm)) {
            return [new CheckResult(
                self::AREA,
                CheckResult::STATUS_WARN,
                $algorithm . ' is a public-key algorithm that a quantum computer could break. '
                . 'The stock options (HS*, A*KW, A*GCMKW) are symmetric and not affected.'
            )];
        }
        if (preg_match(self::SYMMETRIC_SIGNATURE, $algorithm)) {
            return [$this->symmetric($algorithm . ' is an HMAC signature')];
        }
        if (preg_match(self::SYMMETRIC_ENCRYPTION, $algorithm)) {
            return [$this->symmetric($algorithm . ' is symmetric key wrapping'), ...$this->inspectContentEncryption()];
        }

        return [new CheckResult(
            self::AREA,
            CheckResult::STATUS_WARN,
            $algorithm . ' is not an algorithm this check knows; review it by hand.'
        )];
    }

    /**
     * Build the result for a symmetric algorithm.
     *
     * Core derives the token secret from the newest encryption key, so the algorithm is only as strong as that key.
     *
     * @param string $description
     * @return CheckResult
     */
    private function symmetric(string $description): CheckResult
    {
        if ($this->cryptKeys->isLatestStrong()) {
            return new CheckResult(
                self::AREA,
                CheckResult::STATUS_PASS,
                $description . ' and uses no public-key cryptography. Its secret is the newest encryption key.'
            );
        }

        return new CheckResult(
            self::AREA,
            CheckResult::STATUS_WARN,
            $description . ', but its secret is the newest encryption key, which is not a 256-bit random key. '
            . 'See the encryption keys row.'
        );
    }

    /**
     * Check the content encryption algorithm, which core reads only for encrypted tokens.
     *
     * @return CheckResult[]
     */
    private function inspectContentEncryption(): array
    {
        $algorithm = trim((string)$this->scopeConfig->getValue('webapi/jwtauth/jwe_alg'));
        if (preg_match('/^A256(GCM|CBC-HS512)$/', $algorithm)) {
            return [new CheckResult(self::AREA_CONTENT, CheckResult::STATUS_PASS, $algorithm . ' uses a 256-bit key.')];
        }
        if (preg_match('/^A(128|192)(GCM|CBC-HS(256|384))$/', $algorithm)) {
            return [new CheckResult(
                self::AREA_CONTENT,
                CheckResult::STATUS_INFO,
                $algorithm . ' is acceptable; a 256-bit variant gives a wider post-quantum margin.'
            )];
        }

        return [new CheckResult(
            self::AREA_CONTENT,
            CheckResult::STATUS_INFO,
            ($algorithm === '' ? 'Not configured' : $algorithm . ' is not an algorithm this check knows') . '.'
        )];
    }
}

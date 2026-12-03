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

    // The algorithms SecretBasedJwksFactory builds a key for; it throws for any other.
    private const SYMMETRIC_SIGNATURE = '/^HS(256|384|512)$/D';
    private const SYMMETRIC_ENCRYPTION = '/^A(128|192|256)(GCM)?KW$/D';
    private const PUBLIC_KEY = '/^((RS|PS|ES)(256|384|512)|ES256K|EdDSA|RSA1_5|RSA-OAEP(-\d+)?|ECDH-ES(\+A\d+KW)?)$/D';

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
                CheckStatus::Info,
                'Magento_JwtUserToken is not enabled, so core issues no JWT tokens.'
            )];
        }
        // Not trimmed: core looks the value up as it is stored.
        $algorithm = (string)$this->scopeConfig->getValue('webapi/jwtauth/jwt_alg');
        if ($algorithm === '') {
            return [new CheckResult(self::AREA, CheckStatus::Info, 'Not configured.')];
        }
        if (strtolower($algorithm) === 'none') {
            return [new CheckResult(
                self::AREA,
                CheckStatus::Warn,
                '"none" means unsigned tokens. Core cannot build a token key for it, so core issues no tokens; '
                . 'custom code that does would issue them unsigned.'
            )];
        }
        if (preg_match(self::PUBLIC_KEY, $algorithm)) {
            return [new CheckResult(
                self::AREA,
                CheckStatus::Warn,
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
            CheckStatus::Warn,
            '"' . $algorithm . '" is not an algorithm core can build a token key for; review it by hand.'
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
                CheckStatus::Pass,
                $description . ' and uses no public-key cryptography. Its secret is the newest encryption key.'
            );
        }

        return new CheckResult(
            self::AREA,
            CheckStatus::Warn,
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
        // Not trimmed, for the same reason as jwt_alg.
        $algorithm = (string)$this->scopeConfig->getValue('webapi/jwtauth/jwe_alg');
        if (preg_match('/^A256(GCM|CBC-HS512)$/D', $algorithm)) {
            return [new CheckResult(self::AREA_CONTENT, CheckStatus::Pass, $algorithm . ' uses a 256-bit key.')];
        }
        if (preg_match('/^A(128|192)(GCM|CBC-HS(256|384))$/D', $algorithm)) {
            return [new CheckResult(
                self::AREA_CONTENT,
                CheckStatus::Info,
                $algorithm . ' is acceptable; a 256-bit variant gives a wider post-quantum margin.'
            )];
        }

        return [new CheckResult(
            self::AREA_CONTENT,
            CheckStatus::Info,
            $algorithm === '' ? 'Not configured.' : '"' . $algorithm . '" is not an algorithm this check knows.'
        )];
    }
}

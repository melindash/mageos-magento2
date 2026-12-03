<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * Reports the number and format of the encryption keys in env.php.
 */
class KeyInspector implements InspectorInterface
{
    private const AREA = 'Encryption keys (env.php)';

    /**
     * @param CryptKeys $cryptKeys
     */
    public function __construct(
        private readonly CryptKeys $cryptKeys
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        $strengths = $this->cryptKeys->getStrengths();
        if ($strengths === []) {
            return [new CheckResult(self::AREA, CheckResult::STATUS_WARN, 'No crypt/key configured.')];
        }
        $latest = count($strengths) - 1;
        $summary = sprintf('%d key(s); new values are written with key version %d', count($strengths), $latest);

        if (!$strengths[$latest]) {
            return [new CheckResult(
                self::AREA,
                CheckResult::STATUS_WARN,
                $summary . ', a legacy 32-character key with less than 256 bits of entropy. '
                . 'Run bin/magento encryption:key:change to add a 256-bit random key, '
                . 'then bin/magento encryption:data:re-encrypt.'
            )];
        }
        $legacy = count($strengths) - count(array_filter($strengths));

        return [new CheckResult(
            self::AREA,
            CheckResult::STATUS_PASS,
            $summary . ', a 256-bit random key. ChaCha20-Poly1305 and HMAC with a 256-bit key are quantum-safe.'
            . ($legacy > 0
                ? sprintf(' %d older key(s) are legacy 32-character keys; see the ciphertext rows.', $legacy)
                : '')
        )];
    }
}

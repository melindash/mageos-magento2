<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Config\ConfigOptionsListConstants;

/**
 * Format of each crypt/key version in env.php, without exposing the keys.
 */
class CryptKeys
{
    private const MIN_NON_PRINTABLE_BYTES = 6;
    private const MIN_DISTINCT_BYTES = 16;

    /**
     * @param DeploymentConfig $deploymentConfig
     */
    public function __construct(
        private readonly DeploymentConfig $deploymentConfig
    ) {
    }

    /**
     * Report, per key version, whether the key has the format of a base64-prefixed 256-bit random key.
     *
     * @return bool[] key version => strong
     */
    public function getStrengths(): array
    {
        $keys = preg_split(
            '/\s+/s',
            trim((string)$this->deploymentConfig->get(ConfigOptionsListConstants::CONFIG_PATH_CRYPT_KEY)),
            -1,
            PREG_SPLIT_NO_EMPTY
        );

        return array_map($this->isStrong(...), $keys ?: []);
    }

    /**
     * Get the key version new values are written with.
     *
     * @return int -1 when no key is configured
     */
    public function getLatestVersion(): int
    {
        return count($this->getStrengths()) - 1;
    }

    /**
     * Check whether the newest key has the format of a base64-prefixed 256-bit random key.
     *
     * @return bool
     */
    public function isLatestStrong(): bool
    {
        $strengths = $this->getStrengths();

        return $strengths !== [] && end($strengths);
    }

    /**
     * Check one key.
     *
     * A key without the prefix is 32 printable characters used as raw key bytes, so it carries less
     * than 256 bits of entropy (128 when it is the hex string older installers generated). The key
     * validator accepts any base64 after the prefix, so such a key can also arrive wrapped in it.
     * Randomness cannot be proven from the bytes; this only rules out keys that are plainly not random.
     *
     * @param string $key
     * @return bool
     */
    private function isStrong(string $key): bool
    {
        $prefix = ConfigOptionsListConstants::STORE_KEY_ENCODED_RANDOM_STRING_PREFIX;
        if (!str_starts_with($key, $prefix)) {
            return false;
        }
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        $decoded = base64_decode(substr($key, strlen($prefix)), true);

        if ($decoded === false || strlen($decoded) !== ConfigOptionsListConstants::STORE_KEY_RANDOM_STRING_SIZE) {
            return false;
        }

        // 32 random bytes have about 20 non-printable and 30 distinct ones. Fewer than these limits has a
        // probability below 1e-7, but describes text, padding and repeated bytes.
        $bytes = str_split($decoded);
        $nonPrintable = count(array_filter($bytes, fn (string $byte): bool => !ctype_print($byte)));

        return $nonPrintable >= self::MIN_NON_PRINTABLE_BYTES
            && count(array_unique($bytes)) >= self::MIN_DISTINCT_BYTES;
    }
}

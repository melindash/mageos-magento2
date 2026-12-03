<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\Encryption\Encryptor;

/**
 * Reports the password hash algorithms stored in one column.
 */
class PasswordHashColumnScan implements ColumnScanInterface
{
    /**
     * Buckets that are not the current format: label and whether the hash itself is weak.
     */
    private const OUTDATED = [
        'md5' => ['MD5', true],
        'sha256' => ['SHA-256', true],
        'other' => ['unrecognised version', true],
        'unversioned' => ['not in hash:salt:version form', true],
        'argon2id_weak' => ['Argon2id with cost parameters below the defaults (not replaced at login)', true],
        'argon2id_old' => ['Argon2id in an older format', false],
        'chained' => ['legacy hash wrapped in Argon2id', false],
    ];

    /**
     * @param string $column
     * @param string $outdatedNote What happens to hashes in a versioned, older format in this column
     */
    public function __construct(
        private readonly string $column,
        private readonly string $outdatedNote = ''
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getArea(string $tableName): string
    {
        return sprintf('Password hashes %s.%s', $tableName, $this->column);
    }

    /**
     * @inheritDoc
     */
    public function getBucketExpression(AdapterInterface $connection): string
    {
        $col = $connection->quoteIdentifier($this->column);
        $colons = "(LENGTH($col) - LENGTH(REPLACE($col, ':', '')))";
        // Upgraded hashes keep their version history; the last entry is the outermost algorithm.
        $last = "SUBSTRING_INDEX($col, ':', -1)";
        $binaryLast = "CAST($last AS BINARY)";
        $agnostic = "'^" . Encryptor::HASH_VERSION_ARGON2ID13_AGNOSTIC . "_[0-9]+_[0-9]+_[0-9]+$'";
        // The version is 3_seed_ops_mem. Core verifies with the stored costs and accepts any of them as current.
        $opsLimit = "CAST(SUBSTRING_INDEX(SUBSTRING_INDEX($last, '_', 3), '_', -1) AS UNSIGNED)";
        $memLimit = "CAST(SUBSTRING_INDEX($last, '_', -1) AS UNSIGNED)";

        return "CASE WHEN $col IS NULL OR $col = '' THEN '" . self::BUCKET_NONE . "'"
            . " WHEN $colons < 2 THEN 'unversioned'"
            . " WHEN $last REGEXP $agnostic THEN CASE"
            . " WHEN $opsLimit < " . SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE
            . " OR $memLimit < " . SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE . " THEN 'argon2id_weak'"
            . " WHEN $colons = 2 THEN 'current' ELSE 'chained' END"
            // A bare 3 is not here: core has no handler for it, so such a hash never verifies.
            . " WHEN $binaryLast = '" . Encryptor::HASH_VERSION_ARGON2ID13 . "' THEN 'argon2id_old'"
            . " WHEN $binaryLast = '" . Encryptor::HASH_VERSION_SHA256 . "' THEN 'sha256'"
            . " WHEN $binaryLast = '" . Encryptor::HASH_VERSION_MD5 . "' THEN 'md5'"
            . " ELSE 'other' END";
    }

    /**
     * @inheritDoc
     */
    public function summarise(string $tableName, array $counts): CheckResult
    {
        $area = $this->getArea($tableName);
        $total = (int)array_sum($counts);
        if ($total === 0) {
            return new CheckResult($area, CheckStatus::Info, 'No password hashes.');
        }
        $findings = [];
        $weak = false;
        $known = (int)($counts['current'] ?? 0);
        foreach (self::OUTDATED as $bucket => [$label, $isWeak]) {
            if (isset($counts[$bucket])) {
                $findings[] = sprintf('%d %s', $counts[$bucket], $label);
                $weak = $weak || $isWeak;
                $known += (int)$counts[$bucket];
            }
        }
        if ($known < $total) {
            $findings[] = sprintf('%d in a bucket this check does not know', $total - $known);
            $weak = true;
        }
        if ($findings === []) {
            return new CheckResult($area, CheckStatus::Pass, sprintf('%d hash(es), all Argon2id.', $total));
        }

        $detail = sprintf('%d hash(es): %s.', $total, implode('; ', $findings));
        if ($this->outdatedNote !== '') {
            $detail .= ' ' . $this->outdatedNote;
        }
        if (isset($counts['unversioned'])) {
            // Encryptor::validateHashVersion() reports these as valid, so no upgrade path touches them, and
            // isValidHash() checks them as an HMAC under the newest key only.
            $detail .= ' Hashes not in hash:salt:version form are never upgraded, and they stop validating'
                . ' when bin/magento encryption:key:change adds a key; only setting a new password replaces them.';
        }

        return new CheckResult($area, $weak ? CheckStatus::Warn : CheckStatus::Info, $detail);
    }
}

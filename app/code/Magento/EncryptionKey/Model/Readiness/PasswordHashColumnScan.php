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
        'unversioned' => ['a bare hash without salt or version', true],
        'unverifiable' => ['in hash:salt form without a version (core cannot validate these)', true],
        'argon2id_invalid' => ['Argon2id with parameters libsodium rejects (core checks these as a plain HMAC)', true],
        'argon2id_weak' => ['Argon2id with cost parameters below the defaults (not replaced at login)', true],
        'argon2id_old' => ['Argon2id in an older format', false],
        'chained' => ['legacy hash wrapped in Argon2id', false],
    ];

    // Limits of libsodium's crypto_pwhash, which PHP does not expose as constants.
    private const SODIUM_BYTES_MIN = 16;
    private const SODIUM_OPSLIMIT_MIN = 1;
    private const SODIUM_OPSLIMIT_MAX = 4294967295;
    private const SODIUM_MEMLIMIT_MIN = 8192;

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
        $colons = "(CHAR_LENGTH($col) - CHAR_LENGTH(REPLACE($col, ':', '')))";
        // Upgraded hashes keep their version history; the last entry is the outermost algorithm.
        $last = "SUBSTRING_INDEX($col, ':', -1)";
        $binaryLast = "CAST($last AS BINARY)";
        $versions = "SUBSTRING($col, CHAR_LENGTH(SUBSTRING_INDEX($col, ':', 2)) + 2)";
        $inner = "SUBSTRING($versions, 1, CHAR_LENGTH($versions) - CHAR_LENGTH($last) - 1)";
        // The version is 3_seed_ops_mem and core verifies with the stored numbers. The digit limits keep
        // the casts below from saturating. Core's own pattern also lets one trailing newline through.
        $agnostic = "'^" . Encryptor::HASH_VERSION_ARGON2ID13_AGNOSTIC . "_[0-9]{1,3}_[0-9]{1,10}_[0-9]{1,10}$'";
        $seed = "CAST(SUBSTRING_INDEX(SUBSTRING_INDEX($last, '_', 2), '_', -1) AS UNSIGNED)";
        $opsLimit = "CAST(SUBSTRING_INDEX(SUBSTRING_INDEX($last, '_', 3), '_', -1) AS UNSIGNED)";
        $memLimit = "CAST(SUBSTRING_INDEX($last, '_', -1) AS UNSIGNED)";
        // When libsodium throws, isValidHash() falls back to comparing an HMAC of the password.
        $rejected = "$seed < " . self::SODIUM_BYTES_MIN . " OR $opsLimit < " . self::SODIUM_OPSLIMIT_MIN
            . " OR $opsLimit > " . self::SODIUM_OPSLIMIT_MAX . " OR $memLimit < " . self::SODIUM_MEMLIMIT_MIN;
        // Every version before the last one is applied too, so each must be one core has a handler for.
        $innerKnown = "($inner REGEXP '^[012](:[012])*$' AND $inner NOT REGEXP '[^012:]')";

        return "CASE WHEN $col IS NULL OR $col = '' THEN '" . self::BUCKET_NONE . "'"
            . " WHEN $colons = 0 THEN 'unversioned'"
            . " WHEN $colons = 1 THEN 'unverifiable'"
            . " WHEN $last REGEXP $agnostic THEN CASE"
            . " WHEN $rejected THEN 'argon2id_invalid'"
            . " WHEN $colons > 2 AND NOT $innerKnown THEN 'other'"
            . " WHEN $opsLimit < " . SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE
            . " OR $memLimit < " . SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE . " THEN 'argon2id_weak'"
            . " WHEN $colons = 2 THEN 'current' ELSE 'chained' END"
            // A bare 3 is not here: core has no handler for it and falls back to the HMAC comparison.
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
            $detail .= ' Bare hashes are never upgraded, and they stop validating when'
                . ' bin/magento encryption:key:change adds a key; only setting a new password replaces them.';
        }

        return new CheckResult($area, $weak ? CheckStatus::Warn : CheckStatus::Info, $detail);
    }
}

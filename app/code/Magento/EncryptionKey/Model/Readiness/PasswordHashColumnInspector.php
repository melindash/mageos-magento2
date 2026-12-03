<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Encryption\Encryptor;

/**
 * Reports the password hash algorithms stored in one column.
 */
class PasswordHashColumnInspector implements InspectorInterface
{
    private const CURRENT = 'current';

    /**
     * Buckets that are not the current format: label and whether the hash itself is weak.
     */
    private const OUTDATED = [
        'md5' => ['MD5', true],
        'sha256' => ['SHA-256', true],
        'other' => ['unrecognised version', true],
        'unversioned' => ['not in hash:salt:version form', true],
        'argon2id_old' => ['Argon2id in an older format', false],
        'chained' => ['legacy hash wrapped in Argon2id', false],
    ];

    /**
     * @param ResourceConnection $resource
     * @param string $tableName
     * @param string $column
     * @param string $resourceName
     * @param string $outdatedNote What happens to hashes in a versioned, older format in this column
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly string $tableName,
        private readonly string $column,
        private readonly string $resourceName = ResourceConnection::DEFAULT_CONNECTION,
        private readonly string $outdatedNote = ''
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        $area = sprintf('Password hashes %s.%s', $this->tableName, $this->column);
        $connection = $this->resource->getConnection($this->resourceName);
        $table = $this->resource->getTableName($this->tableName, $this->resourceName);
        if (!$connection->isTableExists($table)) {
            return [new CheckResult($area, CheckResult::STATUS_INFO, 'Table not found; not scanned.')];
        }

        $col = $connection->quoteIdentifier($this->column);
        $colons = "(LENGTH($col) - LENGTH(REPLACE($col, ':', '')))";
        // Upgraded hashes keep their version history; the last entry is the outermost algorithm.
        $last = "SUBSTRING_INDEX($col, ':', -1)";
        $agnostic = "'^" . Encryptor::HASH_VERSION_ARGON2ID13_AGNOSTIC . "_[0-9]+_[0-9]+_[0-9]+$'";
        $bucket = "CASE WHEN $colons < 2 THEN 'unversioned'"
            . " WHEN $last REGEXP $agnostic THEN CASE WHEN $colons = 2 THEN '" . self::CURRENT . "' ELSE 'chained' END"
            . " WHEN $last IN ('" . Encryptor::HASH_VERSION_ARGON2ID13 . "', '"
            . Encryptor::HASH_VERSION_ARGON2ID13_AGNOSTIC . "') THEN 'argon2id_old'"
            . " WHEN $last = '" . Encryptor::HASH_VERSION_SHA256 . "' THEN 'sha256'"
            . " WHEN $last = '" . Encryptor::HASH_VERSION_MD5 . "' THEN 'md5'"
            . " ELSE 'other' END";

        $select = $connection->select()
            ->from($table, ['bucket' => new \Zend_Db_Expr($bucket), 'total' => new \Zend_Db_Expr('COUNT(*)')])
            ->where("$col IS NOT NULL")
            ->where("$col <> ''")
            ->group('bucket')
            ->order('bucket');

        return [$this->summarise($area, $connection->fetchPairs($select))];
    }

    /**
     * Turn bucket counts into one result row.
     *
     * @param string $area
     * @param array $counts bucket => total
     * @return CheckResult
     */
    private function summarise(string $area, array $counts): CheckResult
    {
        $total = (int)array_sum($counts);
        if ($total === 0) {
            return new CheckResult($area, CheckResult::STATUS_INFO, 'No password hashes.');
        }
        $findings = [];
        $weak = false;
        foreach (self::OUTDATED as $bucket => [$label, $isWeak]) {
            if (isset($counts[$bucket])) {
                $findings[] = sprintf('%d %s', $counts[$bucket], $label);
                $weak = $weak || $isWeak;
            }
        }
        if ($findings === []) {
            return new CheckResult($area, CheckResult::STATUS_PASS, sprintf('%d hash(es), all Argon2id.', $total));
        }

        $detail = sprintf('%d hash(es): %s.', $total, implode('; ', $findings));
        if ($this->outdatedNote !== '') {
            $detail .= ' ' . $this->outdatedNote;
        }
        if (isset($counts['unversioned'])) {
            // Encryptor::validateHashVersion() reports these as valid, so no upgrade path touches them.
            $detail .= ' Hashes not in hash:salt:version form are never upgraded;'
                . ' only setting a new password replaces them.';
        }

        return new CheckResult($area, $weak ? CheckResult::STATUS_WARN : CheckResult::STATUS_INFO, $detail);
    }
}

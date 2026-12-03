<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\EncryptionKey\Model\Data\ReEncryptorList;
use Magento\Framework\DB\Adapter\AdapterInterface;

/**
 * Reports the ciphers and key versions in one column that holds only encrypted values.
 */
class CiphertextColumnScan implements ColumnScanInterface
{
    /**
     * @param CiphertextClassifier $classifier
     * @param CryptKeys $cryptKeys
     * @param ReEncryptorList $reEncryptorList
     * @param string $column
     * @param string[] $filter Column => value conditions for tables that encrypt only some rows
     * @param string|null $reEncryptorName Name of the re-encryptor that rewrites this column, if one exists
     */
    public function __construct(
        private readonly CiphertextClassifier $classifier,
        private readonly CryptKeys $cryptKeys,
        private readonly ReEncryptorList $reEncryptorList,
        private readonly string $column,
        private readonly array $filter = [],
        private readonly ?string $reEncryptorName = null
    ) {
    }

    /**
     * @inheritDoc
     */
    public function getArea(string $tableName): string
    {
        return sprintf('Ciphertext %s.%s', $tableName, $this->column);
    }

    /**
     * @inheritDoc
     */
    public function getBucketExpression(AdapterInterface $connection): string
    {
        $col = $connection->quoteIdentifier($this->column);
        $conditions = ["$col IS NOT NULL", "$col <> ''"];
        foreach ($this->filter as $filterColumn => $value) {
            $conditions[] = $connection->quoteInto($connection->quoteIdentifier($filterColumn) . ' = ?', $value);
        }

        return 'CASE WHEN ' . implode(' AND ', $conditions) . ' THEN '
            . $this->classifier->getSqlBucket($connection, $this->column, $this->cryptKeys->getLatestVersion())
            . " ELSE '" . self::BUCKET_NONE . "' END";
    }

    /**
     * @inheritDoc
     */
    public function summarise(string $tableName, array $counts): CheckResult
    {
        // The re-encryptor comes from the module that owns the table, so it is absent when that module is disabled.
        $hasReEncryptor = $this->reEncryptorName !== null
            && isset($this->reEncryptorList->getReEncryptors()[$this->reEncryptorName]);

        return $this->classifier->summarise(
            $this->getArea($tableName),
            $counts,
            $hasReEncryptor
                ? 'Run bin/magento encryption:data:re-encrypt.'
                : 'No re-encryptor is registered for this column.'
        );
    }
}

<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\EncryptionKey\Model\Data\ReEncryptorList;
use Magento\Framework\App\ResourceConnection;

/**
 * Reports the ciphers and key versions in one column that holds only encrypted values.
 */
class CiphertextColumnInspector implements InspectorInterface
{
    /**
     * @param ResourceConnection $resource
     * @param CiphertextClassifier $classifier
     * @param CryptKeys $cryptKeys
     * @param ReEncryptorList $reEncryptorList
     * @param string $tableName
     * @param string $column
     * @param string $resourceName
     * @param string[] $filter Column => value conditions for tables that encrypt only some rows
     * @param string|null $reEncryptorName Name of the re-encryptor that rewrites this column, if one exists
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly CiphertextClassifier $classifier,
        private readonly CryptKeys $cryptKeys,
        private readonly ReEncryptorList $reEncryptorList,
        private readonly string $tableName,
        private readonly string $column,
        private readonly string $resourceName = ResourceConnection::DEFAULT_CONNECTION,
        private readonly array $filter = [],
        private readonly ?string $reEncryptorName = null
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        $area = sprintf('Ciphertext %s.%s', $this->tableName, $this->column);
        $connection = $this->resource->getConnection($this->resourceName);
        $table = $this->resource->getTableName($this->tableName, $this->resourceName);
        if (!$connection->isTableExists($table)) {
            return [new CheckResult($area, CheckResult::STATUS_INFO, 'Table not found; not scanned.')];
        }

        $col = $connection->quoteIdentifier($this->column);
        $select = $connection->select()
            ->from(
                $table,
                $this->classifier->getSqlColumns($connection, $this->column, $this->cryptKeys->getLatestVersion())
                + ['total' => new \Zend_Db_Expr('COUNT(*)')]
            )
            ->where("$col IS NOT NULL")
            ->where("$col <> ''")
            ->group(['key_state', 'cipher'])
            ->order(['key_state', 'cipher']);
        foreach ($this->filter as $filterColumn => $value) {
            $select->where($connection->quoteIdentifier($filterColumn) . ' = ?', $value);
        }

        // The re-encryptor comes from the module that owns the table, so it is absent when that module is disabled.
        $hasReEncryptor = $this->reEncryptorName !== null
            && isset($this->reEncryptorList->getReEncryptors()[$this->reEncryptorName]);

        return [$this->classifier->summarise(
            $area,
            $connection->fetchAll($select),
            $hasReEncryptor
                ? 'Run bin/magento encryption:data:re-encrypt.'
                : 'No re-encryptor is registered for this column.'
        )];
    }
}

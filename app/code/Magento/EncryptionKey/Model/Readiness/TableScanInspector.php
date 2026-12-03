<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\App\ResourceConnection;

/**
 * Counts the values of one table per bucket, for every scanned column in a single pass.
 */
class TableScanInspector implements InspectorInterface
{
    /**
     * @param ResourceConnection $resource
     * @param string $tableName
     * @param ColumnScanInterface[] $columns
     * @param string $resourceName
     * @param string|null $identifierField Integer primary key to read the table in ranges of; null reads it at once
     * @param int $batchSize Width of one primary key range
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly string $tableName,
        private readonly array $columns,
        private readonly string $resourceName = ResourceConnection::DEFAULT_CONNECTION,
        private readonly ?string $identifierField = null,
        private readonly int $batchSize = 20000
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        $connection = $this->resource->getConnection($this->resourceName);
        $table = $this->resource->getTableName($this->tableName, $this->resourceName);
        $scans = array_values($this->columns);
        if (!$connection->isTableExists($table)) {
            return array_map(
                fn (ColumnScanInterface $scan): CheckResult => new CheckResult(
                    $scan->getArea($this->tableName),
                    CheckStatus::Info,
                    'Table not found; not scanned.'
                ),
                $scans
            );
        }

        $buckets = [];
        foreach ($scans as $index => $scan) {
            $buckets['bucket_' . $index] = new \Zend_Db_Expr($scan->getBucketExpression($connection));
        }
        $select = $connection->select()
            ->from($table, $buckets + ['total' => new \Zend_Db_Expr('COUNT(*)')])
            ->group(array_keys($buckets));

        $counts = array_fill(0, count($scans), []);
        foreach ($this->getRanges($table) as $range) {
            $batch = clone $select;
            if ($range !== null) {
                $field = $connection->quoteIdentifier($this->identifierField);
                $batch->where($field . ' > ?', $range[0])->where($field . ' <= ?', $range[1]);
            }
            foreach ($connection->fetchAll($batch) as $row) {
                foreach (array_keys($scans) as $index) {
                    $bucket = (string)$row['bucket_' . $index];
                    if ($bucket !== ColumnScanInterface::BUCKET_NONE) {
                        $counts[$index][$bucket] = ($counts[$index][$bucket] ?? 0) + (int)$row['total'];
                    }
                }
            }
        }

        $results = [];
        foreach ($scans as $index => $scan) {
            $results[] = $scan->summarise($this->tableName, $counts[$index]);
        }

        return $results;
    }

    /**
     * Split the table into primary key ranges.
     *
     * One statement over a large table holds its metadata lock for the whole scan, and a waiting ALTER
     * then blocks every later query on the table. Short statements let DDL run between them. The ranges
     * are by key value, not row count, because a LIMIT applies after the filter and can scan the whole table.
     *
     * @param string $table
     * @return array[] Exclusive lower and inclusive upper bounds; a single null reads the table at once
     */
    private function getRanges(string $table): array
    {
        if ($this->identifierField === null) {
            return [null];
        }
        $connection = $this->resource->getConnection($this->resourceName);
        $field = $connection->quoteIdentifier($this->identifierField);
        $bounds = $connection->fetchRow(
            $connection->select()->from(
                $table,
                ['low' => new \Zend_Db_Expr("MIN($field)"), 'high' => new \Zend_Db_Expr("MAX($field)")]
            )
        );
        if (!isset($bounds['low'], $bounds['high'])) {
            return [];
        }

        $ranges = [];
        $step = max(1, $this->batchSize);
        for ($low = (int)$bounds['low'] - 1; $low < (int)$bounds['high']; $low += $step) {
            $ranges[] = [$low, $low + $step];
        }

        return $ranges;
    }
}

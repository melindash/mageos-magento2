<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;

/**
 * Counts the values of one table per bucket, for every scanned column in a single pass.
 */
class TableScanInspector implements InspectorInterface
{
    /**
     * @param ResourceConnection $resource
     * @param string $tableName
     * @param array $columns A ColumnScanInterface per di.xml item name; a null item removes that column
     * @param string $resourceName
     * @param string|null $identifierField Indexed column to read the table in ranges of; null reads it at once
     * @param int $batchSize Rows per range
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
        if ($this->batchSize < 1) {
            throw new \InvalidArgumentException('The batch size of a table scan must be at least 1.');
        }
        // A null item is how another module's di.xml removes a column.
        $scans = array_values(array_filter($this->columns, fn (?ColumnScanInterface $scan): bool => $scan !== null));
        if ($scans === []) {
            throw new \InvalidArgumentException(
                sprintf('The table scan of %s has no columns; remove the scan instead.', $this->tableName)
            );
        }
        $connection = $this->resource->getConnection($this->resourceName);
        $table = $this->resource->getTableName($this->tableName, $this->resourceName);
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
        foreach ($this->getRanges($connection, $table) as [$low, $high]) {
            $batch = clone $select;
            if ($low !== null) {
                $batch->where($connection->quoteIdentifier($this->identifierField) . ' > ?', $low);
            }
            if ($high !== null) {
                $batch->where($connection->quoteIdentifier($this->identifierField) . ' <= ?', $high);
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
     * Split the table into key ranges of batchSize rows each.
     *
     * One statement over a large table holds its metadata lock for the whole scan, and a waiting ALTER
     * then blocks every later query on the table. Short statements let DDL run between them. Each upper
     * bound is read from the index, because ranges of a fixed key width cost one statement per gap in a
     * table whose keys are sparse.
     *
     * @param AdapterInterface $connection
     * @param string $table
     * @return \Generator<int, array{0: int|string|null, 1: int|string|null}> Exclusive lower and inclusive
     *     upper bound; null leaves that side open
     */
    private function getRanges(AdapterInterface $connection, string $table): \Generator
    {
        if ($this->identifierField === null) {
            yield [null, null];

            return;
        }
        $this->assertIdentifierLeadsAnIndex($connection, $table);

        $field = $connection->quoteIdentifier($this->identifierField);
        $low = null;
        do {
            $probe = $connection->select()
                ->from($table, [$this->identifierField])
                ->order($this->identifierField . ' ASC')
                ->limit(1, $this->batchSize - 1);
            if ($low !== null) {
                $probe->where($field . ' > ?', $low);
            }
            $high = $connection->fetchOne($probe);
            // No row that far along: the last range stays open, which also counts rows added during the scan.
            $high = $high === false || $high === null ? null : $high;
            yield [$low, $high];
            $low = $high;
        } while ($high !== null);
    }

    /**
     * Refuse an identifier the ranges cannot be read from an index by.
     *
     * Without an index each range, and each lookup of its upper bound, would read the whole table.
     *
     * @param AdapterInterface $connection
     * @param string $table
     * @return void
     */
    private function assertIdentifierLeadsAnIndex(AdapterInterface $connection, string $table): void
    {
        foreach ($connection->getIndexList($table) as $index) {
            $first = (string)(array_values((array)($index['COLUMNS_LIST'] ?? []))[0] ?? '');
            if (strcasecmp($first, (string)$this->identifierField) === 0) {
                return;
            }
        }

        throw new \InvalidArgumentException(
            sprintf('%s.%s is not the first column of an index.', $this->tableName, $this->identifierField)
        );
    }
}

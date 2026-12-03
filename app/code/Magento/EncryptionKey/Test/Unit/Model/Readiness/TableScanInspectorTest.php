<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CheckStatus;
use Magento\EncryptionKey\Model\Readiness\ColumnScanInterface;
use Magento\EncryptionKey\Model\Readiness\TableScanInspector;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\Pdo\Mysql;
use Magento\Framework\DB\Select;
use Magento\Framework\DB\Select\SelectRenderer;
use PHPUnit\Framework\TestCase;

class TableScanInspectorTest extends TestCase
{
    /**
     * @var array WHERE part of each scan statement, as it was when the statement ran
     */
    private array $scans = [];

    /**
     * @var array WHERE, ORDER, count and offset of each statement that looked up an upper bound
     */
    private array $probes = [];

    public function testEveryColumnIsCountedInOnePassPerRange(): void
    {
        $batches = [
            [
                ['bucket_0' => 'a', 'bucket_1' => 'x', 'total' => '2'],
                ['bucket_0' => 'none', 'bucket_1' => 'x', 'total' => '3'],
            ],
            [['bucket_0' => 'a', 'bucket_1' => 'none', 'total' => '4']],
            [],
        ];
        $results = $this->createInspector(['14', '900000', false], $batches, 'entity_id', 10)->inspect();

        $this->assertSame(
            [
                ['area' => 'first pfx_orders', 'status' => 'info', 'detail' => '{"a":6}'],
                ['area' => 'second pfx_orders', 'status' => 'info', 'detail' => '{"x":5}'],
            ],
            array_map(fn (CheckResult $result): array => $result->toArray(), $results)
        );
        // Each statement holds its own range only, and the last one is open so late rows are counted.
        $this->assertSame(
            [
                ["(`entity_id` <= '14')"],
                ["(`entity_id` > '14')", "AND (`entity_id` <= '900000')"],
                ["(`entity_id` > '900000')"],
            ],
            $this->scans
        );
        // The bounds come from the index, batchSize rows apart, so a gap in the keys costs no statement.
        $order = [['entity_id', 'ASC']];
        $this->assertSame(
            [
                [[], $order, 1, 9],
                [["(`entity_id` > '14')"], $order, 1, 9],
                [["(`entity_id` > '900000')"], $order, 1, 9],
            ],
            $this->probes
        );
    }

    public function testWithoutIdentifierTheTableIsReadAtOnce(): void
    {
        $results = $this->createInspector([], [[['bucket_0' => 'a', 'bucket_1' => 'x', 'total' => 1]]])->inspect();

        $this->assertSame('{"a":1}', $results[0]->getDetail());
        $this->assertSame([[]], $this->scans);
        $this->assertSame([], $this->probes);
    }

    public function testEmptyTableStillRunsTheStatement(): void
    {
        $results = $this->createInspector([false], [[]], 'entity_id')->inspect();

        $this->assertSame(['[]', '[]'], array_map(fn (CheckResult $result): string => $result->getDetail(), $results));
        // A mistyped column must fail on an empty table too.
        $this->assertSame([[]], $this->scans);
    }

    public function testMissingTableIsReportedPerColumn(): void
    {
        $results = $this->createInspector([], [], 'entity_id', 10, false)->inspect();

        $this->assertSame(
            [
                ['area' => 'first pfx_orders', 'status' => 'info', 'detail' => 'Table not found; not scanned.'],
                ['area' => 'second pfx_orders', 'status' => 'info', 'detail' => 'Table not found; not scanned.'],
            ],
            array_map(fn (CheckResult $result): array => $result->toArray(), $results)
        );
        $this->assertSame([], $this->scans);
    }

    public function testRemovedColumnIsSkipped(): void
    {
        $columns = ['one' => $this->createScan('first'), 'gone' => null];
        $results = $this->createInspector([], [[['bucket_0' => 'a', 'total' => 1]]], null, 10, true, $columns)
            ->inspect();

        $this->assertSame(['{"a":1}'], array_map(fn (CheckResult $result): string => $result->getDetail(), $results));
    }

    public function testScanWithoutColumnsIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The table scan of orders has no columns; remove the scan instead.');

        $this->createInspector([], [], null, 10, true, ['gone' => null], false)->inspect();
    }

    public function testBatchSizeBelowOneIsRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The batch size of a table scan must be at least 1.');

        $this->createInspector([], [], 'entity_id', 0, true, null, false)->inspect();
    }

    public function testIdentifierMustLeadAnIndex(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('orders.parent_id is not the first column of an index.');

        $this->createInspector([], [], 'parent_id')->inspect();
    }

    /**
     * @param array $bounds Upper bounds the lookups return, in order
     * @param array $batches Rows per scan statement
     * @param string|null $identifierField
     * @param int $batchSize
     * @param bool $tableExists
     * @param array|null $columns
     * @param bool $reachesDatabase
     * @return TableScanInspector
     */
    private function createInspector(
        array $bounds,
        array $batches,
        ?string $identifierField = null,
        int $batchSize = 20000,
        bool $tableExists = true,
        ?array $columns = null,
        bool $reachesDatabase = true
    ): TableScanInspector {
        $this->scans = [];
        $this->probes = [];
        $connection = $this->createStub(Mysql::class);
        $connection->method('isTableExists')->willReturnCallback(
            fn (string $table): bool => $tableExists && $table === 'pfx_orders'
        );
        $connection->method('quoteIdentifier')->willReturnCallback(fn (string $name): string => '`' . $name . '`');
        $connection->method('quoteInto')->willReturnCallback(
            fn (string $text, $value): string => str_replace('?', "'" . $value . "'", $text)
        );
        $connection->method('getIndexList')->willReturn([
            'PRIMARY' => ['COLUMNS_LIST' => ['entity_id']],
            'ORDERS_STORE_ID_PARENT_ID' => ['COLUMNS_LIST' => ['store_id', 'parent_id']],
        ]);
        $renderer = $this->createStub(SelectRenderer::class);
        $connection->method('select')->willReturnCallback(fn (): Select => new Select($connection, $renderer));
        $connection->method('fetchOne')->willReturnCallback(
            function (Select $select) use (&$bounds) {
                $this->assertSame(['pfx_orders'], array_column($select->getPart(Select::FROM), 'tableName'));
                $this->probes[] = [
                    $select->getPart(Select::WHERE),
                    $select->getPart(Select::ORDER),
                    $select->getPart(Select::LIMIT_COUNT),
                    $select->getPart(Select::LIMIT_OFFSET),
                ];

                return array_shift($bounds);
            }
        );
        $connection->method('fetchAll')->willReturnCallback(
            function (Select $select) use (&$batches): array {
                $this->assertSame(['pfx_orders'], array_column($select->getPart(Select::FROM), 'tableName'));
                $this->scans[] = $select->getPart(Select::WHERE);

                return array_shift($batches);
            }
        );
        $resource = $this->createMock(ResourceConnection::class);
        $resource->expects($reachesDatabase ? $this->once() : $this->never())
            ->method('getConnection')
            ->with('sales')
            ->willReturn($connection);
        $resource->expects($reachesDatabase ? $this->once() : $this->never())
            ->method('getTableName')
            ->with('orders', 'sales')
            ->willReturn('pfx_orders');

        return new TableScanInspector(
            $resource,
            'orders',
            $columns ?? ['one' => $this->createScan('first'), 'two' => $this->createScan('second')],
            'sales',
            $identifierField,
            $batchSize
        );
    }

    /**
     * @param string $name
     * @return ColumnScanInterface
     */
    private function createScan(string $name): ColumnScanInterface
    {
        $scan = $this->createStub(ColumnScanInterface::class);
        $scan->method('getArea')->willReturnCallback(fn (string $table): string => $name . ' pfx_' . $table);
        $scan->method('getBucketExpression')->willReturn("'" . $name . "'");
        $scan->method('summarise')->willReturnCallback(
            fn (string $table, array $counts): CheckResult => new CheckResult(
                $name . ' pfx_' . $table,
                CheckStatus::Info,
                (string)json_encode($counts)
            )
        );

        return $scan;
    }
}

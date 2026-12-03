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
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\TestCase;

class TableScanInspectorTest extends TestCase
{
    /**
     * @var array Conditions passed to Select::where(), one list per select
     */
    private array $wheres = [];

    /**
     * @var string[] Tables passed to Select::from()
     */
    private array $tables = [];

    /**
     * @var int[] Object ids of the selects that were run
     */
    private array $executed = [];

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
        $results = $this->createInspector(['low' => '5', 'high' => '25'], $batches, 'entity_id', 10)->inspect();

        $this->assertSame(
            [
                ['area' => 'first pfx_orders', 'status' => 'info', 'detail' => '{"a":6}'],
                ['area' => 'second pfx_orders', 'status' => 'info', 'detail' => '{"x":5}'],
            ],
            array_map(fn (CheckResult $result): array => $result->toArray(), $results)
        );
        // Select 0 is the scan, whose clones report here; select 1 reads the key bounds.
        $this->assertSame(
            [
                [
                    ['entity_id > ?', 4], ['entity_id <= ?', 14],
                    ['entity_id > ?', 14], ['entity_id <= ?', 24],
                    ['entity_id > ?', 24], ['entity_id <= ?', 34],
                ],
                [],
            ],
            $this->wheres
        );
        // Each range ran on its own copy, so the conditions of one range never reach the next.
        $this->assertCount(3, array_unique($this->executed));
        $this->assertSame(['pfx_orders'], array_unique($this->tables));
    }

    public function testWithoutIdentifierTheTableIsReadAtOnce(): void
    {
        $results = $this->createInspector(null, [[['bucket_0' => 'a', 'bucket_1' => 'x', 'total' => 1]]])->inspect();

        $this->assertSame('{"a":1}', $results[0]->getDetail());
        $this->assertSame([[]], $this->wheres);
        $this->assertCount(1, $this->executed);
    }

    public function testEmptyTableRunsNoScan(): void
    {
        $results = $this->createInspector(['low' => null, 'high' => null], [], 'entity_id')->inspect();

        $this->assertSame(['[]', '[]'], array_map(fn (CheckResult $result): string => $result->getDetail(), $results));
        $this->assertSame([], $this->executed);
    }

    public function testMissingTableIsReportedPerColumn(): void
    {
        $results = $this->createInspector(null, [], 'entity_id', 10, false)->inspect();

        $this->assertSame(
            [
                ['area' => 'first pfx_orders', 'status' => 'info', 'detail' => 'Table not found; not scanned.'],
                ['area' => 'second pfx_orders', 'status' => 'info', 'detail' => 'Table not found; not scanned.'],
            ],
            array_map(fn (CheckResult $result): array => $result->toArray(), $results)
        );
        $this->assertSame([], $this->wheres);
    }

    /**
     * @param array|null $bounds Row the key-bounds query returns
     * @param array $batches Rows per scan statement
     * @param string|null $identifierField
     * @param int $batchSize
     * @param bool $tableExists
     * @return TableScanInspector
     */
    private function createInspector(
        ?array $bounds,
        array $batches,
        ?string $identifierField = null,
        int $batchSize = 20000,
        bool $tableExists = true
    ): TableScanInspector {
        $this->wheres = [];
        $this->tables = [];
        $this->executed = [];
        $connection = $this->createStub(AdapterInterface::class);
        $connection->method('isTableExists')->willReturnCallback(
            fn (string $table): bool => $tableExists && $table === 'pfx_orders'
        );
        $connection->method('quoteIdentifier')->willReturnArgument(0);
        $connection->method('select')->willReturnCallback(fn (): Select => $this->createSelect());
        $connection->method('fetchRow')->willReturn($bounds);
        $batch = 0;
        $connection->method('fetchAll')->willReturnCallback(
            function (Select $select) use (&$batch, $batches): array {
                $this->executed[] = spl_object_id($select);

                return $batches[$batch++];
            }
        );
        $resource = $this->createMock(ResourceConnection::class);
        $resource->expects($this->atLeastOnce())->method('getConnection')->with('sales')->willReturn($connection);
        $resource->expects($this->once())->method('getTableName')->with('orders', 'sales')->willReturn('pfx_orders');

        return new TableScanInspector(
            $resource,
            'orders',
            ['one' => $this->createScan('first'), 'two' => $this->createScan('second')],
            'sales',
            $identifierField,
            $batchSize
        );
    }

    /**
     * @return Select
     */
    private function createSelect(): Select
    {
        $index = count($this->wheres);
        $this->wheres[$index] = [];
        $select = $this->createStub(Select::class);
        $select->method('group')->willReturnSelf();
        $select->method('from')->willReturnCallback(
            function (string $table) use ($select): Select {
                $this->tables[] = $table;

                return $select;
            }
        );
        $select->method('where')->willReturnCallback(
            function (string $condition, $value = null) use ($select, $index): Select {
                $this->wheres[$index][] = [$condition, $value];

                return $select;
            }
        );

        return $select;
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

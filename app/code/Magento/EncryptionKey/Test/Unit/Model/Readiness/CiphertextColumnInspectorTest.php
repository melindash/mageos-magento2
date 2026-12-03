<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Data\ReEncryptorList;
use Magento\EncryptionKey\Model\Data\ReEncryptorList\ReEncryptor;
use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CiphertextClassifier;
use Magento\EncryptionKey\Model\Readiness\CiphertextColumnInspector;
use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;

class CiphertextColumnInspectorTest extends TestCase
{
    private const LEGACY_ROWS = [['key_state' => 'current', 'cipher' => '2', 'total' => 3]];

    public function testMissingTableIsReported(): void
    {
        $connection = $this->createMock(AdapterInterface::class);
        $connection->method('isTableExists')->willReturn(false);
        $connection->expects($this->never())->method('fetchAll');

        $result = $this->inspect($connection, [], 'sales_order_payment')[0];

        $this->assertSame(CheckResult::STATUS_INFO, $result->getStatus());
        $this->assertSame('Table not found; not scanned.', $result->getDetail());
        $this->assertSame('Ciphertext sales_order_payment.cc_number_enc', $result->getArea());
    }

    /**
     * @param string[] $registered
     * @param string|null $reEncryptorName
     * @param string $advice
     * @return void
     */
    #[DataProvider('adviceProvider')]
    public function testAdviceFollowsRegisteredReEncryptors(
        array $registered,
        ?string $reEncryptorName,
        string $advice
    ): void {
        $result = $this->inspect($this->createConnection(self::LEGACY_ROWS), $registered, $reEncryptorName)[0];

        $this->assertSame(CheckResult::STATUS_WARN, $result->getStatus());
        $this->assertStringEndsWith($advice, $result->getDetail());
    }

    /**
     * @return array
     */
    public static function adviceProvider(): array
    {
        $run = 'Run bin/magento encryption:data:re-encrypt.';
        $none = 'No re-encryptor is registered for this column.';

        return [
            'registered' => [['sales_order_payment'], 'sales_order_payment', $run],
            'owning module disabled' => [[], 'sales_order_payment', $none],
            'another table registered' => [['core_config_data'], 'sales_order_payment', $none],
            'column has none' => [['sales_order_payment'], null, $none],
        ];
    }

    public function testFilterIsBound(): void
    {
        $select = $this->createSelect();
        $wheres = [];
        $select->method('where')->willReturnCallback(
            function (string $condition, $value = null) use (&$wheres, $select) {
                $wheres[] = [$condition, $value];

                return $select;
            }
        );
        $connection = $this->createConnection([], $select);

        $this->inspect($connection, [], null, ['type' => 'access']);

        $this->assertContains(['`type` = ?', 'access'], $wheres);
    }

    /**
     * @param AdapterInterface $connection
     * @param string[] $registered
     * @param string|null $reEncryptorName
     * @param string[] $filter
     * @return CheckResult[]
     */
    private function inspect(
        AdapterInterface $connection,
        array $registered,
        ?string $reEncryptorName,
        array $filter = []
    ): array {
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($connection);
        $resource->method('getTableName')->willReturnArgument(0);
        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('getLatestVersion')->willReturn(0);
        $reEncryptorList = $this->createStub(ReEncryptorList::class);
        $reEncryptorList->method('getReEncryptors')->willReturn(
            array_fill_keys($registered, $this->createStub(ReEncryptor::class))
        );

        return (new CiphertextColumnInspector(
            $resource,
            new CiphertextClassifier(),
            $cryptKeys,
            $reEncryptorList,
            'sales_order_payment',
            'cc_number_enc',
            'sales',
            $filter,
            $reEncryptorName
        ))->inspect();
    }

    /**
     * @param array $rows
     * @param Select|null $select
     * @return AdapterInterface&MockObject
     */
    private function createConnection(array $rows, ?Select $select = null): AdapterInterface
    {
        if ($select === null) {
            $select = $this->createSelect();
            $select->method('where')->willReturnSelf();
        }
        $connection = $this->createMock(AdapterInterface::class);
        $connection->method('isTableExists')->willReturn(true);
        $connection->method('quoteIdentifier')->willReturnCallback(fn (string $name): string => '`' . $name . '`');
        $connection->method('select')->willReturn($select);
        $connection->expects($this->once())->method('fetchAll')->with($select)->willReturn($rows);

        return $connection;
    }

    /**
     * @return Select&MockObject
     */
    private function createSelect(): Select
    {
        $select = $this->createStub(Select::class);
        $select->method('from')->willReturnSelf();
        $select->method('group')->willReturnSelf();
        $select->method('order')->willReturnSelf();

        return $select;
    }
}

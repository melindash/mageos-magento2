<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\PasswordHashColumnInspector;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class PasswordHashColumnInspectorTest extends TestCase
{
    private const NOTE = 'Replaced at next login.';

    /**
     * @param array $counts
     * @param string $status
     * @param string $detail
     * @return void
     */
    #[DataProvider('countProvider')]
    public function testInspect(array $counts, string $status, string $detail): void
    {
        $select = $this->createStub(Select::class);
        foreach (['from', 'where', 'group', 'order'] as $method) {
            $select->method($method)->willReturnSelf();
        }
        $connection = $this->createStub(AdapterInterface::class);
        $connection->method('isTableExists')->willReturn(true);
        $connection->method('quoteIdentifier')->willReturnArgument(0);
        $connection->method('select')->willReturn($select);
        $connection->method('fetchPairs')->willReturn($counts);

        $result = $this->inspect($connection);

        $this->assertSame($status, $result->getStatus());
        $this->assertSame($detail, $result->getDetail());
    }

    /**
     * @return array
     */
    public static function countProvider(): array
    {
        return [
            'empty' => [[], CheckResult::STATUS_INFO, 'No password hashes.'],
            'current' => [['current' => '4'], CheckResult::STATUS_PASS, '4 hash(es), all Argon2id.'],
            'older argon2id is not a pass' => [
                ['current' => 4, 'argon2id_old' => 2],
                CheckResult::STATUS_INFO,
                '6 hash(es): 2 Argon2id in an older format. ' . self::NOTE,
            ],
            'wrapped hashes' => [
                ['chained' => 3],
                CheckResult::STATUS_INFO,
                '3 hash(es): 3 legacy hash wrapped in Argon2id. ' . self::NOTE,
            ],
            'weak hashes' => [
                ['current' => 1, 'md5' => 2, 'sha256' => 3, 'other' => 1],
                CheckResult::STATUS_WARN,
                '7 hash(es): 2 MD5; 3 SHA-256; 1 unrecognised version. ' . self::NOTE,
            ],
            'unversioned never upgrades' => [
                ['unversioned' => 2],
                CheckResult::STATUS_WARN,
                '2 hash(es): 2 not in hash:salt:version form. ' . self::NOTE
                . ' Hashes not in hash:salt:version form are never upgraded;'
                . ' only setting a new password replaces them.',
            ],
        ];
    }

    public function testMissingTableIsReported(): void
    {
        $connection = $this->createMock(AdapterInterface::class);
        $connection->method('isTableExists')->willReturn(false);
        $connection->expects($this->never())->method('fetchPairs');

        $result = $this->inspect($connection);

        $this->assertSame(CheckResult::STATUS_INFO, $result->getStatus());
        $this->assertSame('Table not found; not scanned.', $result->getDetail());
        $this->assertSame('Password hashes admin_user.password', $result->getArea());
    }

    /**
     * @param AdapterInterface $connection
     * @return CheckResult
     */
    private function inspect(AdapterInterface $connection): CheckResult
    {
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($connection);
        $resource->method('getTableName')->willReturnArgument(0);

        return (new PasswordHashColumnInspector(
            $resource,
            'admin_user',
            'password',
            ResourceConnection::DEFAULT_CONNECTION,
            self::NOTE
        ))->inspect()[0];
    }
}

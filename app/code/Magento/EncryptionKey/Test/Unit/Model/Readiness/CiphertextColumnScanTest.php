<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Data\ReEncryptorList;
use Magento\EncryptionKey\Model\Data\ReEncryptorList\ReEncryptor;
use Magento\EncryptionKey\Model\Readiness\CiphertextClassifier;
use Magento\EncryptionKey\Model\Readiness\CiphertextColumnScan;
use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\Framework\DB\Adapter\AdapterInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class CiphertextColumnScanTest extends TestCase
{
    /**
     * @param string|null $reEncryptorName
     * @param string[] $registered
     * @param string $advice
     * @return void
     */
    #[DataProvider('adviceProvider')]
    public function testAdviceFollowsTheRegisteredReEncryptors(
        ?string $reEncryptorName,
        array $registered,
        string $advice
    ): void {
        $result = $this->createScan([], $reEncryptorName, $registered)->summarise('oauth_token', ['old/3' => 2]);

        $this->assertSame('Ciphertext oauth_token.secret', $result->getArea());
        $this->assertSame('2 value(s): 2 under an older key version. ' . $advice, $result->getDetail());
    }

    /**
     * @return array
     */
    public static function adviceProvider(): array
    {
        $run = 'Run bin/magento encryption:data:re-encrypt.';
        $none = 'No re-encryptor is registered for this column.';

        return [
            'registered' => ['sales_order_payment', ['sales_order_payment'], $run],
            'owning module disabled' => ['sales_order_payment', ['core_config_data'], $none],
            'no re-encryptor for the column' => [null, ['sales_order_payment'], $none],
        ];
    }

    public function testExpressionSkipsEmptyAndFilteredRows(): void
    {
        $connection = $this->createStub(AdapterInterface::class);
        $connection->method('quoteIdentifier')->willReturnCallback(fn (string $name): string => '`' . $name . '`');
        $connection->method('quoteInto')->willReturnCallback(
            fn (string $text, string $value): string => str_replace('?', "'" . $value . "'", $text)
        );

        $expression = $this->createScan(['type' => 'access'], null, [])->getBucketExpression($connection);

        $this->assertStringStartsWith(
            "CASE WHEN `secret` IS NOT NULL AND `secret` <> '' AND `type` = 'access' THEN CONCAT(",
            $expression
        );
        $this->assertStringEndsWith(" ELSE 'none' END", $expression);
    }

    /**
     * @param string[] $filter
     * @param string|null $reEncryptorName
     * @param string[] $registered
     * @return CiphertextColumnScan
     */
    private function createScan(array $filter, ?string $reEncryptorName, array $registered): CiphertextColumnScan
    {
        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('getLatestVersion')->willReturn(1);
        $reEncryptorList = $this->createStub(ReEncryptorList::class);
        $reEncryptorList->method('getReEncryptors')
            ->willReturn(array_fill_keys($registered, $this->createStub(ReEncryptor::class)));

        return new CiphertextColumnScan(
            new CiphertextClassifier(),
            $cryptKeys,
            $reEncryptorList,
            'secret',
            $filter,
            $reEncryptorName
        );
    }
}

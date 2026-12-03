<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\EncryptionKey\Console\Command\ReadinessCheckCommand;
use Magento\EncryptionKey\Model\Data\ReEncryptorList;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\TestFramework\Fixture\DbIsolation;
use Magento\TestFramework\Helper\Bootstrap;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * Runs the readiness SQL against real rows.
 */
#[DbIsolation(true)]
class StoredDataScanTest extends TestCase
{
    private const LATEST_KEY = 1;
    private const DATA = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVm';

    private const CIPHERTEXT_SAMPLES = [
        '1:3:' . self::DATA,
        '0:3:' . self::DATA,
        '01:3:' . self::DATA,
        '000000001:3:' . self::DATA,
        '0000000001:3:' . self::DATA,
        '1:03:' . self::DATA,
        '7:3:' . self::DATA,
        'x:3:' . self::DATA,
        'x1:3:' . self::DATA,
        ':3:' . self::DATA,
        "1\n:3:" . self::DATA,
        '1:3 :' . self::DATA,
        '1:2:' . self::DATA,
        '0:2:someiv:' . self::DATA,
        '1:3:someiv:' . self::DATA,
        '0:1:someiv:' . self::DATA,
        '1:9:a:b:c:' . self::DATA,
        '1:1:' . self::DATA,
        '1:0:' . self::DATA,
        '1:9:' . self::DATA,
        '2:' . self::DATA,
        '3 :' . self::DATA,
        '10:30',
        'plaintextsecret',
    ];

    /**
     * @var ResourceConnection
     */
    private ResourceConnection $resource;

    /**
     * @var AdapterInterface
     */
    private AdapterInterface $connection;

    /**
     * @inheritDoc
     */
    protected function setUp(): void
    {
        $this->resource = Bootstrap::getObjectManager()->get(ResourceConnection::class);
        $this->connection = $this->resource->getConnection();
    }

    /**
     * @param int $latestKeyVersion
     * @return void
     */
    #[DataProvider('latestKeyVersionProvider')]
    public function testCiphertextSqlMatchesPhpClassifierRowByRow(int $latestKeyVersion): void
    {
        $classifier = new CiphertextClassifier();
        $expected = [];
        foreach (self::CIPHERTEXT_SAMPLES as $index => $value) {
            $this->insertConsumer('pq' . $index, $value);
            $expected[$value] = $classifier->classify($value, $latestKeyVersion);
        }

        $actual = $this->connection->fetchPairs(
            $this->connection->select()
                ->from(
                    $this->resource->getTableName('oauth_consumer'),
                    [
                        'secret',
                        'bucket' => new \Zend_Db_Expr(
                            $classifier->getSqlBucket($this->connection, 'secret', $latestKeyVersion)
                        ),
                    ]
                )
                ->where('name LIKE ?', 'pq%')
        );

        ksort($expected);
        ksort($actual);
        $this->assertSame($expected, $actual);
    }

    /**
     * @return array
     */
    public static function latestKeyVersionProvider(): array
    {
        return ['no key' => [-1], 'one key' => [0], 'two keys' => [1]];
    }

    public function testTableScanCountsAcrossKeyRanges(): void
    {
        $classifier = new CiphertextClassifier();
        $this->connection->delete($this->resource->getTableName('oauth_consumer'));
        $expected = [];
        foreach (self::CIPHERTEXT_SAMPLES as $index => $value) {
            $this->insertConsumer('pq' . $index, $value);
            $bucket = $classifier->classify($value, self::LATEST_KEY);
            $expected[$bucket] = ($expected[$bucket] ?? 0) + 1;
        }
        $this->insertConsumer('pqEmpty', '');

        $results = $this->createTableScan('oauth_consumer', 'entity_id', [$this->createCiphertextScan('secret')])
            ->inspect();

        $this->assertCount(1, $results);
        $this->assertSame(
            $classifier->summarise(
                'Ciphertext oauth_consumer.secret',
                $expected,
                'No re-encryptor is registered for this column.'
            )->toArray(),
            $results[0]->toArray()
        );
        $this->assertStringStartsWith(count(self::CIPHERTEXT_SAMPLES) . ' value(s): ', $results[0]->getDetail());
    }

    public function testCiphertextFilterLimitsRows(): void
    {
        $this->connection->delete($this->resource->getTableName('oauth_consumer'));
        $consumerId = $this->insertConsumer('pqFilter', '1:3:' . self::DATA);
        $table = $this->resource->getTableName('oauth_token');
        foreach (['access' => '1:3:' . self::DATA, 'request' => 'plainrequestsecret'] as $type => $secret) {
            $this->connection->insert(
                $table,
                [
                    'consumer_id' => $consumerId,
                    'type' => $type,
                    'token' => 'pq' . $type,
                    'secret' => $secret,
                    'callback_url' => '',
                ]
            );
        }

        $result = $this->createTableScan(
            'oauth_token',
            'entity_id',
            [$this->createCiphertextScan('secret', ['type' => 'access'])]
        )->inspect()[0];

        $this->assertSame(CheckStatus::Pass, $result->getStatus(), $result->getDetail());
        $this->assertSame('1 value(s), all ChaCha20-Poly1305 under the newest key.', $result->getDetail());
    }

    public function testSparseKeysCostNoExtraStatements(): void
    {
        $table = $this->resource->getTableName('oauth_consumer');
        $this->connection->delete($table);
        foreach ([1, 2, 3, 4, 5, 6] as $index) {
            $this->connection->insert(
                $table,
                [
                    'entity_id' => $index * 100000000,
                    'name' => 'pq' . $index,
                    'key' => 'pq' . $index,
                    // The column has a unique index.
                    'secret' => '1:3:' . self::DATA . $index,
                    'callback_url' => '',
                    'rejected_callback_url' => '',
                ]
            );
        }
        $profiler = $this->connection->getProfiler();
        $profiler->clear();
        $profiler->setEnabled(true);
        try {
            $result = $this->createTableScan('oauth_consumer', 'entity_id', [$this->createCiphertextScan('secret')])
                ->inspect()[0];
            $statements = $profiler->getTotalNumQueries();
        } finally {
            $profiler->setEnabled(false);
        }

        $this->assertSame('6 value(s), all ChaCha20-Poly1305 under the newest key.', $result->getDetail());
        // Two ranges of four rows: a lookup and a scan each, plus the table and index checks.
        $this->assertLessThan(12, $statements);
    }

    public function testPasswordHashSqlBucketsRowByRow(): void
    {
        $table = $this->resource->getTableName('admin_passwords');
        $userId = (int)$this->connection->fetchOne(
            $this->connection->select()->from($this->resource->getTableName('admin_user'), ['MIN(user_id)'])
        );
        $this->connection->delete($table);
        $expected = [
            'h:salt:3_32_2_67108864' => 'current',
            // Higher costs than the defaults are still current.
            'h:salt:3_32_4_1073741824' => 'current',
            'h:salt:3_16_2_67108864' => 'current',
            // Core's pattern and its integer casts accept one trailing newline, so this hash verifies.
            "h:salt:3_32_2_67108864\n" => 'current',
            'h:salt:1:3_32_2_67108864' => 'chained',
            'h:salt:0:1:3_32_2_67108864' => 'chained',
            'h:salt:1:2:3_32_2_67108864' => 'chained',
            'h:salt:7:3_32_2_67108864' => 'other',
            'h:salt:3_32_2_67108864:3_32_2_67108864' => 'other',
            'h:salt:3_32_1_67108864' => 'argon2id_weak',
            'h:salt:3_32_2_8192' => 'argon2id_weak',
            'h:salt:1:3_32_1_67108864' => 'argon2id_weak',
            'h:salt:3_0_2_67108864' => 'argon2id_invalid',
            'h:salt:3_15_2_67108864' => 'argon2id_invalid',
            'h:salt:3_32_0_67108864' => 'argon2id_invalid',
            'h:salt:3_32_4294967296_67108864' => 'argon2id_invalid',
            'h:salt:3_32_2_8191' => 'argon2id_invalid',
            'h:salt:1:3_0_2_67108864' => 'argon2id_invalid',
            'h:salt:3_32_99999999999_67108864' => 'other',
            'h:salt:3_32_2_99999999999999999999' => 'other',
            'h:salt:3_32_2' => 'other',
            'h:salt:3' => 'other',
            'h:salt:x' => 'other',
            'h:salt:1 ' => 'other',
            'h:salt:2' => 'argon2id_old',
            'h:salt:1:2' => 'argon2id_old',
            'h:salt:1' => 'sha256',
            'h:salt:0:1' => 'sha256',
            'h:salt:0' => 'md5',
            'h:salt' => 'unverifiable',
            'bareunsaltedhash' => 'unversioned',
            '' => 'none',
        ];
        foreach (array_keys($expected) as $hash) {
            $this->connection->insert($table, ['user_id' => $userId, 'password_hash' => (string)$hash]);
        }
        $scan = Bootstrap::getObjectManager()->create(
            PasswordHashColumnScan::class,
            ['column' => 'password_hash', 'outdatedNote' => 'Note.']
        );

        $actual = $this->connection->fetchPairs(
            $this->connection->select()->from(
                $table,
                ['password_hash', 'bucket' => new \Zend_Db_Expr($scan->getBucketExpression($this->connection))]
            )
        );
        ksort($expected);
        ksort($actual);
        $this->assertSame($expected, $actual);

        $counts = array_count_values($expected);
        unset($counts['none']);
        $result = $this->createTableScan('admin_passwords', 'password_id', [$scan])->inspect()[0];
        $this->assertSame($scan->summarise('admin_passwords', $counts)->toArray(), $result->toArray());
        $this->assertSame(CheckStatus::Warn, $result->getStatus());
        $this->assertStringStartsWith('31 hash(es): 1 MD5; 2 SHA-256; 8 unrecognised version; ', $result->getDetail());
    }

    public function testConfigValuesAreFoundByEncryptedPath(): void
    {
        $table = $this->resource->getTableName('core_config_data');
        // Rows another suite left behind would change the counts; the transaction puts them back.
        $this->connection->delete($table);
        $rows = [
            // An encrypted field: legacy values with no version prefix must be counted.
            ['paypal/wpp/api_password', 9901, 'legacyvaluewithoutcolons'],
            ['paypal/wpp/api_password', 9902, '0:3:' . self::DATA],
            // Not an encrypted field: only values shaped like ciphertext are counted.
            ['pqtest/general/secret', 9901, '1:2:' . self::DATA],
            ['pqtest/general/secret_with_iv', 9901, '1:2:someiv:' . self::DATA],
            ['pqtest/general/unknown_cipher', 9901, '1:7:' . self::DATA],
            ['pqtest/general/short', 9901, '1:2:abcdefghijklmno'],
            ['pqtest/general/trailing_text', 9901, '1:2:' . self::DATA . ' x'],
            ['pqtest/general/opening_time', 9901, '10:30:00'],
            ['pqtest/general/ratio', 9901, '10:20:30:40'],
        ];
        foreach ($rows as [$path, $scopeId, $value]) {
            $this->connection->insert(
                $table,
                ['scope' => 'stores', 'scope_id' => $scopeId, 'path' => $path, 'value' => $value]
            );
        }

        $results = Bootstrap::getObjectManager()
            ->create(ConfigCiphertextInspector::class, ['cryptKeys' => $this->createCryptKeys()])
            ->inspect();
        $details = [];
        foreach ($results as $result) {
            $details[$result->getArea()] = $result->getDetail();
        }

        $this->assertStringStartsWith(
            '2 value(s): 1 unversioned (Blowfish or plaintext); 2 under an older key version. ',
            $details['Ciphertext core_config_data.value (encrypted fields)']
        );
        $this->assertStringStartsWith(
            '2 value(s): 2 Rijndael-256. ',
            $details['Ciphertext core_config_data.value (other paths, matched by shape)']
        );
        // The five rows the re-encryptor's pattern selects that are not ciphertext.
        $this->assertStringStartsWith(
            '5 value(s) outside the encrypted fields start like key:cipher:data without being ciphertext',
            $details['Configuration values bin/magento encryption:data:re-encrypt would overwrite']
        );
    }

    public function testEveryRegisteredCheckRuns(): void
    {
        $tester = new CommandTester(Bootstrap::getObjectManager()->create(ReadinessCheckCommand::class));
        $tester->execute(['--format' => 'json']);
        $results = json_decode($tester->getDisplay(), true);

        $failed = array_filter(
            $results,
            fn (array $row): bool => str_contains($row['detail'], 'result unknown')
        );
        $this->assertSame([], $failed);
        $this->assertSame(
            [
                'Outbound TLS, CLI runtime (libcurl)',
                'Outbound TLS, CLI runtime (PHP streams, SOAP)',
                'Encryption keys (env.php)',
                'JWT algorithm (webapi/jwtauth/jwt_alg)',
                'Not covered',
                'Ciphertext core_config_data.value (encrypted fields)',
                'Ciphertext sales_order_payment.cc_number_enc',
                'Ciphertext quote_payment.cc_number_enc',
                'Ciphertext quote_payment.cc_cid_enc',
                'Ciphertext oauth_consumer.secret',
                'Ciphertext oauth_token.secret',
                'Ciphertext paypal_cert.content',
                'Ciphertext customer_entity.rp_token',
                'Password hashes customer_entity.password_hash',
                'Ciphertext admin_user.rp_token',
                'Password hashes admin_user.password',
                'Password hashes admin_passwords.password_hash',
                'Password hashes quote.password_hash',
            ],
            array_values(array_diff(
                array_column($results, 'area'),
                [
                    'Ciphertext core_config_data.value (other paths, matched by shape)',
                    'Ciphertext env.php system configuration',
                    'Configuration values bin/magento encryption:data:re-encrypt would overwrite',
                ]
            ))
        );
    }

    /**
     * The scanned tables are empty on a clean install, so each statement is also run on its own here.
     *
     * @param string $inspector
     * @param int $columns
     * @return void
     */
    #[DataProvider('tableInspectorProvider')]
    public function testTableScanStatementIsValid(string $inspector, int $columns): void
    {
        $results = Bootstrap::getObjectManager()
            ->create('Magento\\EncryptionKey\\Model\\Readiness\\' . $inspector, ['identifierField' => null])
            ->inspect();

        $this->assertCount($columns, $results);
        foreach ($results as $result) {
            $this->assertStringNotContainsString('not found', $result->getDetail());
        }
    }

    /**
     * @return array
     */
    public static function tableInspectorProvider(): array
    {
        return [
            ['SalesOrderPaymentInspector', 1],
            ['QuotePaymentInspector', 2],
            ['OauthConsumerInspector', 1],
            ['OauthTokenInspector', 1],
            ['PaypalCertInspector', 1],
            ['CustomerEntityInspector', 2],
            ['AdminUserInspector', 2],
            ['AdminPasswordsInspector', 1],
            ['QuoteInspector', 1],
        ];
    }

    public function testReEncryptorsTheAdviceNamesAreRegistered(): void
    {
        $reEncryptors = Bootstrap::getObjectManager()->get(ReEncryptorList::class)->getReEncryptors();

        $this->assertArrayHasKey('core_config_data', $reEncryptors);
        $this->assertArrayHasKey('sales_order_payment', $reEncryptors);
    }

    /**
     * @param string $key
     * @param string $secret
     * @return int
     */
    private function insertConsumer(string $key, string $secret): int
    {
        $table = $this->resource->getTableName('oauth_consumer');
        $this->connection->insert(
            $table,
            ['name' => $key, 'key' => $key, 'secret' => $secret, 'callback_url' => '', 'rejected_callback_url' => '']
        );

        return (int)$this->connection->lastInsertId($table);
    }

    /**
     * @return CryptKeys
     */
    private function createCryptKeys(): CryptKeys
    {
        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('getLatestVersion')->willReturn(self::LATEST_KEY);

        return $cryptKeys;
    }

    /**
     * @param string $column
     * @param string[] $filter
     * @return CiphertextColumnScan
     */
    private function createCiphertextScan(string $column, array $filter = []): CiphertextColumnScan
    {
        return Bootstrap::getObjectManager()->create(
            CiphertextColumnScan::class,
            ['cryptKeys' => $this->createCryptKeys(), 'column' => $column, 'filter' => $filter]
        );
    }

    /**
     * Build a scan with ranges small enough that the rows span several of them.
     *
     * @param string $tableName
     * @param string $identifierField
     * @param ColumnScanInterface[] $columns
     * @return TableScanInspector
     */
    private function createTableScan(string $tableName, string $identifierField, array $columns): TableScanInspector
    {
        return Bootstrap::getObjectManager()->create(
            TableScanInspector::class,
            [
                'tableName' => $tableName,
                'columns' => $columns,
                'identifierField' => $identifierField,
                'batchSize' => 4,
            ]
        );
    }
}

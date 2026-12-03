<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\TestFramework\Fixture\DbIsolation;
use Magento\TestFramework\Helper\Bootstrap;
use PHPUnit\Framework\TestCase;

/**
 * Runs the readiness SQL against real rows.
 */
#[DbIsolation(true)]
class ColumnInspectorsTest extends TestCase
{
    private const LATEST_KEY = 1;
    private const DATA = 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5YWJjZGVm';

    private const CIPHERTEXT_SAMPLES = [
        '1:3:' . self::DATA,
        '0:3:' . self::DATA,
        '01:3:' . self::DATA,
        '7:3:' . self::DATA,
        'x:3:' . self::DATA,
        '1:2:' . self::DATA,
        '0:2:someiv:' . self::DATA,
        '1:9:a:b:c:' . self::DATA,
        '1:1:' . self::DATA,
        '1:0:' . self::DATA,
        '1:9:' . self::DATA,
        '2:' . self::DATA,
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
     * @var CryptKeys
     */
    private CryptKeys $cryptKeys;

    /**
     * @inheritDoc
     */
    protected function setUp(): void
    {
        $this->resource = Bootstrap::getObjectManager()->get(ResourceConnection::class);
        $this->connection = $this->resource->getConnection();
        $this->cryptKeys = $this->createStub(CryptKeys::class);
        $this->cryptKeys->method('getLatestVersion')->willReturn(self::LATEST_KEY);
    }

    public function testCiphertextSqlMatchesPhpClassifier(): void
    {
        $classifier = new CiphertextClassifier();
        $expected = [];
        foreach (self::CIPHERTEXT_SAMPLES as $index => $value) {
            $this->insertConsumer('pq' . $index, $value);
            [$keyState, $cipher] = $classifier->classify($value, self::LATEST_KEY);
            $expected[] = ['key_state' => $keyState, 'cipher' => $cipher, 'total' => 1];
        }
        $this->insertConsumer('pqEmpty', '');

        $result = $this->createCiphertextInspector('oauth_consumer', 'secret')->inspect()[0];

        $area = 'Ciphertext oauth_consumer.secret';
        $this->assertSame(
            $classifier->summarise($area, $expected, 'No re-encryptor is registered for this column.')->toArray(),
            $result->toArray()
        );
        $this->assertStringStartsWith(count(self::CIPHERTEXT_SAMPLES) . ' value(s): ', $result->getDetail());
    }

    public function testCiphertextFilterLimitsRows(): void
    {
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

        $result = $this->createCiphertextInspector('oauth_token', 'secret', ['type' => 'access'])->inspect()[0];

        $this->assertSame(CheckResult::STATUS_PASS, $result->getStatus(), $result->getDetail());
        $this->assertSame('1 value(s), all ChaCha20-Poly1305 under the newest key.', $result->getDetail());
    }

    public function testPasswordHashBuckets(): void
    {
        $table = $this->resource->getTableName('admin_passwords');
        $userId = (int)$this->connection->fetchOne(
            $this->connection->select()->from($this->resource->getTableName('admin_user'), ['MIN(user_id)'])
        );
        $this->connection->delete($table);
        $hashes = [
            'h:salt:3_32_2_67108864',
            'h:salt:3_32_2_67108864',
            'h:salt:1:3_32_2_67108864',
            'h:salt:0:1:3_32_2_67108864',
            'h:salt:2',
            'h:salt:1:2',
            'h:salt:3',
            'h:salt:1',
            'h:salt:0:1',
            'h:salt:0',
            'h:salt:x',
            'h:salt:3_32_2',
            'h:salt',
            'bareunsaltedhash',
        ];
        foreach ($hashes as $hash) {
            $this->connection->insert($table, ['user_id' => $userId, 'password_hash' => $hash]);
        }
        $this->connection->insert($table, ['user_id' => $userId, 'password_hash' => '']);

        $inspector = Bootstrap::getObjectManager()->create(
            PasswordHashColumnInspector::class,
            ['tableName' => 'admin_passwords', 'column' => 'password_hash', 'outdatedNote' => 'Note.']
        );
        $result = $inspector->inspect()[0];

        $this->assertSame(CheckResult::STATUS_WARN, $result->getStatus());
        $this->assertSame(
            '14 hash(es): 1 MD5; 2 SHA-256; 2 unrecognised version; 2 not in hash:salt:version form; '
            . '3 Argon2id in an older format; 2 legacy hash wrapped in Argon2id. Note. '
            . 'Hashes not in hash:salt:version form are never upgraded; only setting a new password replaces them.',
            $result->getDetail()
        );
    }

    public function testConfigValuesAreFoundByEncryptedPath(): void
    {
        $table = $this->resource->getTableName('core_config_data');
        $rows = [
            // An encrypted field: legacy values with no version prefix must be counted.
            ['paypal/wpp/api_password', 9901, 'legacyvaluewithoutcolons'],
            ['paypal/wpp/api_password', 9902, '0:3:' . self::DATA],
            // Not an encrypted field: only values shaped like ciphertext are counted.
            ['pqtest/general/secret', 9901, '1:2:' . self::DATA],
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
            ->create(ConfigCiphertextInspector::class, ['cryptKeys' => $this->cryptKeys])
            ->inspect();
        $details = [];
        foreach ($results as $result) {
            $details[$result->getArea()] = $result->getDetail();
        }

        $encryptedFields = $details['Ciphertext core_config_data.value (encrypted fields)'];
        $this->assertStringContainsString('1 unversioned (Blowfish or plaintext); ', $encryptedFields);
        $this->assertStringContainsString('2 under an older key version. ', $encryptedFields);
        $this->assertStringStartsWith(
            '1 value(s): 1 Rijndael-256. ',
            $details['Ciphertext core_config_data.value (other paths, matched by shape)']
        );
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
     * @param string $tableName
     * @param string $column
     * @param string[] $filter
     * @return CiphertextColumnInspector
     */
    private function createCiphertextInspector(
        string $tableName,
        string $column,
        array $filter = []
    ): CiphertextColumnInspector {
        return Bootstrap::getObjectManager()->create(
            CiphertextColumnInspector::class,
            ['cryptKeys' => $this->cryptKeys, 'tableName' => $tableName, 'column' => $column, 'filter' => $filter]
        );
    }
}

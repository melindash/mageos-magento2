<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\Config\Model\Config\Structure;
use Magento\EncryptionKey\Model\Data\ReEncryptorList;
use Magento\EncryptionKey\Model\Data\ReEncryptorList\ReEncryptor;
use Magento\EncryptionKey\Model\Readiness\CheckResult;
use Magento\EncryptionKey\Model\Readiness\CheckStatus;
use Magento\EncryptionKey\Model\Readiness\CiphertextClassifier;
use Magento\EncryptionKey\Model\Readiness\ConfigCiphertextInspector;
use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\TestCase;

class ConfigCiphertextInspectorTest extends TestCase
{
    private const ENCRYPTED = ['payment/gateway/password', 'carriers/structure/key'];

    /**
     * @var array Conditions passed to Select::where(), one list per query
     */
    private array $wheres = [];

    public function testEncryptedFieldsAreSelectedByPath(): void
    {
        $results = $this->inspect([['current/unversioned' => '2'], []], []);

        $this->assertCount(1, $results);
        $this->assertSame('Ciphertext core_config_data.value (encrypted fields)', $results[0]->getArea());
        $this->assertSame(CheckStatus::Warn, $results[0]->getStatus());
        $this->assertSame(
            '2 value(s): 2 unversioned (Blowfish or plaintext). Run bin/magento encryption:data:re-encrypt. '
            . 'It rewrites only values in key:cipher:data form; '
            . 'save any other value again in the admin or with bin/magento config:set.',
            $results[0]->getDetail()
        );
        // The field declared with a config_path is looked up under that path, not its structure path.
        $paths = ['payment/gateway/password', 'carriers/mapped/key'];
        $this->assertContains(['path IN (?)', $paths], $this->wheres[0]);
        $this->assertContains(['path NOT IN (?)', $paths], $this->wheres[1]);
    }

    public function testWithoutReEncryptorTheAdviceSaysSo(): void
    {
        $results = $this->inspect([['old/3' => 1], []], [], self::ENCRYPTED, true, []);

        $this->assertStringEndsWith('No re-encryptor is registered for this table.', $results[0]->getDetail());
    }

    public function testEmptyEncryptedFieldListIsAnUnknownResult(): void
    {
        $results = $this->inspect([[]], [], []);

        $this->assertCount(1, $results);
        $this->assertSame(CheckStatus::Warn, $results[0]->getStatus());
        $this->assertSame(
            'Could not list the encrypted configuration fields; result unknown.',
            $results[0]->getDetail()
        );
        // Only the shape queries ran, and with no path list to exclude.
        $conditions = array_column(array_merge(...$this->wheres), 0);
        $this->assertNotContains('path IN (?)', $conditions);
        $this->assertNotContains('path NOT IN (?)', $conditions);
    }

    public function testPlainValuesTheReEncryptorWouldOverwriteAreReported(): void
    {
        $results = $this->inspect([[], []], [], self::ENCRYPTED, true, null, 3);

        $this->assertCount(2, $results);
        $this->assertSame(
            'Configuration values bin/magento encryption:data:re-encrypt would overwrite',
            $results[1]->getArea()
        );
        $this->assertSame(CheckStatus::Warn, $results[1]->getStatus());
        $this->assertStringStartsWith(
            '3 value(s) outside the encrypted fields start like key:cipher:data without being ciphertext',
            $results[1]->getDetail()
        );
        $this->assertSame(
            [
                ['value REGEXP ?', '^[0-9]+:[0-9]+:'],
                ['value NOT REGEXP ?', '^[0-9]+:[0-3]:([^:]{0,64}:)?[A-Za-z0-9+/]{16,}={0,2}$'],
                ['path NOT IN (?)', ['payment/gateway/password', 'carriers/mapped/key']],
            ],
            $this->wheres[2]
        );
    }

    public function testWithoutReEncryptorNothingWouldBeOverwritten(): void
    {
        $results = $this->inspect([[], []], [], self::ENCRYPTED, true, [], 3);

        $this->assertCount(1, $results);
        $this->assertSame([], $this->wheres[2]);
    }

    public function testCiphertextAtOtherPathsGetsItsOwnRow(): void
    {
        $results = $this->inspect([[], ['current/2' => 1]], []);

        $this->assertCount(2, $results);
        $this->assertSame(CheckStatus::Info, $results[0]->getStatus());
        $this->assertSame('Ciphertext core_config_data.value (other paths, matched by shape)', $results[1]->getArea());
        $this->assertSame(CheckStatus::Warn, $results[1]->getStatus());
    }

    public function testMissingTableStillReportsEnvPhp(): void
    {
        $results = $this->inspect(
            [],
            ['default' => ['payment' => ['gateway' => ['password' => '1:3:abc=']]]],
            self::ENCRYPTED,
            false
        );

        $this->assertCount(2, $results);
        $this->assertSame('Table not found; not scanned.', $results[0]->getDetail());
        $this->assertSame(CheckStatus::Info, $results[0]->getStatus());
        $this->assertSame('Ciphertext env.php system configuration', $results[1]->getArea());
    }

    public function testValuesLockedInEnvPhpAreClassified(): void
    {
        $results = $this->inspect(
            [[], []],
            [
                'default' => ['payment' => ['gateway' => ['password' => '1:3:abc=', 'title' => 'plain']]],
                'websites' => ['base' => ['payment' => ['gateway' => ['password' => '0:3:abc=']]]],
                'stores' => ['default' => ['carriers' => ['mapped' => ['key' => 'legacyvalue']]]],
            ]
        );

        $this->assertCount(2, $results);
        $this->assertSame('Ciphertext env.php system configuration', $results[1]->getArea());
        $this->assertSame(CheckStatus::Warn, $results[1]->getStatus());
        $this->assertSame(
            '3 value(s): 1 unversioned (Blowfish or plaintext); 2 under an older key version. '
            . 'bin/magento encryption:data:re-encrypt does not rewrite env.php; '
            . 'set these again with bin/magento config:sensitive:set or config:set --lock-env.',
            $results[1]->getDetail()
        );
    }

    public function testCurrentValuesLockedInEnvPhpPass(): void
    {
        $results = $this->inspect(
            [[], []],
            ['default' => ['payment' => ['gateway' => ['password' => '1:3:abc=']]]]
        );

        $this->assertSame(CheckStatus::Pass, $results[1]->getStatus());
    }

    /**
     * @param array $queryResults Bucket counts per query, in the order the queries run
     * @param array $lockedConfig The 'system' section of env.php
     * @param string[] $encryptedPaths Structure paths of the encrypted fields
     * @param bool $tableExists
     * @param string[]|null $reEncryptors Names of the registered re-encryptors
     * @param int $overwritten Result of the count of plain values the re-encryptor would select
     * @return CheckResult[]
     */
    private function inspect(
        array $queryResults,
        array $lockedConfig,
        array $encryptedPaths = self::ENCRYPTED,
        bool $tableExists = true,
        ?array $reEncryptors = null,
        int $overwritten = 0
    ): array {
        $select = $this->createStub(Select::class);
        foreach (['from', 'group', 'order'] as $method) {
            $select->method($method)->willReturnSelf();
        }
        $query = 0;
        $this->wheres = [[], [], []];
        $select->method('where')->willReturnCallback(
            function (string $condition, $value = null) use (&$query, $select) {
                $this->wheres[$query][] = [$condition, $value];

                return $select;
            }
        );
        $connection = $this->createStub(AdapterInterface::class);
        $connection->method('isTableExists')->willReturn($tableExists);
        $connection->method('quoteIdentifier')->willReturnArgument(0);
        $connection->method('select')->willReturn($select);
        $connection->method('fetchPairs')->willReturnCallback(
            function () use (&$query, $queryResults): array {
                return $queryResults[$query++];
            }
        );
        $connection->method('fetchOne')->willReturnCallback(
            function () use (&$query, $overwritten): string {
                $query++;

                return (string)$overwritten;
            }
        );
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($connection);
        $resource->method('getTableName')->willReturnArgument(0);

        $deploymentConfig = $this->createStub(DeploymentConfig::class);
        $deploymentConfig->method('get')->willReturnMap([['system', null, $lockedConfig]]);

        $structure = $this->createStub(Structure::class);
        $structure->method('getFieldPathsByAttribute')->willReturn($encryptedPaths);
        $structure->method('getFieldPaths')->willReturn([
            'payment/gateway/password' => ['payment/gateway/password'],
            'carriers/mapped/key' => ['carriers/structure/key'],
            'general/store/name' => ['general/store/name'],
        ]);

        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('getLatestVersion')->willReturn(1);
        $reEncryptorList = $this->createStub(ReEncryptorList::class);
        $reEncryptorList->method('getReEncryptors')->willReturn(
            array_fill_keys($reEncryptors ?? ['core_config_data'], $this->createStub(ReEncryptor::class))
        );

        return (new ConfigCiphertextInspector(
            $resource,
            $deploymentConfig,
            $structure,
            new CiphertextClassifier(),
            $cryptKeys,
            $reEncryptorList
        ))->inspect();
    }
}

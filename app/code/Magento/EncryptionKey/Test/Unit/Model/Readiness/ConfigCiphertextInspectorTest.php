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
use Magento\EncryptionKey\Model\Readiness\CiphertextClassifier;
use Magento\EncryptionKey\Model\Readiness\ConfigCiphertextInspector;
use Magento\EncryptionKey\Model\Readiness\CryptKeys;
use Magento\Framework\App\Area;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use Magento\Framework\Config\ScopeInterface;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\TestCase;

class ConfigCiphertextInspectorTest extends TestCase
{
    /**
     * @var array Conditions passed to Select::where(), one list per query
     */
    private array $wheres = [];

    /**
     * @var string[] Scopes set on the config scope, in order
     */
    private array $scopes = [];

    public function testEncryptedFieldsAreSelectedByPath(): void
    {
        $results = $this->inspect(
            [[['key_state' => 'current', 'cipher' => 'unversioned', 'total' => 2]], []],
            []
        );

        $this->assertCount(1, $results);
        $this->assertSame('Ciphertext core_config_data.value (encrypted fields)', $results[0]->getArea());
        $this->assertSame(CheckResult::STATUS_WARN, $results[0]->getStatus());
        $this->assertStringContainsString('2 unversioned (Blowfish or plaintext)', $results[0]->getDetail());
        $this->assertStringEndsWith('Run bin/magento encryption:data:re-encrypt.', $results[0]->getDetail());
        // The field declared with a config_path is looked up under that path, not its structure path.
        $paths = ['payment/gateway/password', 'carriers/mapped/key'];
        $this->assertContains(['path IN (?)', $paths], $this->wheres[0]);
        $this->assertContains(['path NOT IN (?)', $paths], $this->wheres[1]);
    }

    public function testAreaScopeIsRestored(): void
    {
        $this->inspect([[], []], []);

        $this->assertSame([Area::AREA_ADMINHTML, 'global'], $this->scopes);
    }

    public function testCiphertextAtOtherPathsGetsItsOwnRow(): void
    {
        $results = $this->inspect(
            [[], [['key_state' => 'current', 'cipher' => '2', 'total' => 1]]],
            []
        );

        $this->assertCount(2, $results);
        $this->assertSame(CheckResult::STATUS_INFO, $results[0]->getStatus());
        $this->assertSame('Ciphertext core_config_data.value (other paths, matched by shape)', $results[1]->getArea());
        $this->assertSame(CheckResult::STATUS_WARN, $results[1]->getStatus());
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
        $this->assertSame(CheckResult::STATUS_WARN, $results[1]->getStatus());
        $this->assertStringStartsWith(
            '3 value(s): 1 unversioned (Blowfish or plaintext); 2 under an older key version. ',
            $results[1]->getDetail()
        );
        $this->assertStringContainsString('does not rewrite env.php', $results[1]->getDetail());
    }

    public function testCurrentValuesLockedInEnvPhpPass(): void
    {
        $results = $this->inspect(
            [[], []],
            ['default' => ['payment' => ['gateway' => ['password' => '1:3:abc=']]]]
        );

        $this->assertSame(CheckResult::STATUS_PASS, $results[1]->getStatus());
    }

    /**
     * @param array $queryResults Rows for the encrypted-field query, then for the other-paths query
     * @param array $lockedConfig The 'system' section of env.php
     * @return CheckResult[]
     */
    private function inspect(array $queryResults, array $lockedConfig): array
    {
        $select = $this->createStub(Select::class);
        foreach (['from', 'group', 'order'] as $method) {
            $select->method($method)->willReturnSelf();
        }
        $query = 0;
        $this->wheres = [[], []];
        $select->method('where')->willReturnCallback(
            function (string $condition, $value = null) use (&$query, $select) {
                $this->wheres[$query][] = [$condition, $value];

                return $select;
            }
        );
        $connection = $this->createStub(AdapterInterface::class);
        $connection->method('isTableExists')->willReturn(true);
        $connection->method('quoteIdentifier')->willReturnArgument(0);
        $connection->method('select')->willReturn($select);
        $connection->method('fetchAll')->willReturnCallback(
            function () use (&$query, $queryResults): array {
                return $queryResults[$query++];
            }
        );
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($connection);
        $resource->method('getTableName')->willReturnArgument(0);

        $deploymentConfig = $this->createStub(DeploymentConfig::class);
        $deploymentConfig->method('get')->willReturn($lockedConfig);

        $structure = $this->createStub(Structure::class);
        $structure->method('getFieldPathsByAttribute')
            ->willReturn(['payment/gateway/password', 'carriers/structure/key']);
        $structure->method('getFieldPaths')->willReturn([
            'payment/gateway/password' => ['payment/gateway/password'],
            'carriers/mapped/key' => ['carriers/structure/key'],
            'general/store/name' => ['general/store/name'],
        ]);

        $state = $this->createStub(State::class);
        $state->method('emulateAreaCode')->willReturnCallback(fn (string $area, callable $callback) => $callback());
        $scope = $this->createStub(ScopeInterface::class);
        $scope->method('getCurrentScope')->willReturn('global');
        $this->scopes = [];
        $scope->method('setCurrentScope')->willReturnCallback(
            function (string $code): void {
                $this->scopes[] = $code;
            }
        );

        $cryptKeys = $this->createStub(CryptKeys::class);
        $cryptKeys->method('getLatestVersion')->willReturn(1);
        $reEncryptorList = $this->createStub(ReEncryptorList::class);
        $reEncryptorList->method('getReEncryptors')
            ->willReturn(['core_config_data' => $this->createStub(ReEncryptor::class)]);

        return (new ConfigCiphertextInspector(
            $resource,
            $deploymentConfig,
            $structure,
            $state,
            $scope,
            new CiphertextClassifier(),
            $cryptKeys,
            $reEncryptorList
        ))->inspect();
    }
}

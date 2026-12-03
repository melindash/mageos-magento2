<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Config\Model\Config\Backend\Encrypted;
use Magento\Config\Model\Config\Structure;
use Magento\EncryptionKey\Model\Data\ReEncryptorList;
use Magento\Framework\App\Area;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use Magento\Framework\Config\ScopeInterface;
use Magento\Framework\DB\Adapter\AdapterInterface;

/**
 * Reports the ciphers and key versions of encrypted system configuration, in the database and in env.php.
 */
class ConfigCiphertextInspector implements InspectorInterface
{
    private const TABLE = 'core_config_data';
    private const RE_ENCRYPTOR = 'core_config_data';

    /**
     * Shape of versioned ciphertext, long enough that times and ratios such as 10:30:00 do not match.
     */
    private const CIPHERTEXT_SHAPE = '^[0-9]+:[0-3]:([^:]{0,64}:)?[A-Za-z0-9+/]{16,}={0,2}$';

    /**
     * @param ResourceConnection $resource
     * @param DeploymentConfig $deploymentConfig
     * @param Structure $structure
     * @param State $state
     * @param ScopeInterface $scope
     * @param CiphertextClassifier $classifier
     * @param CryptKeys $cryptKeys
     * @param ReEncryptorList $reEncryptorList
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly Structure $structure,
        private readonly State $state,
        private readonly ScopeInterface $scope,
        private readonly CiphertextClassifier $classifier,
        private readonly CryptKeys $cryptKeys,
        private readonly ReEncryptorList $reEncryptorList
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        $paths = $this->getEncryptedPaths();
        $results = [];

        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        if (!$connection->isTableExists($table)) {
            $results[] = new CheckResult(
                'Ciphertext core_config_data.value',
                CheckResult::STATUS_INFO,
                'Table not found; not scanned.'
            );
        } else {
            $advice = isset($this->reEncryptorList->getReEncryptors()[self::RE_ENCRYPTOR])
                ? 'Run bin/magento encryption:data:re-encrypt.'
                : 'No re-encryptor is registered for this table.';
            $results[] = $this->classifier->summarise(
                'Ciphertext core_config_data.value (encrypted fields)',
                $paths === [] ? [] : $this->fetchBuckets($connection, $table, $paths, true),
                $advice
            );
            // Fields of removed modules and values a module encrypts itself have no backend model to find them by.
            $orphans = $this->fetchBuckets($connection, $table, $paths, false);
            if ($orphans !== []) {
                $results[] = $this->classifier->summarise(
                    'Ciphertext core_config_data.value (other paths, matched by shape)',
                    $orphans,
                    $advice
                );
            }
        }

        $locked = $this->classifyLockedValues($paths);
        if ($locked !== []) {
            $results[] = $this->classifier->summarise(
                'Ciphertext env.php system configuration',
                $locked,
                'bin/magento encryption:data:re-encrypt does not rewrite env.php; '
                . 'set these again with bin/magento config:sensitive:set or config:set --lock-env.'
            );
        }

        return $results;
    }

    /**
     * List the configuration paths whose field uses the encrypted backend model.
     *
     * The system.xml structure only loads in the adminhtml area, which a CLI command is not in.
     *
     * @return string[]
     */
    private function getEncryptedPaths(): array
    {
        $currentScope = $this->scope->getCurrentScope();
        try {
            return $this->state->emulateAreaCode(
                Area::AREA_ADMINHTML,
                function (): array {
                    $this->scope->setCurrentScope(Area::AREA_ADMINHTML);
                    $paths = array_fill_keys(
                        $this->structure->getFieldPathsByAttribute('backend_model', Encrypted::class),
                        true
                    );
                    // A field with a config_path is stored under that path, not its place in the structure.
                    foreach ($this->structure->getFieldPaths() as $configPath => $structurePaths) {
                        foreach ($structurePaths as $structurePath) {
                            if ($structurePath !== $configPath && isset($paths[$structurePath])) {
                                unset($paths[$structurePath]);
                                $paths[$configPath] = true;
                            }
                        }
                    }

                    return array_map('strval', array_keys($paths));
                }
            );
        } finally {
            $this->scope->setCurrentScope($currentScope);
        }
    }

    /**
     * Count database values per key-state and cipher bucket.
     *
     * @param AdapterInterface $connection
     * @param string $table
     * @param string[] $paths
     * @param bool $encryptedFields True for the given paths, false for every other path holding ciphertext
     * @return array
     */
    private function fetchBuckets(
        AdapterInterface $connection,
        string $table,
        array $paths,
        bool $encryptedFields
    ): array {
        $select = $connection->select()
            ->from(
                $table,
                $this->classifier->getSqlColumns($connection, 'value', $this->cryptKeys->getLatestVersion())
                + ['total' => new \Zend_Db_Expr('COUNT(*)')]
            )
            ->where('value IS NOT NULL')
            ->where("value <> ''")
            ->group(['key_state', 'cipher'])
            ->order(['key_state', 'cipher']);
        if ($encryptedFields) {
            $select->where('path IN (?)', $paths);
        } else {
            $select->where('value REGEXP ?', self::CIPHERTEXT_SHAPE);
            if ($paths !== []) {
                $select->where('path NOT IN (?)', $paths);
            }
        }

        return $connection->fetchAll($select);
    }

    /**
     * Classify encrypted fields that config:set --lock-env or config:sensitive:set wrote to env.php.
     *
     * @param string[] $paths
     * @return array Rows with 'key_state', 'cipher' and 'total'
     */
    private function classifyLockedValues(array $paths): array
    {
        $system = (array)$this->deploymentConfig->get('system');
        $scopes = [(array)($system['default'] ?? [])];
        foreach (['websites', 'stores'] as $scopeType) {
            foreach ((array)($system[$scopeType] ?? []) as $scopeData) {
                $scopes[] = (array)$scopeData;
            }
        }

        $buckets = [];
        $latest = $this->cryptKeys->getLatestVersion();
        foreach ($scopes as $scopeData) {
            foreach ($paths as $path) {
                $value = $scopeData;
                foreach (explode('/', $path) as $segment) {
                    $value = is_array($value) ? ($value[$segment] ?? null) : null;
                }
                if (!is_string($value) || $value === '') {
                    continue;
                }
                [$keyState, $cipher] = $this->classifier->classify($value, $latest);
                $buckets[$keyState . '/' . $cipher] ??= ['key_state' => $keyState, 'cipher' => $cipher, 'total' => 0];
                $buckets[$keyState . '/' . $cipher]['total']++;
            }
        }
        ksort($buckets);

        return array_values($buckets);
    }
}

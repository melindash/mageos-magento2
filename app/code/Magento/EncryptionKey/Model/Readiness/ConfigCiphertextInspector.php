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
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;

/**
 * Reports the ciphers and key versions of encrypted system configuration, in the database and in env.php.
 */
class ConfigCiphertextInspector implements InspectorInterface
{
    private const TABLE = 'core_config_data';
    private const RE_ENCRYPTOR = 'core_config_data';
    private const AREA_FIELDS = 'Ciphertext core_config_data.value (encrypted fields)';

    /**
     * Shape of versioned ciphertext, long enough that times and ratios such as 10:30:00 do not match.
     */
    private const CIPHERTEXT_SHAPE = '^[0-9]+:[0-3]:([^:]{0,64}:)?[A-Za-z0-9+/]{16,}={0,2}$';

    /**
     * @param ResourceConnection $resource
     * @param DeploymentConfig $deploymentConfig
     * @param Structure $structure
     * @param CiphertextClassifier $classifier
     * @param CryptKeys $cryptKeys
     * @param ReEncryptorList $reEncryptorList
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly Structure $structure,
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
                CheckStatus::Info,
                'Table not found; not scanned.'
            );
        } else {
            // The config re-encryptor only matches values in key:cipher:data form.
            $advice = isset($this->reEncryptorList->getReEncryptors()[self::RE_ENCRYPTOR])
                ? 'Run bin/magento encryption:data:re-encrypt. It rewrites only values in key:cipher:data form; '
                    . 'save any other value again in the admin or with bin/magento config:set.'
                : 'No re-encryptor is registered for this table.';
            // Every install has encrypted fields, so an empty list means the lookup failed.
            $results[] = $paths === []
                ? new CheckResult(
                    self::AREA_FIELDS,
                    CheckStatus::Warn,
                    'Could not list the encrypted configuration fields; result unknown.'
                )
                : $this->classifier->summarise(
                    self::AREA_FIELDS,
                    $this->fetchBuckets($connection, $table, $paths, true),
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
     * The injected structure is the adminhtml one; the default only loads system.xml inside that area.
     *
     * @return string[]
     */
    private function getEncryptedPaths(): array
    {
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

    /**
     * Count database values per key-state and cipher bucket.
     *
     * @param AdapterInterface $connection
     * @param string $table
     * @param string[] $paths
     * @param bool $encryptedFields True for the given paths, false for every other path holding ciphertext
     * @return int[] "key state/cipher" => total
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
                [
                    'bucket' => new \Zend_Db_Expr(
                        $this->classifier->getSqlBucket($connection, 'value', $this->cryptKeys->getLatestVersion())
                    ),
                    'total' => new \Zend_Db_Expr('COUNT(*)'),
                ]
            )
            ->where('value IS NOT NULL')
            ->where("value <> ''")
            ->group('bucket')
            ->order('bucket');
        if ($encryptedFields) {
            $select->where('path IN (?)', $paths);
        } else {
            $select->where('value REGEXP ?', self::CIPHERTEXT_SHAPE);
            if ($paths !== []) {
                $select->where('path NOT IN (?)', $paths);
            }
        }

        return array_map('intval', $connection->fetchPairs($select));
    }

    /**
     * Classify encrypted fields that config:set --lock-env or config:sensitive:set wrote to env.php.
     *
     * @param string[] $paths
     * @return int[] "key state/cipher" => total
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
                $bucket = $this->classifier->classify($value, $latest);
                $buckets[$bucket] = ($buckets[$bucket] ?? 0) + 1;
            }
        }
        ksort($buckets);

        return $buckets;
    }
}

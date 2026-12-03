<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Config\ConfigOptionsListConstants;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\Encryption\Encryptor;

/**
 * Reports key, JWT and stored-data crypto state for an installed store.
 */
class StoredDataInspector
{
    private const CIPHER_LABELS = [
        Encryptor::CIPHER_BLOWFISH => 'Blowfish',
        Encryptor::CIPHER_RIJNDAEL_128 => 'Rijndael-128',
        Encryptor::CIPHER_RIJNDAEL_256 => 'Rijndael-256',
        Encryptor::CIPHER_AEAD_CHACHA20POLY1305 => 'ChaCha20-Poly1305',
    ];

    private const HASH_LABELS = [
        Encryptor::HASH_VERSION_MD5 => 'MD5',
        Encryptor::HASH_VERSION_SHA256 => 'SHA-256',
        Encryptor::HASH_VERSION_ARGON2ID13 => 'Argon2id',
        Encryptor::HASH_VERSION_ARGON2ID13_AGNOSTIC => 'Argon2id',
    ];

    /**
     * table => [column, has a re-encryptor, extra WHERE clause]
     *
     * core_config_data mixes plain and encrypted values, so only versioned ciphertext is counted there.
     */
    private const ENCRYPTED_COLUMNS = [
        'core_config_data' => ['value', true, null],
        'sales_order_payment' => ['cc_number_enc', true, null],
        'oauth_consumer' => ['secret', false, null],
        'oauth_token' => ['secret', false, "type = 'access'"],
        'paypal_cert' => ['content', false, null],
    ];

    private const VERSIONED_CIPHERTEXT = '^[0-9]+:[0-9]+:([^:]*:)?[A-Za-z0-9+/=]+$';

    private const PASSWORD_COLUMNS = [
        'admin_user' => 'password',
        'customer_entity' => 'password_hash',
    ];

    /**
     * @param ResourceConnection $resource
     * @param DeploymentConfig $deploymentConfig
     * @param ScopeConfigInterface $scopeConfig
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    /**
     * @param bool $scanData Scan database tables; reads every row of the password tables
     * @return Check[]
     */
    public function inspect(bool $scanData = true): array
    {
        $checks = [$this->inspectKeys(), ...$this->inspectJwt()];
        if (!$scanData) {
            return $checks;
        }
        $connection = $this->resource->getConnection();
        foreach (self::ENCRYPTED_COLUMNS as $table => [$column, $hasReEncryptor, $where]) {
            $tableName = $this->resource->getTableName($table);
            if ($connection->isTableExists($tableName)) {
                $checks[] = $this->inspectCiphertext($connection, $tableName, $column, $hasReEncryptor, $where);
            }
        }
        foreach (self::PASSWORD_COLUMNS as $table => $column) {
            $tableName = $this->resource->getTableName($table);
            if ($connection->isTableExists($tableName)) {
                $checks[] = $this->inspectPasswordHashes($connection, $tableName, $column);
            }
        }

        return $checks;
    }

    /**
     * @return Check
     */
    private function inspectKeys(): Check
    {
        $keys = preg_split(
            '/\s+/s',
            trim((string)$this->deploymentConfig->get(ConfigOptionsListConstants::CONFIG_PATH_CRYPT_KEY))
        );
        $count = count(array_filter((array)$keys, 'strlen'));
        if ($count === 0) {
            return new Check('Encryption keys (env.php)', Check::STATUS_WARN, 'No crypt/key configured.');
        }

        return new Check(
            'Encryption keys (env.php)',
            Check::STATUS_INFO,
            sprintf('%d key(s); new values are written with key version %d.', $count, $count - 1)
        );
    }

    /**
     * @return Check[]
     */
    private function inspectJwt(): array
    {
        $checks = [];
        $alg = (string)$this->scopeConfig->getValue('webapi/jwtauth/jwt_alg');
        if ($alg === '') {
            $checks[] = new Check('JWT signing (webapi/jwtauth/jwt_alg)', Check::STATUS_INFO, 'Not configured.');
        } elseif (str_starts_with(strtoupper($alg), 'HS')) {
            $checks[] = new Check(
                'JWT signing (webapi/jwtauth/jwt_alg)',
                Check::STATUS_PASS,
                $alg . ' is an HMAC and uses no public-key crypto.'
            );
        } else {
            $checks[] = new Check(
                'JWT signing (webapi/jwtauth/jwt_alg)',
                Check::STATUS_WARN,
                $alg . ' is a public-key signature a quantum computer could forge. HS256 is quantum-safe.'
            );
        }

        $jwe = (string)$this->scopeConfig->getValue('webapi/jwtauth/jwe_alg');
        if ($jwe !== '' && preg_match('/^A(128|192)/i', $jwe)) {
            $checks[] = new Check(
                'JWE encryption (webapi/jwtauth/jwe_alg)',
                Check::STATUS_INFO,
                $jwe . ' is acceptable; a 256-bit variant gives a wider post-quantum margin.'
            );
        }

        return $checks;
    }

    /**
     * @param AdapterInterface $connection
     * @param string $tableName
     * @param string $column
     * @param bool $hasReEncryptor
     * @param string|null $where
     * @return Check
     */
    private function inspectCiphertext(
        AdapterInterface $connection,
        string $tableName,
        string $column,
        bool $hasReEncryptor,
        ?string $where
    ): Check {
        $area = sprintf('Ciphertext %s.%s', $tableName, $column);
        $col = $connection->quoteIdentifier($column);
        $colons = "(LENGTH($col) - LENGTH(REPLACE($col, ':', '')))";
        // Mirrors the part-count branches in Encryptor::decrypt().
        $cipher = "CASE $colons"
            . " WHEN 3 THEN '" . Encryptor::CIPHER_RIJNDAEL_256 . "'"
            . " WHEN 2 THEN SUBSTRING_INDEX(SUBSTRING_INDEX($col, ':', 2), ':', -1)"
            . " WHEN 1 THEN SUBSTRING_INDEX($col, ':', 1)"
            . " WHEN 0 THEN '" . Encryptor::CIPHER_BLOWFISH . "'"
            . " ELSE 'unknown' END";

        $select = $connection->select()
            ->from($tableName, ['cipher' => new \Zend_Db_Expr($cipher), 'total' => new \Zend_Db_Expr('COUNT(*)')])
            ->where("$col IS NOT NULL")
            ->where("$col <> ''")
            ->group('cipher');
        if ($tableName === $this->resource->getTableName('core_config_data')) {
            $select->where("$col REGEXP ?", self::VERSIONED_CIPHERTEXT);
        }
        if ($where !== null) {
            $select->where($where);
        }
        $counts = $connection->fetchPairs($select);

        if ($counts === []) {
            return new Check($area, Check::STATUS_INFO, 'No encrypted values.');
        }
        $legacy = [];
        foreach ($counts as $version => $total) {
            if ((string)$version !== (string)Encryptor::CIPHER_LATEST) {
                $label = is_numeric($version) ? (self::CIPHER_LABELS[(int)$version] ?? null) : null;
                $legacy[] = sprintf('%d %s', $total, $label ?? 'unknown format');
            }
        }
        if ($legacy === []) {
            return new Check(
                $area,
                Check::STATUS_PASS,
                sprintf('%d value(s), all ChaCha20-Poly1305.', array_sum($counts))
            );
        }

        return new Check(
            $area,
            Check::STATUS_WARN,
            sprintf('Legacy ciphertext: %s. ', implode(', ', $legacy))
            . ($hasReEncryptor
                ? 'Run bin/magento encryption:data:re-encrypt.'
                : 'No re-encryptor exists for this table yet.')
        );
    }

    /**
     * @param AdapterInterface $connection
     * @param string $tableName
     * @param string $column
     * @return Check
     */
    private function inspectPasswordHashes(AdapterInterface $connection, string $tableName, string $column): Check
    {
        $area = sprintf('Password hashes %s.%s', $tableName, $column);
        $col = $connection->quoteIdentifier($column);
        $colons = "(LENGTH($col) - LENGTH(REPLACE($col, ':', '')))";
        // Upgraded hashes keep their version history; the last entry is the outermost algorithm.
        $version = "CASE WHEN $colons >= 2"
            . " THEN SUBSTRING_INDEX(SUBSTRING_INDEX($col, ':', -1), '_', 1)"
            . " ELSE 'unversioned' END";

        $select = $connection->select()
            ->from($tableName, ['version' => new \Zend_Db_Expr($version), 'total' => new \Zend_Db_Expr('COUNT(*)')])
            ->where("$col IS NOT NULL")
            ->where("$col <> ''")
            ->group('version');
        $counts = $connection->fetchPairs($select);

        if ($counts === []) {
            return new Check($area, Check::STATUS_INFO, 'No password hashes.');
        }
        $legacy = [];
        foreach ($counts as $hashVersion => $total) {
            $label = is_numeric($hashVersion) ? (self::HASH_LABELS[(int)$hashVersion] ?? 'unknown') : 'unversioned';
            if ($label !== 'Argon2id') {
                $legacy[] = sprintf('%d %s', $total, $label);
            }
        }
        if ($legacy === []) {
            return new Check(
                $area,
                Check::STATUS_PASS,
                sprintf('%d hash(es), all Argon2id.', array_sum($counts))
            );
        }

        return new Check(
            $area,
            Check::STATUS_WARN,
            sprintf('Legacy hashes: %s. They upgrade on next login', implode(', ', $legacy))
            . ($column === 'password_hash' ? '; bin/magento customer:hash:upgrade upgrades them now.' : '.')
        );
    }
}

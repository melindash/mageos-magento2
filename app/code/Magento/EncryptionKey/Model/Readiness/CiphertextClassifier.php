<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\Encryption\Encryptor;

/**
 * Sorts stored ciphertext into key-version and cipher buckets the way Encryptor::decrypt() reads it.
 */
class CiphertextClassifier
{
    public const KEY_CURRENT = 'current';
    public const KEY_OLD = 'old';
    public const KEY_MISSING = 'missing';
    public const KEY_OTHER = 'other';

    public const CIPHER_UNVERSIONED = 'unversioned';
    public const CIPHER_OTHER = 'other';

    private const CIPHER_LABELS = [
        Encryptor::CIPHER_BLOWFISH => 'Blowfish',
        Encryptor::CIPHER_RIJNDAEL_128 => 'Rijndael-128',
        Encryptor::CIPHER_RIJNDAEL_256 => 'Rijndael-256',
        Encryptor::CIPHER_AEAD_CHACHA20POLY1305 => 'ChaCha20-Poly1305',
        self::CIPHER_UNVERSIONED => 'unversioned (Blowfish or plaintext)',
        self::CIPHER_OTHER => 'unrecognised cipher marker',
    ];

    private const KEY_LABELS = [
        self::KEY_OLD => 'under an older key version',
        self::KEY_MISSING => 'naming a key version that is not in env.php (cannot be decrypted)',
        self::KEY_OTHER => 'with an unrecognised key marker',
    ];

    /**
     * Build the SQL expressions that bucket a column.
     *
     * Every bucket name is a literal from a fixed list, so no stored data reaches PHP and the group
     * count stays bounded on malformed rows.
     *
     * @param AdapterInterface $connection
     * @param string $column
     * @param int $latestKeyVersion
     * @return \Zend_Db_Expr[] 'key_state' and 'cipher'
     */
    public function getSqlColumns(AdapterInterface $connection, string $column, int $latestKeyVersion): array
    {
        $col = $connection->quoteIdentifier($column);
        $colons = "(LENGTH($col) - LENGTH(REPLACE($col, ':', '')))";
        $marker = "SUBSTRING_INDEX(SUBSTRING_INDEX($col, ':', LEAST($colons, 2)), ':', -1)";
        $keyMarker = "SUBSTRING_INDEX($col, ':', 1)";
        $key = "CAST($keyMarker AS UNSIGNED)";

        // decrypt() splits into at most four parts and treats four as Rijndael-256 with an IV.
        $cipher = "CASE WHEN $colons >= 3 THEN '" . Encryptor::CIPHER_RIJNDAEL_256 . "'"
            . " WHEN $colons = 0 THEN '" . self::CIPHER_UNVERSIONED . "'"
            . " WHEN $marker IN ('0', '1', '2', '3') THEN $marker"
            . " ELSE '" . self::CIPHER_OTHER . "' END";

        if ($latestKeyVersion < 0) {
            $keyState = "'" . self::KEY_MISSING . "'";
        } else {
            $keyState = "CASE WHEN $colons < 2 THEN '" . $this->keyState(0, $latestKeyVersion) . "'"
                . " WHEN $keyMarker NOT REGEXP '^[0-9]{1,9}$' THEN '" . self::KEY_OTHER . "'"
                . " WHEN $key = $latestKeyVersion THEN '" . self::KEY_CURRENT . "'"
                . " WHEN $key < $latestKeyVersion THEN '" . self::KEY_OLD . "'"
                . " ELSE '" . self::KEY_MISSING . "' END";
        }

        return ['key_state' => new \Zend_Db_Expr($keyState), 'cipher' => new \Zend_Db_Expr($cipher)];
    }

    /**
     * Bucket one value in PHP, with the same rules as the SQL expressions.
     *
     * @param string $value
     * @param int $latestKeyVersion
     * @return string[] key state, cipher
     */
    public function classify(string $value, int $latestKeyVersion): array
    {
        $parts = explode(':', $value, 4);
        $count = count($parts);

        if ($count === 1) {
            $cipher = self::CIPHER_UNVERSIONED;
        } elseif ($count === 4) {
            $cipher = (string)Encryptor::CIPHER_RIJNDAEL_256;
        } else {
            $marker = $parts[$count - 2];
            $cipher = in_array($marker, ['0', '1', '2', '3'], true) ? $marker : self::CIPHER_OTHER;
        }

        if ($latestKeyVersion < 0) {
            return [self::KEY_MISSING, $cipher];
        }
        if ($count < 3) {
            return [$this->keyState(0, $latestKeyVersion), $cipher];
        }
        if (!preg_match('/^[0-9]{1,9}$/D', $parts[0])) {
            return [self::KEY_OTHER, $cipher];
        }

        return [$this->keyState((int)$parts[0], $latestKeyVersion), $cipher];
    }

    /**
     * Turn bucket counts into one result row.
     *
     * @param string $area
     * @param array $rows Rows with 'key_state', 'cipher' and 'total'
     * @param string $advice Appended when anything needs attention
     * @return CheckResult
     */
    public function summarise(string $area, array $rows, string $advice): CheckResult
    {
        $total = 0;
        $ciphers = [];
        $keys = [];
        foreach ($rows as $row) {
            $count = (int)$row['total'];
            $total += $count;
            if ((string)$row['cipher'] !== (string)Encryptor::CIPHER_LATEST) {
                $ciphers[(string)$row['cipher']] = ($ciphers[(string)$row['cipher']] ?? 0) + $count;
            }
            if ($row['key_state'] !== self::KEY_CURRENT) {
                $keys[(string)$row['key_state']] = ($keys[(string)$row['key_state']] ?? 0) + $count;
            }
        }
        if ($total === 0) {
            return new CheckResult($area, CheckResult::STATUS_INFO, 'No values.');
        }
        if ($ciphers === [] && $keys === []) {
            return new CheckResult(
                $area,
                CheckResult::STATUS_PASS,
                sprintf(
                    '%d value(s), all %s under the newest key.',
                    $total,
                    self::CIPHER_LABELS[Encryptor::CIPHER_LATEST]
                )
            );
        }

        $findings = [];
        foreach (self::CIPHER_LABELS as $cipher => $label) {
            if (isset($ciphers[(string)$cipher])) {
                $findings[] = sprintf('%d %s', $ciphers[(string)$cipher], $label);
            }
        }
        foreach (self::KEY_LABELS as $state => $label) {
            if (isset($keys[$state])) {
                $findings[] = sprintf('%d %s', $keys[$state], $label);
            }
        }

        return new CheckResult(
            $area,
            CheckResult::STATUS_WARN,
            sprintf('%d value(s): %s. %s', $total, implode('; ', $findings), $advice)
        );
    }

    /**
     * Compare a key version with the newest one.
     *
     * @param int $keyVersion
     * @param int $latestKeyVersion
     * @return string
     */
    private function keyState(int $keyVersion, int $latestKeyVersion): string
    {
        if ($keyVersion === $latestKeyVersion) {
            return self::KEY_CURRENT;
        }

        return $keyVersion < $latestKeyVersion ? self::KEY_OLD : self::KEY_MISSING;
    }
}

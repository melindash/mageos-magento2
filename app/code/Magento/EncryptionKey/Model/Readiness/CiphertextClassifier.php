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

    // The current cipher first: the SQL tests them in this order and nearly every row is current.
    private const CIPHER_MARKERS = ['3', '0', '1', '2'];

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
     * Build the SQL expression that buckets a column as "key state/cipher".
     *
     * @param AdapterInterface $connection
     * @param string $column
     * @param int $latestKeyVersion
     * @return string
     */
    public function getSqlBucket(AdapterInterface $connection, string $column, int $latestKeyVersion): string
    {
        $col = $connection->quoteIdentifier($column);
        $colons = "(LENGTH($col) - LENGTH(REPLACE($col, ':', '')))";
        $marker = "SUBSTRING_INDEX(SUBSTRING_INDEX($col, ':', LEAST($colons, 2)), ':', -1)";
        $keyMarker = "SUBSTRING_INDEX($col, ':', 1)";
        $key = "CAST($keyMarker AS UNSIGNED)";

        // decrypt() splits into at most four parts and treats four as Rijndael-256 with an IV.
        $cipher = "CASE WHEN $colons >= 3 THEN '" . Encryptor::CIPHER_RIJNDAEL_256 . "'"
            . " WHEN $colons = 0 THEN '" . self::CIPHER_UNVERSIONED . "'";
        foreach (self::CIPHER_MARKERS as $known) {
            // A binary comparison, because the column collation can ignore trailing spaces and case.
            $cipher .= " WHEN CAST($marker AS BINARY) = '$known' THEN '$known'";
        }
        $cipher .= " ELSE '" . self::CIPHER_OTHER . "' END";

        if ($latestKeyVersion < 0) {
            $keyState = "'" . self::KEY_MISSING . "'";
        } else {
            $keyState = "CASE WHEN $colons < 2 THEN '" . $this->keyState(0, $latestKeyVersion) . "'"
                // Not '^[0-9]{1,9}$': in SQL the $ also matches before a trailing newline.
                . " WHEN LENGTH($keyMarker) NOT BETWEEN 1 AND 9 OR $keyMarker REGEXP '[^0-9]'"
                . " THEN '" . self::KEY_OTHER . "'"
                . " WHEN $key = $latestKeyVersion THEN '" . self::KEY_CURRENT . "'"
                . " WHEN $key < $latestKeyVersion THEN '" . self::KEY_OLD . "'"
                . " ELSE '" . self::KEY_MISSING . "' END";
        }

        return "CONCAT($keyState, '/', $cipher)";
    }

    /**
     * Bucket one value in PHP, with the same rules as the SQL expression.
     *
     * @param string $value
     * @param int $latestKeyVersion
     * @return string "key state/cipher"
     */
    public function classify(string $value, int $latestKeyVersion): string
    {
        $parts = explode(':', $value, 4);
        $count = count($parts);

        if ($count === 1) {
            $cipher = self::CIPHER_UNVERSIONED;
        } elseif ($count === 4) {
            $cipher = (string)Encryptor::CIPHER_RIJNDAEL_256;
        } else {
            $marker = $parts[$count - 2];
            $cipher = in_array($marker, self::CIPHER_MARKERS, true) ? $marker : self::CIPHER_OTHER;
        }

        if ($latestKeyVersion < 0) {
            $keyState = self::KEY_MISSING;
        } elseif ($count < 3) {
            $keyState = $this->keyState(0, $latestKeyVersion);
        } elseif (!preg_match('/^[0-9]{1,9}$/D', $parts[0])) {
            $keyState = self::KEY_OTHER;
        } else {
            $keyState = $this->keyState((int)$parts[0], $latestKeyVersion);
        }

        return $keyState . '/' . $cipher;
    }

    /**
     * Turn bucket counts into one result row.
     *
     * @param string $area
     * @param int[] $counts "key state/cipher" => total
     * @param string $advice Appended when anything needs attention
     * @return CheckResult
     */
    public function summarise(string $area, array $counts, string $advice): CheckResult
    {
        $total = 0;
        $ciphers = [];
        $keys = [];
        foreach ($counts as $bucket => $count) {
            [$keyState, $cipher] = explode('/', (string)$bucket, 2) + [1 => ''];
            $total += (int)$count;
            if ($cipher !== (string)Encryptor::CIPHER_LATEST) {
                // A name outside the fixed lists must still show up in the findings.
                $cipher = isset(self::CIPHER_LABELS[$cipher]) ? $cipher : self::CIPHER_OTHER;
                $ciphers[$cipher] = ($ciphers[$cipher] ?? 0) + (int)$count;
            }
            if ($keyState !== self::KEY_CURRENT) {
                $keyState = isset(self::KEY_LABELS[$keyState]) ? $keyState : self::KEY_OTHER;
                $keys[$keyState] = ($keys[$keyState] ?? 0) + (int)$count;
            }
        }
        if ($total === 0) {
            return new CheckResult($area, CheckStatus::Info, 'No values.');
        }
        if ($ciphers === [] && $keys === []) {
            return new CheckResult(
                $area,
                CheckStatus::Pass,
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
        $detail = sprintf('%d value(s): %s. ', $total, implode('; ', $findings));
        if (isset($keys[self::KEY_MISSING])) {
            // decrypt() returns '' for a missing key and the re-encryptors write encrypt('') back.
            $detail .= 'Restore the missing key version in env.php before any re-encryption: '
                . 'bin/magento encryption:data:re-encrypt replaces a value it cannot decrypt with an empty one. ';
        }

        return new CheckResult($area, CheckStatus::Warn, $detail . $advice);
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

<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Test\Unit\Model\Readiness;

use Magento\EncryptionKey\Model\Readiness\CheckStatus;
use Magento\EncryptionKey\Model\Readiness\PasswordHashColumnScan;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class PasswordHashColumnScanTest extends TestCase
{
    private const UNVERSIONED_NOTE = ' Bare hashes are never upgraded, and they stop validating when'
        . ' bin/magento encryption:key:change adds a key; only setting a new password replaces them.';

    /**
     * @param int[] $counts
     * @param string $note
     * @param CheckStatus $status
     * @param string $detail
     * @return void
     */
    #[DataProvider('countProvider')]
    public function testSummarise(array $counts, string $note, CheckStatus $status, string $detail): void
    {
        $result = (new PasswordHashColumnScan('password_hash', $note))->summarise('customer_entity', $counts);

        $this->assertSame('Password hashes customer_entity.password_hash', $result->getArea());
        $this->assertSame($status, $result->getStatus());
        $this->assertSame($detail, $result->getDetail());
    }

    /**
     * @return array
     */
    public static function countProvider(): array
    {
        $pass = CheckStatus::Pass;
        $info = CheckStatus::Info;
        $warn = CheckStatus::Warn;
        $weak = '1 Argon2id with cost parameters below the defaults (not replaced at login)';

        return [
            'empty' => [[], 'Note.', $info, 'No password hashes.'],
            'all current' => [['current' => '9'], 'Note.', $pass, '9 hash(es), all Argon2id.'],
            'chained only' => [
                ['current' => 1, 'chained' => 2],
                'Note.',
                $info,
                '3 hash(es): 2 legacy hash wrapped in Argon2id. Note.',
            ],
            'older argon2id' => [['argon2id_old' => 1], '', $info, '1 hash(es): 1 Argon2id in an older format.'],
            'weak then not weak' => [
                ['md5' => 1, 'chained' => 1],
                'Note.',
                $warn,
                '2 hash(es): 1 MD5; 1 legacy hash wrapped in Argon2id. Note.',
            ],
            'no note' => [['sha256' => 1], '', $warn, '1 hash(es): 1 SHA-256.'],
            'low cost argon2id' => [['current' => 1, 'argon2id_weak' => 1], '', $warn, '2 hash(es): ' . $weak . '.'],
            'unversioned' => [
                ['unversioned' => 2, 'other' => 1],
                'Note.',
                $warn,
                '3 hash(es): 1 unrecognised version; 2 a bare hash without salt or version. Note.'
                . self::UNVERSIONED_NOTE,
            ],
            'hash and salt only' => [
                ['current' => 1, 'unverifiable' => 2],
                '',
                $warn,
                '3 hash(es): 2 in hash:salt form without a version (core cannot validate these).',
            ],
            'rejected argon2id parameters' => [
                ['argon2id_invalid' => 1],
                '',
                $warn,
                '1 hash(es): 1 Argon2id with parameters libsodium rejects (core checks these as a plain HMAC).',
            ],
            'bucket this check does not know' => [
                ['current' => 1, 'surprise' => 2],
                '',
                $warn,
                '3 hash(es): 2 in a bucket this check does not know.',
            ],
        ];
    }
}

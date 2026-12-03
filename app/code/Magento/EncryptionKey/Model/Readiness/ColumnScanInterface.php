<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

use Magento\Framework\DB\Adapter\AdapterInterface;

/**
 * One column of a table scan: how to bucket its values in SQL and how to report the counts.
 */
interface ColumnScanInterface
{
    /**
     * Bucket for rows this column does not report on, such as empty values.
     */
    public const BUCKET_NONE = 'none';

    /**
     * Get the name of the result row for this column.
     *
     * @param string $tableName
     * @return string
     */
    public function getArea(string $tableName): string;

    /**
     * Get the SQL expression that names the bucket of a row.
     *
     * It must return names from a fixed list, never stored data, so the group count stays bounded.
     *
     * @param AdapterInterface $connection
     * @return string
     */
    public function getBucketExpression(AdapterInterface $connection): string;

    /**
     * Turn bucket counts into one result row.
     *
     * @param string $tableName
     * @param int[] $counts bucket => total, without the BUCKET_NONE rows
     * @return CheckResult
     */
    public function summarise(string $tableName, array $counts): CheckResult;
}

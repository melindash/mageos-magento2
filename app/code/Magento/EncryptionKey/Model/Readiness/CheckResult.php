<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * Result of one crypto readiness check.
 */
class CheckResult
{
    public const STATUS_PASS = 'pass';
    public const STATUS_INFO = 'info';
    public const STATUS_WARN = 'warn';

    /**
     * @param string $area
     * @param string $status
     * @param string $detail
     */
    public function __construct(
        private readonly string $area,
        private readonly string $status,
        private readonly string $detail
    ) {
    }

    /**
     * Get what was checked.
     *
     * @return string
     */
    public function getArea(): string
    {
        return $this->area;
    }

    /**
     * Get the verdict, one of the STATUS_ constants.
     *
     * @return string
     */
    public function getStatus(): string
    {
        return $this->status;
    }

    /**
     * Get the finding and what to do about it.
     *
     * @return string
     */
    public function getDetail(): string
    {
        return $this->detail;
    }

    /**
     * Convert to an array for JSON output.
     *
     * @return string[] 'area', 'status' and 'detail'
     */
    public function toArray(): array
    {
        return [
            'area' => $this->area,
            'status' => $this->status,
            'detail' => $this->detail,
        ];
    }
}

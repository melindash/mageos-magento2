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
    /**
     * @param string $area
     * @param CheckStatus $status
     * @param string $detail
     */
    public function __construct(
        private readonly string $area,
        private readonly CheckStatus $status,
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
     * Get the verdict.
     *
     * @return CheckStatus
     */
    public function getStatus(): CheckStatus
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
            'status' => $this->status->value,
            'detail' => $this->detail,
        ];
    }
}

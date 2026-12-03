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
class Check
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
     * @return string
     */
    public function getArea(): string
    {
        return $this->area;
    }

    /**
     * @return string
     */
    public function getStatus(): string
    {
        return $this->status;
    }

    /**
     * @return string
     */
    public function getDetail(): string
    {
        return $this->detail;
    }

    /**
     * @return array{area: string, status: string, detail: string}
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

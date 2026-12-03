<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * One read-only crypto readiness check.
 */
interface InspectorInterface
{
    /**
     * Run the check.
     *
     * @return CheckResult[]
     */
    public function inspect(): array;
}

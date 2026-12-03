<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * Fixed informational row, used to state what the report does not cover.
 */
class NoteInspector implements InspectorInterface
{
    /**
     * @param string $area
     * @param string $detail
     */
    public function __construct(
        private readonly string $area,
        private readonly string $detail
    ) {
    }

    /**
     * @inheritDoc
     */
    public function inspect(): array
    {
        return [new CheckResult($this->area, CheckResult::STATUS_INFO, $this->detail)];
    }
}

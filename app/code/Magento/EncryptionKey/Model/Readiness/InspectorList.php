<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * Readiness inspectors contributed through di.xml.
 */
class InspectorList
{
    /**
     * @param InspectorInterface[] $inspectors Checks that read configuration and the runtime only
     * @param InspectorInterface[] $dataInspectors Checks that scan database tables
     */
    public function __construct(
        private readonly array $inspectors = [],
        private readonly array $dataInspectors = []
    ) {
    }

    /**
     * Get the checks that read configuration and the runtime only.
     *
     * @return InspectorInterface[] keyed by di.xml item name
     */
    public function getInspectors(): array
    {
        return $this->withoutRemoved($this->inspectors);
    }

    /**
     * Get the checks that scan database tables.
     *
     * @return InspectorInterface[] keyed by di.xml item name
     */
    public function getDataInspectors(): array
    {
        return $this->withoutRemoved($this->dataInspectors);
    }

    /**
     * Drop the items another module removed.
     *
     * A di.xml item set to xsi:type="null" stays in the array as null.
     *
     * @param array $inspectors
     * @return InspectorInterface[]
     */
    private function withoutRemoved(array $inspectors): array
    {
        return array_filter($inspectors, fn ($inspector): bool => $inspector !== null);
    }
}

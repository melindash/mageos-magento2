<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Plugin;

use Magento\AdminNotification\Model\Feed;

/**
 * Around plugin on Feed::checkUpdate() that records what it was given as $proceed.
 */
class InnerFeedPluginStub
{
    /**
     * @var string[]
     */
    public array $proceedTypes = [];

    /**
     * Record the $proceed type and stop the chain, so no feed is fetched
     *
     * $proceed is untyped on purpose: the test must see a null, not a TypeError.
     *
     * @param Feed $subject
     * @param mixed $proceed
     * @return Feed
     */
    public function aroundCheckUpdate(Feed $subject, $proceed): Feed
    {
        $this->proceedTypes[] = get_debug_type($proceed);
        return $subject;
    }
}

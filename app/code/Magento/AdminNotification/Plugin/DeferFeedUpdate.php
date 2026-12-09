<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Plugin;

use Magento\AdminNotification\Model\Feed;
use Magento\AdminNotification\Model\Feed\DeferredUpdate;
use Magento\Backend\App\ConfigInterface;
use Magento\Framework\Lock\LockManagerInterface;

/**
 * Moves a due admin notification feed fetch to after the response is sent.
 */
class DeferFeedUpdate
{
    public const string XML_DEFER_UPDATE_PATH = 'system/adminnotification/defer_update';

    private const string LOCK_PREFIX = 'adminnotification_feed_';

    /**
     * @param ConfigInterface $backendConfig
     * @param DeferredUpdate $deferredUpdate
     * @param LockManagerInterface $lockManager
     */
    public function __construct(
        private readonly ConfigInterface $backendConfig,
        private readonly DeferredUpdate $deferredUpdate,
        private readonly LockManagerInterface $lockManager
    ) {
    }

    /**
     * Queue the feed check when it is due and can run after the response
     *
     * The queued call goes back through Feed::checkUpdate() rather than keeping $proceed: the interceptor clears
     * the plugin chain once this call returns, so a stored $proceed would hand any inner around plugin a null.
     * While the queue runs, this plugin passes straight through.
     *
     * A check that is not due runs inline: it only reads the last-check time, and queueing it would end every
     * admin response early for nothing.
     *
     * @param Feed $subject
     * @param callable $proceed
     * @return Feed
     */
    public function aroundCheckUpdate(Feed $subject, callable $proceed): Feed
    {
        if ($this->deferredUpdate->isRunning()
            || !$this->backendConfig->isSetFlag(self::XML_DEFER_UPDATE_PATH)
            || !$this->deferredUpdate->isAvailable()
            || !$this->isDue($subject)
        ) {
            return $proceed();
        }

        // Without the lock, every admin AJAX request sent before the fetch finishes would queue its own fetch,
        // because the session lock that used to hold them back is released before the fetch runs.
        $lockName = self::LOCK_PREFIX . hash('xxh3', $subject::class);
        if (!$this->lockManager->lock($lockName, 0)) {
            return $subject;
        }

        $this->deferredUpdate->add(function () use ($subject, $lockName): void {
            try {
                $subject->checkUpdate();
            } catch (\Throwable $e) {
                // The failure is no longer visible on the page, so retrying on every admin request would repeat
                // it unseen; wait one update period instead.
                $subject->setLastUpdate();
                throw $e;
            } finally {
                $this->lockManager->unlock($lockName);
            }
        });
        return $subject;
    }

    /**
     * Whether the feed would fetch now
     *
     * Must match the guard at the start of Feed::checkUpdate(). Calling the subject's own getters keeps
     * subclasses that change the period or the last-check storage working.
     *
     * @param Feed $feed
     * @return bool
     */
    private function isDue(Feed $feed): bool
    {
        return (int)$feed->getFrequency() + (int)$feed->getLastUpdate() <= time();
    }
}

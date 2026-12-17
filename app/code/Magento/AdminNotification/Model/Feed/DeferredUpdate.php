<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Model\Feed;

use Magento\AdminNotification\Model\Feed;
use Magento\Backend\App\ConfigInterface;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\Framework\ObjectManager\ResetAfterRequestInterface;
use Magento\Framework\Profiler;
use Psr\Log\LoggerInterface;

/**
 * Feed checks held until the admin response has been sent to the browser.
 */
class DeferredUpdate implements ResetAfterRequestInterface
{
    public const XML_DEFER_UPDATE_PATH = 'system/adminnotification/defer_update';

    private const LOCK_PREFIX = 'adminnotification_feed_';

    /**
     * @var Feed[]
     */
    private array $feeds = [];

    /**
     * @var bool
     */
    private bool $shutdownRegistered = false;

    /**
     * @param ConfigInterface $backendConfig
     * @param LockManagerInterface $lockManager
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly ConfigInterface $backendConfig,
        private readonly LockManagerInterface $lockManager,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Queue the feed check to run after the response, if it is due and the server can end the response early
     *
     * @param Feed $feed
     * @return bool False when the caller should check the feed now
     */
    public function defer(Feed $feed): bool
    {
        if (!$this->backendConfig->isSetFlag(self::XML_DEFER_UPDATE_PATH)
            || !$this->canEndResponseEarly()
            || !$this->isDue($feed)
        ) {
            return false;
        }

        $this->feeds[$this->lockName($feed)] = $feed;
        if (!$this->shutdownRegistered) {
            $this->shutdownRegistered = true;
            $this->registerShutdown();
        }
        return true;
    }

    /**
     * @inheritdoc
     */
    public function _resetState(): void
    {
        $this->feeds = [];
        $this->shutdownRegistered = false;
    }

    /**
     * End the response, then check the queued feeds
     *
     * Private because calling it mid-request would end the response early.
     *
     * @return void
     */
    private function run(): void
    {
        if (!$this->feeds) {
            return;
        }
        $feeds = $this->feeds;
        $this->feeds = [];

        $this->finishResponse();
        foreach ($feeds as $lockName => $feed) {
            $this->checkUnderLock($feed, $lockName);
        }
    }

    /**
     * Check one feed unless another request is already checking it
     *
     * The lock is taken here rather than when queueing, so a worker that dies before shutdown holds no lock.
     * Requests that queued the same feed and get the lock after the first check see it as not due and fetch nothing.
     *
     * @param Feed $feed
     * @param string $lockName
     * @return void
     */
    private function checkUnderLock(Feed $feed, string $lockName): void
    {
        try {
            $locked = $this->lockManager->lock($lockName, 0);
        } catch (\Throwable $e) {
            // An unreachable lock backend must not stop the feed; at worst two requests fetch it.
            $this->logger->warning('Admin notification feed lock failed: ' . $e->getMessage(), ['exception' => $e]);
            $locked = null;
        }
        if ($locked === false) {
            return;
        }

        try {
            $feed->checkUpdate();
        } catch (\Throwable $e) {
            $this->logger->error('Admin notification feed check failed: ' . $e->getMessage(), ['exception' => $e]);
            $this->postpone($feed);
        } finally {
            if ($locked) {
                $this->unlock($lockName);
            }
        }
    }

    /**
     * Release the lock without letting a failing backend skip the remaining queued feeds
     *
     * @param string $lockName
     * @return void
     */
    private function unlock(string $lockName): void
    {
        try {
            $this->lockManager->unlock($lockName);
        } catch (\Throwable $e) {
            $this->logger->warning('Admin notification feed unlock failed: ' . $e->getMessage(), ['exception' => $e]);
        }
    }

    /**
     * Wait one update period after a failed check
     *
     * The failure is no longer visible on the page, so retrying on every admin request would repeat it unseen.
     *
     * @param Feed $feed
     * @return void
     */
    private function postpone(Feed $feed): void
    {
        try {
            $feed->setLastUpdate();
        } catch (\Throwable $e) {
            $this->logger->error(
                'Admin notification feed last-check update failed: ' . $e->getMessage(),
                ['exception' => $e]
            );
        }
    }

    /**
     * Whether the feed would fetch now
     *
     * Must match the guard at the start of Feed::checkUpdate(). Calling the feed's own getters keeps subclasses
     * that change the period or the last-check storage working.
     *
     * @param Feed $feed
     * @return bool
     */
    private function isDue(Feed $feed): bool
    {
        return (int)$feed->getFrequency() + (int)$feed->getLastUpdate() <= time();
    }

    /**
     * Lock per feed class and URL, so virtual types of one class do not block each other
     *
     * @param Feed $feed
     * @return string
     */
    private function lockName(Feed $feed): string
    {
        return self::LOCK_PREFIX . hash('xxh3', $feed::class . '|' . $feed->getFeedUrl());
    }

    /**
     * Whether the response can be sent before shutdown functions run
     *
     * Only PHP-FPM runs shutdown functions once per request after fastcgi_finish_request(). Worker-mode servers
     * keep the process alive between requests, so shutdown would come much later. The profiler prints its report
     * when its driver is destroyed, after shutdown functions run, so ending the response first would drop it.
     *
     * @return bool
     */
    private function canEndResponseEarly(): bool
    {
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        return php_sapi_name() === 'fpm-fcgi' && !Profiler::isEnabled();
    }

    /**
     * Run the queue at shutdown
     *
     * No core event fires after Response::sendResponse(). The weak reference matches
     * SessionManager::registerShutdown(): a strong one would keep this object and every queued feed alive in
     * processes that rebuild the object manager.
     *
     * @return void
     */
    private function registerShutdown(): void
    {
        $deferredUpdate = \WeakReference::create($this);
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        register_shutdown_function(
            static function () use ($deferredUpdate): void {
                $deferredUpdate->get()?->run();
            }
        );
    }

    /**
     * Release the session lock and send the response before any network call
     *
     * The session manager normally closes the session in its own, earlier shutdown function; closing it here
     * covers a session started after that. The New Relic transaction is ended so the fetch stays out of the admin
     * request's duration, then a background transaction records the fetch itself. That transaction reports under
     * the newrelic.appname ini value, not a per-area name set at runtime, and is skipped when the ini value is empty
     * because starting a transaction needs an app name.
     *
     * @return void
     */
    private function finishResponse(): void
    {
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        if (session_status() === PHP_SESSION_ACTIVE) {
            // phpcs:ignore Magento2.Functions.DiscouragedFunction
            session_write_close();
        }
        $newRelic = extension_loaded('newrelic');
        if ($newRelic) {
            newrelic_end_transaction();
        }
        fastcgi_finish_request();
        $appName = $newRelic ? (string)ini_get('newrelic.appname') : '';
        if ($appName !== '') {
            newrelic_start_transaction($appName);
            newrelic_background_job(true);
            newrelic_name_transaction('AdminNotification/FeedCheck');
        }
    }
}

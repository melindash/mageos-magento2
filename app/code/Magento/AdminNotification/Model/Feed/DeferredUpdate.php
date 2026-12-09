<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Model\Feed;

use Magento\Framework\Profiler;
use Psr\Log\LoggerInterface;

/**
 * Feed updates held until the response has been sent to the browser.
 */
class DeferredUpdate
{
    /**
     * @var callable[]
     */
    private array $updates = [];

    /**
     * @var bool
     */
    private bool $shutdownRegistered = false;

    /**
     * @var bool
     */
    private bool $running = false;

    /**
     * @param LoggerInterface $logger
     */
    public function __construct(
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Whether updates can run after the response is sent
     *
     * The profiler prints its report when its driver is destroyed, after shutdown functions run, so ending the
     * response first would drop that report.
     *
     * @return bool
     */
    public function isAvailable(): bool
    {
        return $this->canEndResponseEarly() && !Profiler::isEnabled();
    }

    /**
     * Whether queued updates are running now
     *
     * @return bool
     */
    public function isRunning(): bool
    {
        return $this->running;
    }

    /**
     * Queue an update to run after the response is sent
     *
     * @param callable $update
     * @return void
     */
    public function add(callable $update): void
    {
        $this->updates[] = $update;
        if (!$this->shutdownRegistered) {
            $this->shutdownRegistered = true;
            $this->registerShutdown();
        }
    }

    /**
     * End the response, then run the queued updates
     *
     * @return void
     */
    public function run(): void
    {
        if (!$this->updates) {
            return;
        }
        $updates = $this->updates;
        $this->updates = [];

        $this->finishResponse();
        $this->running = true;
        try {
            foreach ($updates as $update) {
                try {
                    $update();
                } catch (\Throwable $e) {
                    // The page is already sent, so a failed update can only be logged.
                    $this->logger->error(
                        'Admin notification feed update failed: ' . $e->getMessage(),
                        ['exception' => $e]
                    );
                }
            }
        } finally {
            $this->running = false;
        }
    }

    /**
     * Whether the SAPI can send the response before the script ends
     *
     * Only PHP-FPM provides this.
     *
     * @return bool
     */
    protected function canEndResponseEarly(): bool
    {
        return function_exists('fastcgi_finish_request');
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
    protected function registerShutdown(): void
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
     * covers a session started after that. Ending the New Relic transaction keeps the feed fetch out of the
     * admin request's recorded duration.
     *
     * @return void
     */
    protected function finishResponse(): void
    {
        // phpcs:ignore Magento2.Functions.DiscouragedFunction
        if (session_status() === PHP_SESSION_ACTIVE) {
            // phpcs:ignore Magento2.Functions.DiscouragedFunction
            session_write_close();
        }
        if (function_exists('newrelic_end_transaction')) {
            newrelic_end_transaction();
        }
        if ($this->canEndResponseEarly()) {
            fastcgi_finish_request();
        }
    }
}

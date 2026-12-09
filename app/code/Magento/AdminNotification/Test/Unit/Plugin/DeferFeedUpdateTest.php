<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Test\Unit\Plugin;

use Magento\AdminNotification\Model\Feed;
use Magento\AdminNotification\Model\Feed\DeferredUpdate;
use Magento\AdminNotification\Plugin\DeferFeedUpdate;
use Magento\Backend\App\ConfigInterface;
use Magento\Framework\Lock\LockManagerInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;

class DeferFeedUpdateTest extends TestCase
{
    private const FLAG_PATH = 'system/adminnotification/defer_update';

    /**
     * @param bool $flag
     * @return ConfigInterface&Stub
     */
    private function config(bool $flag): ConfigInterface
    {
        $config = $this->createStub(ConfigInterface::class);
        $config->method('isSetFlag')
            ->willReturnCallback(fn (string $path) => $path === self::FLAG_PATH && $flag);
        return $config;
    }

    /**
     * @param int|string|false $lastUpdate
     * @return Feed&Stub
     */
    private function feedStub(int|string|false $lastUpdate): Feed
    {
        $feed = $this->createStub(Feed::class);
        $feed->method('getFrequency')->willReturn(3600);
        $feed->method('getLastUpdate')->willReturn($lastUpdate);
        return $feed;
    }

    /**
     * @param bool $available
     * @param bool $running
     * @return DeferredUpdate&MockObject
     */
    private function deferredUpdate(bool $available, bool $running = false): DeferredUpdate
    {
        $deferredUpdate = $this->createMock(DeferredUpdate::class);
        $deferredUpdate->method('isAvailable')->willReturn($available);
        $deferredUpdate->method('isRunning')->willReturn($running);
        return $deferredUpdate;
    }

    /**
     * @return array<string, array{bool, bool, bool, int|string|false}>
     */
    public static function inlineCases(): array
    {
        return [
            'flag off' => [false, true, false, false],
            'no FPM or profiler on' => [true, false, false, false],
            'not due' => [true, true, false, (string)time()],
            'queue is running' => [true, true, true, false],
        ];
    }

    #[DataProvider('inlineCases')]
    public function testRunsInline(bool $flag, bool $available, bool $running, int|string|false $lastUpdate): void
    {
        $deferredUpdate = $this->deferredUpdate($available, $running);
        $deferredUpdate->expects($this->never())->method('add');
        $lockManager = $this->createMock(LockManagerInterface::class);
        $lockManager->expects($this->never())->method('lock');
        $plugin = new DeferFeedUpdate($this->config($flag), $deferredUpdate, $lockManager);

        $calls = 0;
        $proceedResult = $this->createStub(Feed::class);
        $proceed = function () use (&$calls, $proceedResult) {
            $calls++;
            return $proceedResult;
        };

        $this->assertSame($proceedResult, $plugin->aroundCheckUpdate($this->feedStub($lastUpdate), $proceed));
        $this->assertSame(1, $calls);
    }

    /**
     * @return array<string, array{int|string|false}>
     */
    public static function dueCases(): array
    {
        return [
            'never checked' => [false],
            'stale' => [(string)(time() - 3601)],
            'exactly due' => [(string)(time() - 3600)],
        ];
    }

    #[DataProvider('dueCases')]
    public function testQueuesDueUpdateUnderLock(int|string|false $lastUpdate): void
    {
        $feed = $this->feedStub($lastUpdate);
        $lockManager = $this->createMock(LockManagerInterface::class);
        $lockManager->expects($this->once())
            ->method('lock')
            ->with('adminnotification_feed_' . hash('xxh3', $feed::class), 0)
            ->willReturn(true);
        $deferredUpdate = $this->deferredUpdate(true);
        $deferredUpdate->expects($this->once())->method('add')->with($this->isCallable());
        $plugin = new DeferFeedUpdate($this->config(true), $deferredUpdate, $lockManager);

        $calls = 0;
        $proceed = function () use (&$calls) {
            $calls++;
        };

        $this->assertSame($feed, $plugin->aroundCheckUpdate($feed, $proceed));
        $this->assertSame(0, $calls);
    }

    public function testSkipsWhenAnotherRequestHoldsTheLock(): void
    {
        $feed = $this->feedStub(false);
        $lockManager = $this->createStub(LockManagerInterface::class);
        $lockManager->method('lock')->willReturn(false);
        $deferredUpdate = $this->deferredUpdate(true);
        $deferredUpdate->expects($this->never())->method('add');
        $plugin = new DeferFeedUpdate($this->config(true), $deferredUpdate, $lockManager);

        $calls = 0;
        $proceed = function () use (&$calls) {
            $calls++;
        };

        $this->assertSame($feed, $plugin->aroundCheckUpdate($feed, $proceed));
        $this->assertSame(0, $calls);
    }

    public function testQueuedUpdateCallsCheckUpdateAgainAndReleasesLock(): void
    {
        $feed = $this->createMock(Feed::class);
        $feed->method('getFrequency')->willReturn(3600);
        $feed->method('getLastUpdate')->willReturn(false);
        $feed->expects($this->once())->method('checkUpdate')->willReturnSelf();
        $feed->expects($this->never())->method('setLastUpdate');

        $queued = $this->queueOneUpdate($feed, $lockManager);
        $lockManager->expects($this->once())
            ->method('unlock')
            ->with('adminnotification_feed_' . hash('xxh3', $feed::class));

        $queued();
    }

    public function testFailedUpdateWaitsOnePeriodAndReleasesLock(): void
    {
        $feed = $this->createMock(Feed::class);
        $feed->method('getFrequency')->willReturn(3600);
        $feed->method('getLastUpdate')->willReturn(false);
        $feed->expects($this->once())->method('checkUpdate')->willThrowException(new \RuntimeException('down'));
        $feed->expects($this->once())->method('setLastUpdate')->willReturnSelf();

        $queued = $this->queueOneUpdate($feed, $lockManager);
        $lockManager->expects($this->once())->method('unlock');

        $this->expectExceptionMessage('down');
        $queued();
    }

    /**
     * Run the plugin on a due feed and return the update it queued
     *
     * @param Feed $feed
     * @param LockManagerInterface|null $lockManager set to the lock manager mock used
     * @return callable
     */
    private function queueOneUpdate(Feed $feed, ?LockManagerInterface &$lockManager): callable
    {
        $lockManager = $this->createMock(LockManagerInterface::class);
        $lockManager->method('lock')->willReturn(true);
        $queued = null;
        $deferredUpdate = $this->deferredUpdate(true);
        $deferredUpdate->expects($this->once())
            ->method('add')
            ->willReturnCallback(function (callable $update) use (&$queued): void {
                $queued = $update;
            });
        $plugin = new DeferFeedUpdate($this->config(true), $deferredUpdate, $lockManager);

        $plugin->aroundCheckUpdate($feed, fn () => $this->fail('$proceed must not run for a queued update'));
        $this->assertIsCallable($queued);
        return $queued;
    }
}

<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Test\Unit\Model\Feed;

use Magento\AdminNotification\Model\Feed;
use Magento\AdminNotification\Model\Feed\DeferredUpdate;
use Magento\Backend\App\ConfigInterface;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\Framework\Profiler;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\MockObject\Stub;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class DeferredUpdateTest extends TestCase
{
    private const FREQUENCY = 3600;

    /**
     * @var string
     */
    public static string $sapi = 'fpm-fcgi';

    /**
     * @var bool
     */
    public static bool $sessionActive = true;

    /**
     * @var string[]
     */
    public static array $calls = [];

    /**
     * @var callable[]
     */
    public static array $shutdownCallbacks = [];

    /**
     * @var bool
     */
    public static bool $newRelic = false;

    /**
     * @var string
     */
    public static string $newRelicAppName = '';

    /**
     * @var LockManagerInterface
     */
    private LockManagerInterface $lockManager;

    /**
     * @var LoggerInterface
     */
    private LoggerInterface $logger;

    /**
     * @inheritdoc
     */
    public static function setUpBeforeClass(): void
    {
        require_once __DIR__ . '/_files/deferred_update_functions.php';
    }

    /**
     * @inheritdoc
     */
    protected function setUp(): void
    {
        self::$sapi = 'fpm-fcgi';
        self::$sessionActive = true;
        self::$calls = [];
        self::$shutdownCallbacks = [];
        self::$newRelic = false;
        self::$newRelicAppName = '';
        Profiler::disable();
        $this->lockManager = $this->createStub(LockManagerInterface::class);
        $this->logger = $this->createStub(LoggerInterface::class);
    }

    /**
     * @inheritdoc
     */
    protected function tearDown(): void
    {
        Profiler::disable();
    }

    /**
     * @return array<string, array{int|false}>
     */
    public static function dueOffsets(): array
    {
        return [
            'never checked' => [false],
            'one second late' => [-self::FREQUENCY - 1],
            'exactly due' => [-self::FREQUENCY],
        ];
    }

    #[DataProvider('dueOffsets')]
    public function testDefersDueFeed(int|false $offset): void
    {
        $this->assertTrue($this->deferredUpdate()->defer($this->feed($offset)));
        $this->assertCount(1, self::$shutdownCallbacks);
    }

    /**
     * @return array<string, array{int}>
     */
    public static function notDueOffsets(): array
    {
        return [
            'one second early' => [-self::FREQUENCY + 1],
            'just checked' => [0],
        ];
    }

    #[DataProvider('notDueOffsets')]
    public function testNotDueFeedRunsInline(int $offset): void
    {
        $this->assertFalse($this->deferredUpdate()->defer($this->feed($offset)));
        $this->assertSame([], self::$shutdownCallbacks);
    }

    public function testFlagOffRunsInline(): void
    {
        $this->assertFalse($this->deferredUpdate(false)->defer($this->feed(false)));
        $this->assertSame([], self::$shutdownCallbacks);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function otherSapis(): array
    {
        return [
            'cli, also Swoole and RoadRunner' => ['cli'],
            'frankenphp' => ['frankenphp'],
            'apache mod_php' => ['apache2handler'],
        ];
    }

    #[DataProvider('otherSapis')]
    public function testOtherServersRunInline(string $sapi): void
    {
        self::$sapi = $sapi;
        $this->assertFalse($this->deferredUpdate()->defer($this->feed(false)));
        $this->assertSame([], self::$shutdownCallbacks);
    }

    public function testProfilerRunsInline(): void
    {
        Profiler::enable();
        $this->assertFalse($this->deferredUpdate()->defer($this->feed(false)));
    }

    public function testSendsResponseBeforeCheckingFeed(): void
    {
        $feed = $this->feed(false, mock: true);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $feed->expects($this->once())->method('checkUpdate')->willReturnCallback(function () use ($feed) {
            self::$calls[] = 'checkUpdate';
            return $feed;
        });
        $lockName = $this->lockName($feed);
        $lockArgs = [];
        $this->lockManager->expects($this->once())->method('lock')
            ->willReturnCallback(function (string $name, int $timeout) use (&$lockArgs): bool {
                $lockArgs = [$name, $timeout];
                return true;
            });
        $this->lockManager->expects($this->once())->method('unlock')->with($lockName)
            ->willReturnCallback(function () {
                self::$calls[] = 'unlock';
                return true;
            });

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $this->runShutdown();

        $this->assertSame([$lockName, 0], $lockArgs, 'Lock is per feed and never waits');
        $this->assertSame(['session_write_close', 'fastcgi_finish_request', 'checkUpdate', 'unlock'], self::$calls);
    }

    public function testNewRelicRecordsFetchAsBackgroundJob(): void
    {
        self::$newRelic = true;
        self::$newRelicAppName = 'Store';
        $feed = $this->feed(false, mock: true);
        $feed->expects($this->once())->method('checkUpdate')->willReturnCallback(function () use ($feed) {
            self::$calls[] = 'checkUpdate';
            return $feed;
        });
        $this->lockManager->method('lock')->willReturn(true);

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $this->runShutdown();

        $this->assertSame(
            [
                'session_write_close',
                'newrelic_end_transaction',
                'fastcgi_finish_request',
                'newrelic_start_transaction:Store',
                'newrelic_background_job:true',
                'newrelic_name_transaction:AdminNotification/FeedCheck',
                'checkUpdate',
            ],
            self::$calls
        );
    }

    public function testNewRelicWithoutAppNameDoesNotStartTransaction(): void
    {
        self::$newRelic = true;
        $this->lockManager->method('lock')->willReturn(true);

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($this->feed(false));
        $this->runShutdown();

        $this->assertSame(['session_write_close', 'newrelic_end_transaction', 'fastcgi_finish_request'], self::$calls);
    }

    public function testClosedSessionIsNotClosedAgain(): void
    {
        self::$sessionActive = false;
        $this->lockManager->method('lock')->willReturn(true);
        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($this->feed(false));
        $this->runShutdown();

        $this->assertSame(['fastcgi_finish_request'], self::$calls);
    }

    public function testFeedCheckedByAnotherRequestIsSkipped(): void
    {
        $feed = $this->feed(false, mock: true);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $feed->expects($this->never())->method('checkUpdate');
        $this->lockManager->expects($this->once())->method('lock')->willReturn(false);
        $this->lockManager->expects($this->never())->method('unlock');

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $this->runShutdown();
    }

    public function testLockBackendFailureStillChecksFeed(): void
    {
        $feed = $this->feed(false, mock: true);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $feed->expects($this->once())->method('checkUpdate');
        $this->lockManager->expects($this->once())->method('lock')
            ->willThrowException(new \RuntimeException('lock backend down'));
        $this->lockManager->expects($this->never())->method('unlock');
        $this->logger->expects($this->once())->method('warning')
            ->with($this->stringContains('lock backend down'));

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $this->runShutdown();
    }

    /**
     * @return array<string, array{\Throwable}>
     */
    public static function checkFailures(): array
    {
        return [
            'exception' => [new \RuntimeException('feed down')],
            'error' => [new \TypeError('feed down')],
        ];
    }

    #[DataProvider('checkFailures')]
    public function testFailedCheckWaitsOnePeriod(\Throwable $failure): void
    {
        $feed = $this->feed(false, mock: true);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $feed->expects($this->once())->method('checkUpdate')->willThrowException($failure);
        $feed->expects($this->once())->method('setLastUpdate');
        $lockName = $this->lockName($feed);
        $this->lockManager->expects($this->once())->method('lock')->willReturn(true);
        $this->lockManager->expects($this->once())->method('unlock')->with($lockName);
        $this->logger->expects($this->once())->method('error')
            ->with($this->stringContains('feed down'), ['exception' => $failure]);

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $this->runShutdown();
    }

    public function testUnlockFailureStillChecksRemainingFeeds(): void
    {
        $first = $this->feed(false, 'https://feed.test/first.rss', true);
        $second = $this->feed(false, 'https://feed.test/second.rss', true);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $first->expects($this->once())->method('checkUpdate');
        $second->expects($this->once())->method('checkUpdate');
        $this->lockManager->method('lock')->willReturn(true);
        $this->lockManager->expects($this->exactly(2))->method('unlock')
            ->willThrowException(new \RuntimeException('lock backend gone'));
        $this->logger->expects($this->exactly(2))->method('warning')
            ->with($this->stringContains('lock backend gone'));

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($first);
        $deferredUpdate->defer($second);
        $this->runShutdown();
    }

    public function testFailedPostponeKeepsBothErrors(): void
    {
        $feed = $this->feed(false, mock: true);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $this->logger = $this->createMock(LoggerInterface::class);
        $feed->expects($this->once())->method('checkUpdate')->willThrowException(new \RuntimeException('feed down'));
        $feed->expects($this->once())->method('setLastUpdate')
            ->willThrowException(new \RuntimeException('cache down'));
        $this->lockManager->method('lock')->willReturn(true);
        $this->lockManager->expects($this->once())->method('unlock');
        $messages = [];
        $this->logger->expects($this->exactly(2))->method('error')
            ->willReturnCallback(function (string $message) use (&$messages): void {
                $messages[] = $message;
            });

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $this->runShutdown();

        $this->assertStringContainsString('feed down', $messages[0]);
        $this->assertStringContainsString('cache down', $messages[1]);
    }

    public function testFeedsWithDifferentUrlsLockSeparately(): void
    {
        $core = $this->feed(false, 'https://feed.test/core.rss', true);
        $other = $this->feed(false, 'https://feed.test/other.rss', true);
        $this->lockManager = $this->createMock(LockManagerInterface::class);
        $core->expects($this->once())->method('checkUpdate');
        $other->expects($this->once())->method('checkUpdate');
        $locks = [];
        $this->lockManager->expects($this->exactly(2))->method('lock')
            ->willReturnCallback(function (string $name) use (&$locks): bool {
                $locks[] = $name;
                return true;
            });

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($core);
        $deferredUpdate->defer($other);
        $this->runShutdown();

        $this->assertSame([$this->lockName($core), $this->lockName($other)], $locks);
        $this->assertCount(1, self::$shutdownCallbacks);
    }

    public function testSameFeedQueuedTwiceIsCheckedOnce(): void
    {
        $feed = $this->feed(false, mock: true);
        $feed->expects($this->once())->method('checkUpdate');
        $this->lockManager->method('lock')->willReturn(true);

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $deferredUpdate->defer($feed);
        $this->runShutdown();
    }

    public function testShutdownHoldsOnlyWeakReference(): void
    {
        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($this->feed(false));
        $reference = \WeakReference::create($deferredUpdate);
        unset($deferredUpdate);

        $this->assertNull($reference->get());
        $this->runShutdown();
        $this->assertSame([], self::$calls);
    }

    public function testResetClearsQueue(): void
    {
        $feed = $this->feed(false, mock: true);
        $feed->expects($this->never())->method('checkUpdate');

        $deferredUpdate = $this->deferredUpdate();
        $deferredUpdate->defer($feed);
        $deferredUpdate->_resetState();
        $this->runShutdown();

        $this->assertSame([], self::$calls);
        $deferredUpdate->defer($this->feed(false));
        $this->assertCount(2, self::$shutdownCallbacks, 'Shutdown is registered again after a reset');
    }

    /**
     * @param bool $flag
     * @return DeferredUpdate
     */
    private function deferredUpdate(bool $flag = true): DeferredUpdate
    {
        $config = $this->createStub(ConfigInterface::class);
        $config->method('isSetFlag')->willReturnMap([[DeferredUpdate::XML_DEFER_UPDATE_PATH, $flag]]);
        return new DeferredUpdate($config, $this->lockManager, $this->logger);
    }

    /**
     * Feed whose last check was $offset seconds before the moment it is asked, or never
     *
     * The time is read when getLastUpdate() is called, so the one-second boundary cases do not depend on how long
     * the test takes to reach the call.
     *
     * @param int|false $offset
     * @param string $url
     * @param bool $mock
     * @return (Feed&MockObject)|(Feed&Stub)
     */
    private function feed(
        int|false $offset,
        string $url = 'https://feed.test/notifications.rss',
        bool $mock = false
    ): Feed {
        $feed = $mock ? $this->createMock(Feed::class) : $this->createStub(Feed::class);
        $feed->method('getFrequency')->willReturn(self::FREQUENCY);
        $feed->method('getLastUpdate')->willReturnCallback(
            static fn () => $offset === false ? false : (string)(time() + $offset)
        );
        $feed->method('getFeedUrl')->willReturn($url);
        return $feed;
    }

    /**
     * @param Feed $feed
     * @return string
     */
    private function lockName(Feed $feed): string
    {
        return 'adminnotification_feed_' . hash('xxh3', $feed::class . '|' . $feed->getFeedUrl());
    }

    /**
     * @return void
     */
    private function runShutdown(): void
    {
        foreach (self::$shutdownCallbacks as $callback) {
            $callback();
        }
    }
}

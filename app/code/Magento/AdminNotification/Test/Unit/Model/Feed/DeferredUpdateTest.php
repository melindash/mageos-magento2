<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Test\Unit\Model\Feed;

use Magento\AdminNotification\Model\Feed\DeferredUpdate;
use Magento\Framework\Profiler;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class DeferredUpdateTest extends TestCase
{
    /**
     * @param LoggerInterface $logger
     * @return DeferredUpdate&MockObject
     */
    private function deferredUpdate(LoggerInterface $logger): DeferredUpdate
    {
        return $this->getMockBuilder(DeferredUpdate::class)
            ->setConstructorArgs([$logger])
            ->onlyMethods(['registerShutdown', 'finishResponse'])
            ->getMock();
    }

    public function testRunsEveryUpdateOnceAfterFinishingTheResponse(): void
    {
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())
            ->method('error')
            ->with(
                $this->stringContains('feed down'),
                $this->callback(fn (array $context) => ($context['exception'] ?? null) instanceof \RuntimeException)
            );
        $deferredUpdate = $this->deferredUpdate($logger);
        $deferredUpdate->expects($this->once())->method('registerShutdown');

        $events = [];
        $deferredUpdate->expects($this->once())
            ->method('finishResponse')
            ->willReturnCallback(function () use (&$events): void {
                $events[] = 'finish';
            });
        $deferredUpdate->add(function () use (&$events, $deferredUpdate) {
            $events[] = 'first, running=' . var_export($deferredUpdate->isRunning(), true);
            throw new \RuntimeException('feed down');
        });
        $deferredUpdate->add(function () use (&$events) {
            $events[] = 'second';
        });
        $this->assertSame([], $events);

        $deferredUpdate->run();
        $deferredUpdate->run();

        $this->assertSame(['finish', 'first, running=true', 'second'], $events);
        $this->assertFalse($deferredUpdate->isRunning());
    }

    public function testRunWithNothingQueuedLeavesTheResponseAlone(): void
    {
        $deferredUpdate = $this->deferredUpdate($this->createStub(LoggerInterface::class));
        $deferredUpdate->expects($this->never())->method('finishResponse');
        $deferredUpdate->run();
    }

    public function testAvailableOnlyUnderFpmWithProfilerOff(): void
    {
        $logger = $this->createStub(LoggerInterface::class);
        $withFpm = fn (bool $fpm) => new class ($logger, $fpm) extends DeferredUpdate {
            public function __construct(LoggerInterface $logger, private readonly bool $fpm)
            {
                parent::__construct($logger);
            }

            protected function canEndResponseEarly(): bool
            {
                return $this->fpm;
            }
        };
        $profilerWasEnabled = Profiler::isEnabled();
        try {
            Profiler::disable();
            $this->assertTrue($withFpm(true)->isAvailable());
            $this->assertFalse($withFpm(false)->isAvailable());

            Profiler::enable();
            $this->assertFalse($withFpm(true)->isAvailable());
        } finally {
            $profilerWasEnabled ? Profiler::enable() : Profiler::disable();
        }
    }

    public function testUnavailableOutsideFpm(): void
    {
        if (function_exists('fastcgi_finish_request')) {
            $this->markTestSkipped('Runs under PHP-FPM.');
        }
        $this->assertFalse((new DeferredUpdate($this->createStub(LoggerInterface::class)))->isAvailable());
    }
}

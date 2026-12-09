<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Plugin;

use Magento\AdminNotification\Model\Feed;
use Magento\AdminNotification\Model\Feed\DeferredUpdate;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\Interception\PluginListInterface;
use Magento\Framework\Interception\DefinitionInterface;
use Magento\Framework\Interception\Interceptor;
use Magento\Framework\Lock\LockManagerInterface;
use Magento\TestFramework\Fixture\AppArea;
use Magento\TestFramework\Helper\Bootstrap;
use Magento\TestFramework\Interception\PluginList;
use Magento\TestFramework\ObjectManager;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class DeferFeedUpdateTest extends TestCase
{
    /**
     * @var ObjectManager
     */
    private ObjectManager $objectManager;

    protected function setUp(): void
    {
        $this->objectManager = Bootstrap::getObjectManager();
    }

    protected function tearDown(): void
    {
        $this->objectManager->removeSharedInstance(DeferredUpdate::class);
        $this->objectManager->removeSharedInstance(DeferFeedUpdate::class);
        $this->objectManager->removeSharedInstance(InnerFeedPluginStub::class);
        $this->objectManager->get(PluginList::class)->reset();
        $this->objectManager->get(CacheInterface::class)->remove('admin_notifications_lastcheck');
    }

    #[AppArea('adminhtml')]
    public function testPluginWrapsCheckUpdateInAdminhtml(): void
    {
        $next = $this->objectManager->get(PluginListInterface::class)->getNext(Feed::class, 'checkUpdate');

        $this->assertSame('defer_feed_update', $next[DefinitionInterface::LISTENER_AROUND] ?? null);
    }

    #[AppArea('frontend')]
    public function testPluginIsNotLoadedOnTheStorefront(): void
    {
        $next = $this->objectManager->get(PluginListInterface::class)->getNext(Feed::class, 'checkUpdate');

        $this->assertNotSame('defer_feed_update', $next[DefinitionInterface::LISTENER_AROUND] ?? null);
    }

    public function testDeferralIsOnByDefault(): void
    {
        $this->assertTrue(
            $this->objectManager->get(ScopeConfigInterface::class)
                ->isSetFlag(DeferFeedUpdate::XML_DEFER_UPDATE_PATH)
        );
    }

    #[AppArea('adminhtml')]
    public function testDeferredUpdateGivesInnerAroundPluginsALiveProceed(): void
    {
        $feed = $this->objectManager->create(Feed::class);
        if (!in_array(Interceptor::class, class_uses($feed), true)) {
            // Compiled interceptors (e.g. creatuity/magento2-interceptors) fix the plugin chain at compile time,
            // so the test plugin added below would never be called.
            $this->markTestSkipped('Needs the standard runtime interceptor for ' . Feed::class . '.');
        }

        $deferredUpdate = new class ($this->objectManager->get(LoggerInterface::class)) extends DeferredUpdate {
            protected function canEndResponseEarly(): bool
            {
                return true;
            }

            protected function registerShutdown(): void
            {
            }

            protected function finishResponse(): void
            {
            }
        };
        $this->objectManager->addSharedInstance($deferredUpdate, DeferredUpdate::class);
        $this->objectManager->removeSharedInstance(DeferFeedUpdate::class);
        $inner = $this->objectManager->get(InnerFeedPluginStub::class);
        $this->addInnerPlugin();
        $this->objectManager->get(CacheInterface::class)->remove('admin_notifications_lastcheck');

        $this->assertSame($feed, $feed->checkUpdate());
        $this->assertSame([], $inner->proceedTypes, 'The due check must be queued, not run inline.');

        $deferredUpdate->run();

        $this->assertSame([\Closure::class], $inner->proceedTypes);
        $this->assertFalse(
            $this->objectManager->get(LockManagerInterface::class)
                ->isLocked('adminnotification_feed_' . hash('xxh3', $feed::class))
        );
    }

    /**
     * Add InnerFeedPluginStub inside defer_feed_update for this test only
     *
     * The test plugin list has no API to add a plugin after the area config has loaded, so its cached
     * inheritance for Feed is dropped here and rebuilt from the merged data on the next lookup.
     *
     * @return void
     */
    private function addInnerPlugin(): void
    {
        $pluginList = $this->objectManager->get(PluginList::class);
        $pluginList->getNext(Feed::class, 'checkUpdate');
        $pluginList->merge([
            Feed::class => [
                'plugins' => [
                    'test_inner_around' => ['instance' => InnerFeedPluginStub::class, 'sortOrder' => 100],
                ],
            ],
        ]);
        \Closure::bind(function (): void {
            foreach (array_keys($this->_inherited) as $type) {
                if (is_a($type, Feed::class, true)) {
                    unset($this->_inherited[$type]);
                }
            }
            $this->_processed = [];
        }, $pluginList, PluginList::class)();
    }
}

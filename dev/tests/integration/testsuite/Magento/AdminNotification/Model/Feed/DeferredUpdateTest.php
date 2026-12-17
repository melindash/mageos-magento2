<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Model\Feed;

use Magento\AdminNotification\Model\Feed;
use Magento\AdminNotification\Observer\PredispatchAdminActionControllerObserver;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\TestFramework\Fixture\AppArea;
use Magento\TestFramework\Helper\Bootstrap;
use Magento\TestFramework\ObjectManager;
use PHPUnit\Framework\TestCase;

class DeferredUpdateTest extends TestCase
{
    /**
     * @var ObjectManager
     */
    private ObjectManager $objectManager;

    /**
     * @inheritdoc
     */
    protected function setUp(): void
    {
        $this->objectManager = Bootstrap::getObjectManager();
    }

    /**
     * @inheritdoc
     */
    protected function tearDown(): void
    {
        $this->objectManager->removeSharedInstance(DeferredUpdate::class);
    }

    public function testDeferralIsOnByDefault(): void
    {
        $this->assertTrue(
            $this->objectManager->get(ScopeConfigInterface::class)->isSetFlag(DeferredUpdate::XML_DEFER_UPDATE_PATH)
        );
    }

    #[AppArea('adminhtml')]
    public function testObserverUsesSharedQueue(): void
    {
        $observer = $this->objectManager->create(PredispatchAdminActionControllerObserver::class);
        $queue = (new \ReflectionProperty($observer, 'deferredUpdate'))->getValue($observer);

        $this->assertSame($this->objectManager->get(DeferredUpdate::class), $queue);
    }

    #[AppArea('adminhtml')]
    public function testRealFeedIsCheckedInlineOutsidePhpFpm(): void
    {
        $feed = $this->objectManager->create(Feed::class);

        $this->assertFalse($this->objectManager->get(DeferredUpdate::class)->defer($feed));
    }
}

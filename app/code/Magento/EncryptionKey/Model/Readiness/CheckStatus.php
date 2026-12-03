<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\EncryptionKey\Model\Readiness;

/**
 * Verdict of one crypto readiness check.
 */
enum CheckStatus: string
{
    case Pass = 'pass';
    case Info = 'info';
    case Warn = 'warn';
}

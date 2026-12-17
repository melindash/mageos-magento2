<?php
/**
 * Copyright © Mage-OS. All rights reserved.
 * See COPYING.txt for license details.
 */
declare(strict_types=1);

namespace Magento\AdminNotification\Model\Feed;

use Magento\AdminNotification\Test\Unit\Model\Feed\DeferredUpdateTest;

/**
 * Override standard function
 *
 * @return string
 */
function php_sapi_name(): string
{
    return DeferredUpdateTest::$sapi;
}

/**
 * Override standard function
 *
 * @return int
 */
function session_status(): int
{
    return DeferredUpdateTest::$sessionActive ? PHP_SESSION_ACTIVE : PHP_SESSION_NONE;
}

/**
 * Override standard function
 *
 * @return bool
 */
function session_write_close(): bool
{
    DeferredUpdateTest::$calls[] = 'session_write_close';
    return true;
}

/**
 * Override standard function
 *
 * @return bool
 */
function fastcgi_finish_request(): bool
{
    DeferredUpdateTest::$calls[] = 'fastcgi_finish_request';
    return true;
}

/**
 * Override standard function
 *
 * @param string $extension
 * @return bool
 */
function extension_loaded(string $extension): bool
{
    return $extension === 'newrelic' && DeferredUpdateTest::$newRelic;
}

/**
 * Override standard function
 *
 * @param callable $callback
 * @return void
 */
function register_shutdown_function(callable $callback): void
{
    DeferredUpdateTest::$shutdownCallbacks[] = $callback;
}

/**
 * Override standard function
 *
 * @param string $option
 * @return string|false
 */
function ini_get(string $option): string|false
{
    return $option === 'newrelic.appname' ? DeferredUpdateTest::$newRelicAppName : \ini_get($option);
}

/**
 * Stand-in for the New Relic extension function
 *
 * @return bool
 */
function newrelic_end_transaction(): bool
{
    DeferredUpdateTest::$calls[] = 'newrelic_end_transaction';
    return true;
}

/**
 * Stand-in for the New Relic extension function
 *
 * @param string $appName
 * @return bool
 */
function newrelic_start_transaction(string $appName): bool
{
    DeferredUpdateTest::$calls[] = 'newrelic_start_transaction:' . $appName;
    return true;
}

/**
 * Stand-in for the New Relic extension function
 *
 * @param bool $flag
 * @return void
 */
function newrelic_background_job(bool $flag): void
{
    DeferredUpdateTest::$calls[] = 'newrelic_background_job:' . var_export($flag, true);
}

/**
 * Stand-in for the New Relic extension function
 *
 * @param string $name
 * @return bool
 */
function newrelic_name_transaction(string $name): bool
{
    DeferredUpdateTest::$calls[] = 'newrelic_name_transaction:' . $name;
    return true;
}

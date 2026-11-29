<?php
/*
 * SPDX-FileCopyrightText: 2026 Thomas Vincent <thomasvincent@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This file is part of plugin_api, a plugin for Cacti.
 * https://github.com/somethingwithproof/plugin_api
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 */

/*
 * Loaded via php -d auto_prepend_file=tests/preload-cacti.php so Cacti's
 * include/cli_check.php executes in true top-level global scope before
 * PHPUnit boots its class/method scopes.
 */

$rawCactiRoot = rtrim((string) getenv('CACTI_PATH'), '/');
$cactiRoot    = $rawCactiRoot !== '' ? realpath($rawCactiRoot) : false;

if (is_string($cactiRoot) && is_file($cactiRoot . '/include/cli_check.php')) {
	$previousCwd = getcwd();
	chdir($cactiRoot);
	require_once $cactiRoot . '/include/cli_check.php';
	require_once dirname(__DIR__) . '/setup.php';
	api_boot();

	if (is_string($previousCwd)) {
		chdir($previousCwd);
	}
}

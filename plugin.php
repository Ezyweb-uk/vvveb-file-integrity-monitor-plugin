<?php

/**
 * File Integrity Monitor for Vvveb
 *
 * Copyright (C) 2026  Ezyweb.uk
 *
 * Inspired by File Integrity Monitor by Greatmail LLC
 * (https://github.com/greatmaildev/file-integrity-monitor, MIT licence),
 * rewritten from scratch as a Vvveb plugin. No code was copied from it.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 */

/*
Name: File Integrity Monitor
Slug: file-integrity-monitor
Category: tools
Url: https://github.com/Ezyweb-uk/vvveb-file-integrity-monitor-plugin
Description: Detects new, changed and deleted files (PCI DSS 11.5.2) and changes to the checkout page's scripts and security headers (11.6.1), with a signed baseline, cron checks and email alerts. Super Administrator only.
Thumb: file-integrity-monitor.svg
Author: Ezyweb.uk
Version: 0.3
Author url: https://ezyweb.uk
Settings: /admin/index.php?module=plugins/file-integrity-monitor/monitor
*/

use function Vvveb\__;

use Vvveb\Plugins\FileIntegrityMonitor\Monitor;
use Vvveb\Plugins\FileIntegrityMonitor\PageCheck;
use Vvveb\System\Cron;
use Vvveb\System\Event;
use Vvveb\System\User\Admin;

if (!defined('V_VERSION')) {
	exit('Invalid request!');
}

#[\AllowDynamicProperties]
class FileIntegrityMonitorPlugin {
	public static function isSuperAdmin(): bool {
		$admin = Admin::current();

		return ($admin['role'] ?? '') === 'super_admin' || (defined('CLI') && (int)($admin['role_id'] ?? 0) === 1 && empty($admin['role']));
	}

	public function admin(): void {
		Event::on('Vvveb\Controller\Base', 'init-menu', __CLASS__, function ($menu) {
			if (!self::isSuperAdmin()) {
				return [$menu];
			}

			$entry = [
				'name'   => __('File integrity'),
				'url'    => \Vvveb\adminPath() . 'index.php?module=plugins/file-integrity-monitor/monitor',
				'icon'   => 'shield',
				'module' => 'plugins/file-integrity-monitor/monitor',
				'action' => 'index',
			];

			if (isset($menu['tools']['items'])) {
				$menu['tools']['items']['file-integrity'] = $entry;
			} else {
				$menu['plugins']['items']['file-integrity'] = $entry;
			}

			return [$menu];
		});

		//the menu above is cached per admin, so the "needs review" badge is added by the notifications component, which isn't
		Event::on('Vvveb\Component\Notifications', 'results', __CLASS__, function ($results) {
			if (!self::isSuperAdmin()) {
				return [$results];
			}

			$last  = Monitor::lastScan();
			$page  = PageCheck::last();
			$count = 0;
			$flag  = false;

			if ($last && in_array($last['status'] ?? '', ['changes', 'tampered', 'no_baseline'])) {
				$flag = true;
				$count += array_sum($last['counts'] ?? []);
			}

			if ($page && in_array($page['status'] ?? '', ['changes', 'error', 'no_baseline'])) {
				$flag = true;
				$count += ($page['status'] == 'changes') ? array_sum($page['counts'] ?? []) : 0;
			}

			if ($flag) {
				$badge  = ['badge' => '!', 'badge-class' => 'badge bg-danger text-white mx-2'];
				$parent = 'tools';
				$results['menu'][$parent]                            = $badge + ($results['menu'][$parent] ?? []);
				$results['menu'][$parent]['items']['file-integrity'] = ['badge' => ($count ?: '!')] + $badge;
			}

			return [$results];
		});
	}

	public function cron(): void {
		Cron::registerCron('file-integrity-monitor', 'scan', function () {
			return Monitor::cronRun();
		}, 5, 3600, null, 'File integrity scan');

		Cron::registerCron('file-integrity-monitor', 'checkout-page', function () {
			return PageCheck::cronRun();
		}, 6, 3600, null, 'Checkout page check');
	}

	public function __construct() {
		if (APP == 'admin') {
			$this->admin();
		} elseif (APP == 'app') {
			$this->cron();
		}
	}
}

$fileIntegrityMonitorPlugin = new FileIntegrityMonitorPlugin();

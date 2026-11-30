<?php

/**
 * File Integrity Monitor for Vvveb
 *
 * Copyright (C) 2026  Ezyweb.uk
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

namespace Vvveb\Plugins\FileIntegrityMonitor\Controller;

use function Vvveb\__;

use Vvveb\Controller\Base;
use Vvveb\Plugins\FileIntegrityMonitor\Monitor as Fim;
use Vvveb\Plugins\FileIntegrityMonitor\PageCheck;
use Vvveb\System\User\Admin;

/**
 * Admin page. Only the Super Administrator role can open it; every form post also passes Vvveb's CSRF check in Base::init().
 */
class Monitor extends Base {
	private function adminName(): string {
		$admin = Admin::current();

		return trim(($admin['display_name'] ?? '') ?: ($admin['username'] ?? 'admin')) . ' (' . ($admin['email'] ?? '') . ')';
	}

	private function requireSuperAdmin(): void {
		if (!\FileIntegrityMonitorPlugin::isSuperAdmin()) {
			$this->notFound(__('Only the Super Administrator can use the file integrity monitor.'), 403);
		}
	}

	private function isPost(): bool {
		return $this->request->getMethod() == 'post';
	}

	public function scan(): void {
		$this->requireSuperAdmin();

		if ($this->isPost()) {
			$result = Fim::scan('admin', $this->adminName());

			if (($result['status'] ?? '') == 'busy') {
				$this->view->errors[] = __($result['message']);
			} else {
				$this->view->success[] = __('Scan complete.') . ' ' . ($result['email'] ? __('Email') . ': ' . $result['email'] : '');
			}
		}

		$this->index();
	}

	public function accept(): void {
		$this->requireSuperAdmin();

		if ($this->isPost()) {
			$note     = mb_substr(trim((string)($this->request->post['note'] ?? '')), 0, 500);
			$expected = $this->request->post['fingerprint'] ?? '';
			$result   = Fim::accept($this->adminName(), $note, $expected === 'initial' ? null : (string)$expected);

			if ($result['ok']) {
				$this->view->success[] = __($result['message']) . ' ' . __('Email') . ': ' . $result['email'];
			} else {
				$this->view->errors[] = __($result['message']);

				if (!empty($result['rescan'])) {
					Fim::scan('admin', $this->adminName());
				}
			}
		}

		$this->index();
	}

	public function pagecheck(): void {
		$this->requireSuperAdmin();

		if ($this->isPost()) {
			$result = PageCheck::run('admin', $this->adminName());

			if (in_array($result['status'] ?? '', ['busy', 'off', 'tampered'])) {
				$this->view->errors[] = __($result['message']);
			} elseif ($result['status'] == 'error') {
				$this->view->errors[] = __('Checkout page check failed') . ': ' . $result['error'];
			} else {
				$this->view->success[] = __('Checkout page checked.') . ' ' . __('Email') . ': ' . $result['email'];
			}
		}

		$this->view->tab = 'page';
		$this->index();
	}

	public function pageaccept(): void {
		$this->requireSuperAdmin();

		if ($this->isPost()) {
			$note   = mb_substr(trim((string)($this->request->post['note'] ?? '')), 0, 500);
			$result = PageCheck::accept($this->adminName(), $note, (string)($this->request->post['fingerprint'] ?? ''));

			if ($result['ok']) {
				$this->view->success[] = __($result['message']) . ' ' . __('Email') . ': ' . $result['email'];
			} else {
				$this->view->errors[] = __($result['message']);

				if (!empty($result['recheck'])) {
					PageCheck::run('admin', $this->adminName());
				}
			}
		}

		$this->view->tab = 'page';
		$this->index();
	}

	public function settings(): void {
		$this->requireSuperAdmin();

		if ($this->isPost()) {
			[$settings, $errors] = Fim::validateSettings($this->request->post['settings'] ?? []);

			if ($errors) {
				$this->view->errors          = array_map(fn ($e) => __($e), $errors);
				$this->view->postedSettings  = $this->request->post['settings'] ?? [];
			} else {
				$result = Fim::saveSettings($settings, $this->adminName());

				if ($result['ok']) {
					$this->view->success[] = __($result['message']) . ($result['email'] ? ' ' . __('Email') . ': ' . $result['email'] : '');
				} else {
					$this->view->errors[] = __($result['message']);
				}
			}
		}

		$this->view->tab = 'settings';
		$this->index();
	}

	public function index(): void {
		$this->requireSuperAdmin();

		$loaded = Fim::load();

		$this->view->fim = [
			'integrity'   => $loaded['integrity'],
			'state'       => [
				'approved_at' => $loaded['state']['approved_at'] ?? null,
				'approved_by' => $loaded['state']['approved_by'] ?? '',
				'note'        => $loaded['state']['note'] ?? '',
				'files'       => isset($loaded['state']['files']) ? count((array)$loaded['state']['files']) : null,
			],
			'settings'    => Fim::settings($loaded),
			'defaults'    => Fim::defaultSettings(),
			'recipients'  => Fim::recipients(Fim::settings($loaded)),
			'last'        => Fim::lastScan(),
			'page'        => PageCheck::last(),
			'pageApproved'=> ($loaded['integrity'] == 'ok') ? ($loaded['state']['page'] ?? null) : null,
			'pageSuggest' => (\Vvveb\isSecure() ? 'https://' : 'http://') . ($_SERVER['HTTP_HOST'] ?? 'example.com') . '/checkout?product_id=1',
			'history'     => array_slice(Fim::history(), 0, 30),
			'frequencies' => Fim::FREQUENCIES,
			'dataDir'     => Fim::dataDir(),
			'keyFile'     => Fim::keyFile(),
			'root'        => rtrim(DIR_ROOT, DS),
			'mailDriver'  => \Vvveb\config('mail.driver', 'mail'),
			'adminPath'   => \Vvveb\adminPath(),
			'csrf'        => \Vvveb\session('csrf'),
			'version'     => Fim::VERSION,
		];

		if (empty($this->view->tab)) {
			$this->view->tab = 'status';
		}
	}
}

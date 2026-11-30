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

namespace Vvveb\Plugins\FileIntegrityMonitor;

/**
 * Scanner, signed baseline, history and email alerts.
 *
 * Everything is kept in storage/file-integrity-monitor/ (outside the public folder, denied by .htaccess):
 * - baseline.dat  signature line + JSON: settings and the approved file hashes, signed with HMAC-SHA256
 * - key.php       the signing key (or the file named by the FIM_KEY_FILE constant)
 * - last-scan.json, history.json, alerts.json, audit.log
 */
class Monitor {
	const VERSION = '0.3';

	const SLUG = 'file-integrity-monitor';

	const HISTORY_LIMIT = 100;

	//repeat an unresolved alert once a day
	const REMINDER_INTERVAL = 86400;

	//most changes listed per type in the admin page and emails
	const LIST_LIMIT = 500;

	const EMAIL_LIST_LIMIT = 200;

	const FREQUENCIES = [
		0      => 'Every time the cron runs',
		900    => 'Every 15 minutes',
		3600   => 'Every hour',
		21600  => 'Every 6 hours',
		43200  => 'Every 12 hours',
		86400  => 'Once a day',
		604800 => 'Once a week',
	];

	private static $lock;

	/* ---------- storage ---------- */

	public static function dataDir(): string {
		return DIR_STORAGE . self::SLUG . DS;
	}

	private static function ensureDataDir(): void {
		$dir = self::dataDir();

		if (!is_dir($dir)) {
			@mkdir($dir, 0700, true);
		}

		if (!is_file($dir . '.htaccess')) {
			@file_put_contents($dir . '.htaccess', "<IfModule !mod_authz_core.c>\n\tOrder deny,allow\n\tDeny from all\n</IfModule>\n<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n");
		}

		if (!is_file($dir . 'index.html')) {
			@file_put_contents($dir . 'index.html', '');
		}
	}

	public static function writeFile(string $file, string $content, int $mode = 0600): bool {
		self::ensureDataDir();
		$tmp = $file . '.' . bin2hex(random_bytes(4)) . '.tmp';

		if (@file_put_contents($tmp, $content, LOCK_EX) === false) {
			return false;
		}

		@chmod($tmp, $mode);

		return @rename($tmp, $file);
	}

	public static function readJson(string $name, $default = []) {
		$file = self::dataDir() . $name;

		if (!is_file($file)) {
			return $default;
		}

		$data = json_decode((string)file_get_contents($file), true);

		return is_array($data) ? $data : $default;
	}

	public static function writeJson(string $name, array $data): bool {
		return self::writeFile(self::dataDir() . $name, json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
	}

	public static function lock(): bool {
		self::ensureDataDir();
		self::$lock = @fopen(self::dataDir() . 'lock', 'c');

		return self::$lock && flock(self::$lock, LOCK_EX | LOCK_NB);
	}

	public static function unlock(): void {
		if (self::$lock) {
			flock(self::$lock, LOCK_UN);
			fclose(self::$lock);
			self::$lock = null;
		}
	}

	/* ---------- signing key and signed baseline ---------- */

	public static function keyFile(): string {
		if (defined('FIM_KEY_FILE') && FIM_KEY_FILE) {
			return FIM_KEY_FILE;
		}

		return self::dataDir() . 'key.php';
	}

	public static function key(bool $create = false): ?string {
		$file = self::keyFile();

		if (is_file($file)) {
			$key = include $file;

			return (is_string($key) && strlen($key) >= 32) ? $key : null;
		}

		if (!$create) {
			return null;
		}

		$key = bin2hex(random_bytes(32));
		self::ensureDataDir();

		if (!self::writeFile($file, "<?php\n// File Integrity Monitor signing key. Keep it private: anyone with it can sign a fake baseline.\nreturn '$key';\n", 0600)) {
			throw new \Exception('Could not write the signing key to ' . $file);
		}

		return $key;
	}

	/**
	 * Load the signed baseline.
	 *
	 * @return array{integrity: string, state: ?array}  integrity: none, ok, invalid (signature wrong), nokey, corrupt
	 */
	public static function load(): array {
		$file = self::dataDir() . 'baseline.dat';

		if (!is_file($file)) {
			return ['integrity' => 'none', 'state' => null];
		}

		$raw = (string)file_get_contents($file);
		$pos = strpos($raw, "\n");

		if ($pos === false) {
			return ['integrity' => 'corrupt', 'state' => null];
		}

		$sig   = substr($raw, 0, $pos);
		$json  = substr($raw, $pos + 1);
		$state = json_decode($json, true);

		if (!is_array($state)) {
			return ['integrity' => 'corrupt', 'state' => null];
		}

		$key = self::key();

		if (!$key) {
			return ['integrity' => 'nokey', 'state' => $state];
		}

		$ok = hash_equals(hash_hmac('sha256', $json, $key), $sig);

		return ['integrity' => $ok ? 'ok' : 'invalid', 'state' => $state];
	}

	public static function save(array $state, string $key): void {
		$json = json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

		if (!self::writeFile(self::dataDir() . 'baseline.dat', hash_hmac('sha256', $json, $key) . "\n" . $json)) {
			throw new \Exception('Could not write the baseline to ' . self::dataDir());
		}
	}

	/* ---------- settings ---------- */

	public static function defaultSettings(): array {
		return [
			'paths'   => [rtrim(DIR_ROOT, DS)],
			'exclude' => [
				'*/.git/*',
				'.git/*',
				'storage/cache/*',
				'storage/compiled-templates/*',
				'storage/model/*',
				'storage/logs/*',
				'storage/backup/*',
				'storage/sqlite/*',
				'storage/digital_assets/*',
				'public/page-cache/*',
				'public/image-cache/*',
				'public/assets-cache/*',
				'public/media/*.{jpg,jpeg,png,gif,webp,avif,svg,ico,bmp,pdf,mp4,webm,mp3,zip,csv,txt}',
				'*error_log',
				'*.log',
			],
			'email_to'       => '',
			'frequency'      => 3600,
			'daily_summary'  => 1,
			'web_cron'       => 0,
			'page_url'       => '',
			'page_frequency' => 604800,
			'page_external'  => 1,
		];
	}

	/**
	 * Settings in use: the signed ones, or the defaults when there are none or the signature is wrong.
	 */
	public static function settings(?array $loaded = null): array {
		$loaded = $loaded ?? self::load();

		if ($loaded['integrity'] == 'ok' && !empty($loaded['state']['settings'])) {
			return $loaded['state']['settings'] + self::defaultSettings();
		}

		return self::defaultSettings();
	}

	/**
	 * Check and normalise settings posted from the admin page.
	 *
	 * @return array [settings, errors]
	 */
	public static function validateSettings(array $post): array {
		$errors   = [];
		$settings = self::defaultSettings();

		$lines = fn ($text) => array_values(array_filter(array_map('trim', preg_split('/[\r\n]+/', (string)$text))));

		$paths = [];

		foreach ($lines($post['paths'] ?? '') as $path) {
			$real = realpath($path);

			if (!$real || !is_dir($real)) {
				$errors[] = sprintf('Folder not found: %s', $path);
			} else {
				$paths[] = rtrim($real, DS);
			}
		}

		if (!$paths) {
			$errors[] = 'Add at least one folder to monitor.';
		}

		$settings['paths'] = array_slice(array_values(array_unique($paths)), 0, 20);

		$exclude = [];

		foreach ($lines($post['exclude'] ?? '') as $pattern) {
			if (strlen($pattern) > 300) {
				$errors[] = 'Exclusion patterns must be under 300 characters.';

				continue;
			}

			$exclude[] = $pattern;
		}

		$settings['exclude'] = array_slice(array_values(array_unique($exclude)), 0, 200);

		$emails = [];

		foreach (preg_split('/[\s,;]+/', (string)($post['email_to'] ?? '')) as $email) {
			if (!$email) {
				continue;
			}

			if (filter_var($email, FILTER_VALIDATE_EMAIL)) {
				$emails[] = $email;
			} else {
				$errors[] = sprintf('Not a valid email address: %s', $email);
			}
		}

		$settings['email_to']      = implode(', ', array_slice(array_unique($emails), 0, 10));
		$frequency                 = (int)($post['frequency'] ?? 3600);
		$settings['frequency']     = isset(self::FREQUENCIES[$frequency]) ? $frequency : 3600;
		$settings['daily_summary'] = empty($post['daily_summary']) ? 0 : 1;
		$settings['web_cron']      = empty($post['web_cron']) ? 0 : 1;

		$url = trim((string)($post['page_url'] ?? ''));

		if ($url !== '' && (!filter_var($url, FILTER_VALIDATE_URL) || !preg_match('#^https?://#i', $url))) {
			$errors[] = sprintf('The checkout page URL must start with https:// or http://: %s', $url);
		}

		$settings['page_url']       = mb_substr($url, 0, 500);
		$pageFrequency              = (int)($post['page_frequency'] ?? 604800);
		$settings['page_frequency'] = isset(PageCheck::FREQUENCIES[$pageFrequency]) ? $pageFrequency : 604800;
		$settings['page_external']  = empty($post['page_external']) ? 0 : 1;

		return [$settings, $errors];
	}

	/* ---------- scanning ---------- */

	private static function expandBraces(string $pattern): array {
		if (!preg_match('/\{([^{}]*)\}/', $pattern, $m, PREG_OFFSET_CAPTURE)) {
			return [$pattern];
		}

		$result = [];

		foreach (explode(',', $m[1][0]) as $option) {
			$expanded = substr($pattern, 0, $m[0][1]) . $option . substr($pattern, $m[0][1] + strlen($m[0][0]));
			$result   = array_merge($result, self::expandBraces($expanded));
		}

		return $result;
	}

	private static function patterns(array $settings): array {
		$patterns = [];

		foreach ($settings['exclude'] ?? [] as $pattern) {
			foreach (self::expandBraces($pattern) as $p) {
				$patterns[] = $p;
			}
		}

		return $patterns;
	}

	private static function excluded(string $rel, array $patterns): bool {
		foreach ($patterns as $pattern) {
			if (fnmatch($pattern, $rel, FNM_CASEFOLD)) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Path as stored: relative to the Vvveb folder, or absolute for folders outside it.
	 */
	private static function relative(string $path): string {
		$root = rtrim(DIR_ROOT, DS) . DS;

		if (strncmp($path, $root, strlen($root)) === 0) {
			return str_replace(DS, '/', substr($path, strlen($root)));
		}

		return str_replace(DS, '/', $path);
	}

	private static function inScope(string $rel, array $settings, array $patterns): bool {
		if (self::excluded($rel, $patterns)) {
			return false;
		}

		foreach ($settings['paths'] as $path) {
			$base = self::relative(rtrim($path, DS) . DS . 'x');
			$base = substr($base, 0, -1);

			if ($base === '' || strncmp($rel, $base, strlen($base)) === 0) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Hash every file in the monitored folders.
	 *
	 * @return array [files, unreadable count]
	 */
	public static function collect(array $settings): array {
		$patterns   = self::patterns($settings);
		$dataDir    = realpath(self::dataDir()) ?: self::dataDir();
		$keyFile    = realpath(self::keyFile()) ?: self::keyFile();
		$files      = [];
		$unreadable = 0;

		foreach ($settings['paths'] as $path) {
			if (!is_dir($path)) {
				continue;
			}

			$dir = new \RecursiveDirectoryIterator($path, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::UNIX_PATHS);

			$filter = new \RecursiveCallbackFilterIterator($dir, function ($current) use ($patterns, $dataDir) {
				$pathname = $current->getPathname();

				//never scan our own changing data
				if (strncmp($pathname, rtrim($dataDir, DS), strlen(rtrim($dataDir, DS))) === 0) {
					return false;
				}

				if ($current->isDir() && !$current->isLink()) {
					//skip folders an exclusion already covers, e.g. storage/cache/*
					return !self::excluded(self::relative($pathname) . '/', $patterns);
				}

				return true;
			});

			$iterator = new \RecursiveIteratorIterator($filter, \RecursiveIteratorIterator::LEAVES_ONLY, \RecursiveIteratorIterator::CATCH_GET_CHILD);

			foreach ($iterator as $file) {
				$pathname = $file->getPathname();
				$rel      = self::relative($pathname);

				if (isset($files[$rel]) || $pathname === $keyFile || self::excluded($rel, $patterns)) {
					continue;
				}

				if ($file->isLink()) {
					$files[$rel] = ['h' => 'link:' . hash('sha256', (string)@readlink($pathname)), 's' => 0, 'm' => (int)@lstat($pathname)['mtime'], 'p' => 'link'];

					continue;
				}

				if ($file->isDir()) {
					continue;
				}

				$hash = @hash_file('sha256', $pathname);

				if ($hash === false) {
					$hash = 'unreadable';
					$unreadable++;
				}

				$files[$rel] = [
					'h' => $hash,
					's' => (int)@$file->getSize(),
					'm' => (int)@$file->getMTime(),
					'p' => substr(sprintf('%o', (int)@$file->getPerms()), -4),
				];
			}
		}

		ksort($files, SORT_STRING);

		return [$files, $unreadable];
	}

	public static function compare(array $current, array $baseline, array $settings): array {
		$patterns = self::patterns($settings);
		$changes  = ['new' => [], 'modified' => [], 'deleted' => []];

		foreach ($current as $rel => $file) {
			if (!isset($baseline[$rel])) {
				$changes['new'][] = ['file' => $rel, 'size' => $file['s'], 'mtime' => $file['m']];
			} elseif ($baseline[$rel]['h'] !== $file['h'] || ($baseline[$rel]['p'] ?? '') !== ($file['p'] ?? '')) {
				$old                   = $baseline[$rel];
				$changes['modified'][] = [
					'file'      => $rel,
					'size'      => $file['s'],
					'old_size'  => $old['s'],
					'mtime'     => $file['m'],
					'old_mtime' => $old['m'],
					'content'   => $old['h'] !== $file['h'],
					'perms'     => ($old['p'] ?? '') !== ($file['p'] ?? '') ? ($old['p'] ?? '?') . ' → ' . ($file['p'] ?? '?') : '',
				];
			}
		}

		foreach ($baseline as $rel => $file) {
			//files that are no longer monitored (folder removed or now excluded) are not "deleted"
			if (!isset($current[$rel]) && self::inScope($rel, $settings, $patterns)) {
				$changes['deleted'][] = ['file' => $rel, 'size' => $file['s'], 'mtime' => $file['m']];
			}
		}

		return $changes;
	}

	public static function fingerprint(array $changes, string $integrity = 'ok'): string {
		$parts = [$integrity];

		foreach (['new', 'modified', 'deleted'] as $type) {
			foreach ($changes[$type] as $change) {
				$parts[] = $type . ':' . $change['file'] . ':' . ($change['size'] ?? '') . ':' . ($change['mtime'] ?? '') . ':' . ($change['perms'] ?? '');
			}
		}

		return hash('sha256', implode("\n", $parts));
	}

	/**
	 * Run a scan, save the result and send any email that is due.
	 *
	 * @param string $trigger cron, admin or cli
	 * @param string $by      admin name for manual scans
	 */
	public static function scan(string $trigger = 'cron', string $by = ''): array {
		if (!self::lock()) {
			return ['status' => 'busy', 'message' => 'Another scan is running.'];
		}

		try {
			@set_time_limit(0);
			$start    = microtime(true);
			$loaded   = self::load();
			$settings = self::settings($loaded);

			[$current, $unreadable] = self::collect($settings);

			$baseline  = $loaded['state']['files'] ?? null;
			$integrity = $loaded['integrity'];

			if ($integrity == 'none' || ($integrity == 'ok' && $baseline === null)) {
				$status  = 'no_baseline';
				$changes = ['new' => [], 'modified' => [], 'deleted' => []];
			} else {
				$changes = self::compare($current, (array)$baseline, $settings);
				$status  = ($integrity != 'ok') ? 'tampered' : (array_filter($changes) ? 'changes' : 'clean');
			}

			$result = [
				'time'        => time(),
				'trigger'     => $trigger,
				'by'          => $by,
				'status'      => $status,
				'integrity'   => $integrity,
				'files'       => count($current),
				'unreadable'  => $unreadable,
				'counts'      => array_map('count', $changes),
				'changes'     => array_map(fn ($list) => array_slice($list, 0, self::LIST_LIMIT), $changes),
				'fingerprint' => self::fingerprint($changes, $integrity),
				'duration'    => round(microtime(true) - $start, 2),
				'approved_at' => $loaded['state']['approved_at'] ?? null,
				'approved_by' => $loaded['state']['approved_by'] ?? '',
			];

			//when the signed settings can't be trusted, alert both the stored recipients and the site contact email
			$notifySettings = $settings;

			if ($status == 'tampered') {
				$stored = array_filter(array_map('trim', explode(',', (string)($loaded['state']['settings']['email_to'] ?? ''))), fn ($m) => filter_var($m, FILTER_VALIDATE_EMAIL));

				$notifySettings['email_to'] = implode(', ', array_unique(array_merge(self::recipients(['email_to' => '']), $stored)));
			}

			$result['email'] = self::notify($result, $notifySettings);

			self::writeJson('last-scan.json', $result);
			self::addHistory('scan', $result);

			return $result;
		} finally {
			self::unlock();
		}
	}

	/**
	 * Called by the Vvveb cron job.
	 */
	public static function cronRun(): array {
		$settings = self::settings();

		if (!defined('CLI') && empty($settings['web_cron'])) {
			return ['skipped' => 'Web cron is off: run "php cli.php app module=cron" from the server cron.'];
		}

		$last = self::lastScan();

		if ($last && isset($last['time']) && (time() - $last['time']) < max(0, (int)$settings['frequency'] - 60)) {
			return ['skipped' => 'Not due', 'next' => date('Y-m-d H:i', $last['time'] + (int)$settings['frequency'])];
		}

		$result = self::scan(defined('CLI') ? 'cli' : 'cron');

		return ['status' => $result['status'], 'files' => $result['files'] ?? 0, 'counts' => $result['counts'] ?? [], 'email' => $result['email'] ?? ''];
	}

	/* ---------- admin actions ---------- */

	/**
	 * Accept the current files as the new baseline (also creates the first baseline).
	 *
	 * @param ?string $expected fingerprint of the changes the admin reviewed; refused if files changed since
	 */
	public static function accept(string $by, string $note = '', ?string $expected = null): array {
		if (!self::lock()) {
			return ['ok' => false, 'message' => 'A scan is running, try again in a moment.'];
		}

		try {
			@set_time_limit(0);
			$loaded    = self::load();
			$integrity = $loaded['integrity'];
			$settings  = self::settings($loaded);
			$baseline  = ($integrity == 'none') ? [] : (array)($loaded['state']['files'] ?? []);

			[$current] = self::collect($settings);
			$changes   = self::compare($current, $baseline, $settings);

			if ($expected !== null && !hash_equals(self::fingerprint($changes, $integrity), $expected)) {
				return ['ok' => false, 'message' => 'Files changed since this page was loaded. Review the new scan below before accepting.', 'rescan' => true];
			}

			$key = self::key(true);

			$state = [
				'version'     => self::VERSION,
				'created_at'  => $loaded['state']['created_at'] ?? time(),
				'approved_at' => time(),
				'approved_by' => $by,
				'note'        => $note,
				'settings'    => $settings,
				'files'       => $current,
				//the approved checkout page is kept, unless the old baseline can't be trusted
				'page'        => ($integrity == 'ok') ? ($loaded['state']['page'] ?? null) : null,
			];

			if ($integrity != 'ok' && $integrity != 'none') {
				$state['created_at'] = time();
			}

			self::save($state, $key);

			$counts = array_map('count', $changes);
			$first  = ($integrity == 'none' || empty($loaded['state']['files']));
			$text   = [];

			if ($first) {
				$subject = 'Baseline created';
				$text[]  = sprintf('%s created the file integrity baseline: %d files.', $by, count($current));
			} elseif ($integrity != 'ok') {
				$subject = 'Baseline re-created after an integrity failure';
				$text[]  = sprintf('%s re-created the baseline (%d files) after the old one failed its signature check (%s). Settings were reset to the defaults.', $by, count($current), self::integrityLabel($integrity));
			} else {
				$subject = 'Changes accepted';
				$text[]  = sprintf('%s accepted %d new, %d modified and %d deleted files into the baseline (%d files).', $by, $counts['new'], $counts['modified'], $counts['deleted'], count($current));
			}

			if ($note) {
				$text[] = 'Note: ' . $note;
			}

			if (!$first) {
				$text = array_merge($text, [''], self::changeLines($changes));
			}

			$email = self::sendEmail($subject, $text, $settings);

			$result = [
				'time'        => time(),
				'trigger'     => 'accept',
				'by'          => $by,
				'status'      => 'clean',
				'integrity'   => 'ok',
				'files'       => count($current),
				'unreadable'  => 0,
				'counts'      => ['new' => 0, 'modified' => 0, 'deleted' => 0],
				'changes'     => ['new' => [], 'modified' => [], 'deleted' => []],
				'fingerprint' => self::fingerprint(['new' => [], 'modified' => [], 'deleted' => []]),
				'duration'    => 0,
				'approved_at' => $state['approved_at'],
				'approved_by' => $by,
				'email'       => $email,
			];

			self::writeJson('last-scan.json', $result);
			self::writeJson('alerts.json', ['fingerprint' => '', 'sent_at' => 0] + self::readJson('alerts.json'));
			$event = $first ? 'created' : (($integrity != 'ok') ? 're-created' : 'accepted');
			self::addHistory('accept', ['time' => time(), 'by' => $by, 'note' => $note, 'files' => count($current), 'counts' => $first ? null : $counts, 'status' => $event, 'email' => $email]);

			return ['ok' => true, 'message' => $subject . '.', 'email' => $email];
		} finally {
			self::unlock();
		}
	}

	public static function saveSettings(array $settings, string $by): array {
		if (!self::lock()) {
			return ['ok' => false, 'message' => 'A scan is running, try again in a moment.'];
		}

		try {
			$loaded = self::load();

			if (!in_array($loaded['integrity'], ['ok', 'none'])) {
				return ['ok' => false, 'message' => 'The baseline failed its signature check. Re-create the baseline before changing settings.'];
			}

			$old   = self::settings($loaded);
			$key   = self::key(true);
			$state = $loaded['state'] ?? ['version' => self::VERSION, 'created_at' => time(), 'approved_at' => null, 'approved_by' => '', 'note' => '', 'files' => null];

			$state['settings'] = $settings;
			self::save($state, $key);

			$diff = [];

			foreach ($settings as $name => $value) {
				$before = is_array($old[$name] ?? null) ? implode("\n", $old[$name]) : (string)($old[$name] ?? '');
				$after  = is_array($value) ? implode("\n", $value) : (string)$value;

				if ($before !== $after) {
					$diff[] = sprintf('%s: %s → %s', $name, str_replace("\n", ', ', $before) ?: '(empty)', str_replace("\n", ', ', $after) ?: '(empty)');
				}
			}

			$email = '';

			if ($diff) {
				$email = self::sendEmail('Monitor settings changed', array_merge([sprintf('%s changed the file integrity monitor settings:', $by), ''], $diff), $settings);
				self::addHistory('settings', ['time' => time(), 'by' => $by, 'status' => 'settings', 'changes' => $diff, 'email' => $email]);
			}

			return ['ok' => true, 'message' => $diff ? 'Settings saved.' : 'No settings changed.', 'email' => $email];
		} finally {
			self::unlock();
		}
	}

	/* ---------- history ---------- */

	public static function lastScan(): ?array {
		$last = self::readJson('last-scan.json', null);

		return $last ?: null;
	}

	public static function history(): array {
		return self::readJson('history.json');
	}

	public static function addHistory(string $type, array $entry): void {
		$summary = ['type' => $type] + array_intersect_key($entry, array_flip(['time', 'trigger', 'by', 'status', 'integrity', 'files', 'counts', 'duration', 'email', 'note', 'changes', 'url', 'error', 'items']));

		if ($type == 'scan') {
			unset($summary['changes']);
		}

		$history = self::history();
		array_unshift($history, $summary);
		self::writeJson('history.json', array_slice($history, 0, self::HISTORY_LIMIT));

		//permanent record of every event except routine clean scans
		if ($type != 'scan' || $entry['status'] != 'clean') {
			self::ensureDataDir();
			@file_put_contents(self::dataDir() . 'audit.log', date('c') . ' ' . json_encode($summary, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n", FILE_APPEND | LOCK_EX);
		}
	}

	/* ---------- email ---------- */

	public static function integrityLabel(string $integrity): string {
		return [
			'ok'      => 'signature valid',
			'none'    => 'no baseline',
			'invalid' => 'the baseline file was changed outside the admin page',
			'nokey'   => 'the signing key is missing',
			'corrupt' => 'the baseline file is damaged',
		][$integrity] ?? $integrity;
	}

	private static function changeLines(array $changes): array {
		$lines  = [];
		$labels = ['new' => 'New files', 'modified' => 'Modified files', 'deleted' => 'Deleted files'];

		foreach ($labels as $type => $label) {
			if (!$changes[$type]) {
				continue;
			}

			$lines[] = sprintf('%s (%d):', $label, count($changes[$type]));

			foreach (array_slice($changes[$type], 0, self::EMAIL_LIST_LIMIT) as $change) {
				$line = '  - ' . $change['file'];

				if ($type == 'modified') {
					$extra = [];

					if ($change['content']) {
						$extra[] = sprintf('size %d → %d bytes', $change['old_size'], $change['size']);
					}

					if ($change['perms']) {
						$extra[] = 'permissions ' . $change['perms'];
					}

					$line .= ' (' . implode(', ', $extra) . ', modified ' . date('Y-m-d H:i', $change['mtime']) . ')';
				} elseif ($type == 'new') {
					$line .= sprintf(' (%d bytes, %s)', $change['size'], date('Y-m-d H:i', $change['mtime']));
				}

				$lines[] = $line;
			}

			if (count($changes[$type]) > self::EMAIL_LIST_LIMIT) {
				$lines[] = sprintf('  … and %d more, see the admin page.', count($changes[$type]) - self::EMAIL_LIST_LIMIT);
			}

			$lines[] = '';
		}

		return $lines;
	}

	/**
	 * Decide whether a scan needs an email: alerts (repeated daily while unresolved) and the daily all-clear.
	 */
	private static function notify(array $result, array $settings): string {
		$alerts = self::readJson('alerts.json') + ['fingerprint' => '', 'sent_at' => 0, 'summary_at' => 0];
		$now    = time();

		if ($result['status'] == 'clean') {
			$alerts['fingerprint'] = '';
			$sent                  = 'not needed';

			if (!empty($settings['daily_summary']) && ($now - (int)$alerts['summary_at']) >= self::REMINDER_INTERVAL - 900) {
				$sent = self::sendEmail('All clear', [
					sprintf('No changes. %d files match the baseline approved %s by %s.', $result['files'], $result['approved_at'] ? date('Y-m-d H:i', $result['approved_at']) : '?', $result['approved_by'] ?: '?'),
					'',
					'You get this once a day so you know the monitor is still running. If it stops arriving, check the server cron.',
				], $settings);

				if (strncmp($sent, 'sent', 4) === 0) {
					$alerts['summary_at'] = $now;
				}
			}

			self::writeJson('alerts.json', $alerts);

			return $sent;
		}

		if ($result['fingerprint'] === $alerts['fingerprint'] && ($now - (int)$alerts['sent_at']) < self::REMINDER_INTERVAL) {
			return 'already alerted';
		}

		$reminder = ($result['fingerprint'] === $alerts['fingerprint']);

		if ($result['status'] == 'no_baseline') {
			$subject = 'No baseline';
			$text    = ['There is no approved baseline, so files are not being checked. Open the admin page and create one.'];
		} elseif ($result['status'] == 'tampered') {
			$subject = 'INTEGRITY FAILURE';
			$text    = [
				sprintf('The baseline could not be trusted: %s.', self::integrityLabel($result['integrity'])),
				'This can mean someone with access to the server tried to hide changes. The scan below used the default settings against the unverified baseline.',
				'',
			];
		} else {
			$c       = $result['counts'];
			$subject = sprintf('Changes detected: %d new, %d modified, %d deleted', $c['new'], $c['modified'], $c['deleted']);
			$text    = ['Files changed since the baseline was approved. If you made these changes, accept them on the admin page. If not, investigate now.', ''];
		}

		if ($result['status'] != 'no_baseline') {
			$text = array_merge($text, self::changeLines($result['changes'] + ['new' => [], 'modified' => [], 'deleted' => []]));

			foreach (['new', 'modified', 'deleted'] as $type) {
				if ($result['counts'][$type] > self::LIST_LIMIT) {
					$text[] = sprintf('Only the first %d %s files are stored.', self::LIST_LIMIT, $type);
				}
			}
		}

		$text[] = sprintf('Scan: %s, %d files, %s s.', date('Y-m-d H:i:s', $result['time']), $result['files'], $result['duration']);

		if ($reminder) {
			$subject = 'Reminder: ' . $subject;
		}

		$sent = self::sendEmail($subject, $text, $settings);

		if (strncmp($sent, 'sent', 4) === 0) {
			$alerts['fingerprint'] = $result['fingerprint'];
			$alerts['sent_at']     = $now;
		}

		self::writeJson('alerts.json', $alerts);

		return $sent;
	}

	public static function recipients(array $settings): array {
		$to = array_filter(array_map('trim', explode(',', (string)($settings['email_to'] ?? ''))));

		if (!$to) {
			$site = \Vvveb\siteSettings(defined('SITE_ID') ? SITE_ID : 1);

			if (!empty($site['contact-email'])) {
				$to = [$site['contact-email']];
			}
		}

		return array_values($to);
	}

	public static function siteName(): string {
		//same name from the web and the command line: the site title, then the host name
		$name = '';

		try {
			$site = \Vvveb\siteSettings(defined('SITE_ID') ? SITE_ID : 1);
			$desc = $site['description'] ?? '';
			$name = is_array($desc) ? (string)($desc['title'] ?? (current($desc)['title'] ?? '')) : (string)$desc;
		} catch (\Throwable $e) {
		}

		return $name ?: ($_SERVER['HTTP_HOST'] ?? (string)gethostname());
	}

	/**
	 * Send with the mail method set in Vvveb (config/mail.php: PHP mail or SMTP).
	 */
	public static function sendEmail(string $subject, array $lines, array $settings): string {
		$to = self::recipients($settings);

		if (!$to) {
			return 'failed: no recipient (set one in the monitor settings or the site contact email)';
		}

		$subject = sprintf('[File integrity] %s: %s', self::siteName(), $subject);
		$txt     = implode("\n", $lines) . "\n\n-- \nFile Integrity Monitor " . self::VERSION . ' for Vvveb, ' . self::siteName() . "\n";
		$html    = '<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;line-height:1.5;white-space:pre-wrap">' . htmlspecialchars($txt, ENT_QUOTES, 'UTF-8') . '</div>';

		try {
			$ok = \Vvveb\email($to, $subject, ['html' => $html, 'txt' => $txt], [], ['sender' => 'File Integrity Monitor']);
		} catch (\Throwable $e) {
			\Vvveb\logError('[File integrity monitor] Email failed: ' . $e->getMessage());

			return 'failed: ' . $e->getMessage();
		}

		return $ok ? 'sent to ' . implode(', ', $to) : 'failed: the mail driver returned an error (check Settings > Mail)';
	}
}

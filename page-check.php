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

namespace Vvveb\Plugins\FileIntegrityMonitor;

/**
 * Checkout page check (for PCI DSS 11.6.1 / the SAQ A script-attack criterion).
 *
 * Requests the checkout page over HTTP, as a browser would receive it, and records the security headers and everything
 * that can run or send data: scripts (with SHA-256 of their content and their SRI attribute), inline scripts, inline
 * event handlers, iframes, form targets, stylesheets, <base> and meta CSP. Each check loads the page twice: values
 * that differ between the two loads (nonces, tokens) are treated as per-request and only their presence is compared.
 * The approved snapshot is stored in the signed baseline next to the file hashes.
 */
class PageCheck {
	const FREQUENCIES = [
		0      => 'Off',
		86400  => 'Once a day',
		604800 => 'Once a week',
	];

	const SECURITY_HEADERS = [
		'content-security-policy',
		'content-security-policy-report-only',
		'strict-transport-security',
		'x-frame-options',
		'x-content-type-options',
		'referrer-policy',
		'permissions-policy',
		'cross-origin-opener-policy',
	];

	const DYNAMIC = '(changes on every load)';

	const SOMETIMES = '(only in some loads)';

	const MAX_RESOURCES = 60;

	const MAX_BYTES = 5242880;

	const TIMEOUT = 20;

	const KINDS = [
		'header'       => 'Security header',
		'meta-csp'     => 'Meta CSP',
		'base'         => 'Base URL',
		'script'       => 'Script',
		'script-host'  => 'Script site',
		'inline'       => 'Inline script',
		'handler'      => 'Inline event handler',
		'iframe'       => 'Iframe',
		'frame-host'   => 'Iframe site',
		'form'         => 'Form target',
		'stylesheet'   => 'Stylesheet',
		'count'        => 'Count',
	];

	/* ---------- fetching ---------- */

	private static function userAgent(): string {
		return 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36 VvvebFileIntegrityMonitor/' . Monitor::VERSION;
	}

	/**
	 * GET a URL, following redirects.
	 *
	 * @return array{status: int, headers: array<string, string>, body: string, url: string, error: string}
	 */
	public static function fetch(string $url): array {
		$result = ['status' => 0, 'headers' => [], 'body' => '', 'url' => $url, 'error' => ''];

		if (function_exists('curl_init')) {
			$ch      = curl_init($url);
			$headers = [];

			curl_setopt_array($ch, [
				CURLOPT_RETURNTRANSFER => true,
				CURLOPT_FOLLOWLOCATION => true,
				CURLOPT_MAXREDIRS      => 5,
				CURLOPT_TIMEOUT        => self::TIMEOUT,
				CURLOPT_CONNECTTIMEOUT => 10,
				CURLOPT_USERAGENT      => self::userAgent(),
				CURLOPT_ENCODING       => '',
				CURLOPT_HTTPHEADER     => ['Accept: text/html,application/xhtml+xml,*/*;q=0.8', 'Cache-Control: no-cache'],
				CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
				CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$headers) {
					//a new status line starts the headers of the next response in a redirect chain
					if (stripos($line, 'HTTP/') === 0) {
						$headers = [];
					} elseif (strpos($line, ':') !== false) {
						[$name, $value] = explode(':', $line, 2);
						$name           = strtolower(trim($name));
						$headers[$name] = isset($headers[$name]) ? $headers[$name] . ', ' . trim($value) : trim($value);
					}

					return strlen($line);
				},
				CURLOPT_NOPROGRESS       => false,
				CURLOPT_PROGRESSFUNCTION => fn ($ch, $total, $done) => ($done > self::MAX_BYTES) ? 1 : 0,
			]);

			$body              = curl_exec($ch);
			$result['status']  = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
			$result['url']     = (string)curl_getinfo($ch, CURLINFO_EFFECTIVE_URL);
			$result['headers'] = $headers;

			if ($body === false) {
				$result['error'] = curl_error($ch) ?: 'request failed';
			} else {
				$result['body'] = (string)$body;
			}


			return $result;
		}

		$context = stream_context_create(['http' => [
			'method'          => 'GET',
			'header'          => "User-Agent: " . self::userAgent() . "\r\nAccept: text/html,*/*;q=0.8\r\n",
			'timeout'         => self::TIMEOUT,
			'follow_location' => 1,
			'max_redirects'   => 5,
			'ignore_errors'   => true,
		]]);

		$body = @file_get_contents($url, false, $context, 0, self::MAX_BYTES);

		if ($body === false) {
			$result['error'] = (error_get_last()['message'] ?? 'request failed');

			return $result;
		}

		$result['body'] = $body;

		foreach ($http_response_header ?? [] as $line) {
			if (stripos($line, 'HTTP/') === 0) {
				$result['headers'] = [];
				$result['status']  = (int)(explode(' ', $line)[1] ?? 0);
			} elseif (strpos($line, ':') !== false) {
				[$name, $value]              = explode(':', $line, 2);
				$name                        = strtolower(trim($name));
				$result['headers'][$name]    = isset($result['headers'][$name]) ? $result['headers'][$name] . ', ' . trim($value) : trim($value);

				if ($name == 'location') {
					$result['url'] = self::resolve(trim($value), $result['url']) ?: $result['url'];
				}
			}
		}

		return $result;
	}

	/* ---------- URLs ---------- */

	public static function resolve(string $ref, string $base): ?string {
		$ref = trim(html_entity_decode($ref, ENT_QUOTES | ENT_HTML5));

		if ($ref === '' || preg_match('#^(javascript|data|blob|about|mailto|tel):#i', $ref)) {
			return $ref === '' ? $base : null;
		}

		if (preg_match('#^https?://#i', $ref)) {
			return $ref;
		}

		$b = parse_url($base);

		if (empty($b['scheme']) || empty($b['host'])) {
			return null;
		}

		$origin = $b['scheme'] . '://' . $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');

		if (strncmp($ref, '//', 2) === 0) {
			return $b['scheme'] . ':' . $ref;
		}

		if ($ref[0] == '/') {
			return $origin . $ref;
		}

		if ($ref[0] == '?') {
			return $origin . ($b['path'] ?? '/') . $ref;
		}

		$dir = isset($b['path']) ? preg_replace('#/[^/]*$#', '/', $b['path']) : '/';

		return $origin . $dir . $ref;
	}

	private static function sameSite(string $url, string $page): bool {
		$a = parse_url($url);
		$b = parse_url($page);

		return strtolower($a['host'] ?? '') === strtolower($b['host'] ?? '');
	}

	/**
	 * How a URL is shown and keyed: path for this site, host + path for others. The query is kept apart.
	 */
	private static function label(string $url, string $page): array {
		$u     = parse_url($url);
		$path  = ($u['path'] ?? '/');
		$query = $u['query'] ?? '';

		if (self::sameSite($url, $page)) {
			return [$path, $query, ''];
		}

		$host = strtolower($u['host'] ?? '');

		return [$host . (isset($u['port']) ? ':' . $u['port'] : '') . $path, $query, $host];
	}

	private static function normaliseHeader(string $value): string {
		//nonces and report tokens change on every response
		$value = preg_replace("/'nonce-[^']+'/", "'nonce-…'", $value);

		return trim(preg_replace('/\s+/', ' ', $value));
	}

	private static function short(string $text, int $length = 70): string {
		$text = trim(preg_replace('/\s+/', ' ', $text));

		return mb_strlen($text) > $length ? mb_substr($text, 0, $length) . '…' : $text;
	}

	/* ---------- one load of the page ---------- */

	/**
	 * @return array{ok: bool, error: string, status: int, url: string, items: array<string, string>}
	 */
	public static function snapshot(string $url, bool $external): array {
		$page = self::fetch($url);
		$out  = ['ok' => false, 'error' => '', 'status' => $page['status'], 'url' => $page['url'], 'items' => []];

		if ($page['error']) {
			$out['error'] = 'Could not load the page: ' . $page['error'];

			return $out;
		}

		if ($page['status'] != 200) {
			$out['error'] = sprintf('The page returned HTTP %d.', $page['status']);

			return $out;
		}

		$wanted = parse_url($url, PHP_URL_PATH) ?: '/';
		$got    = parse_url($page['url'], PHP_URL_PATH) ?: '/';

		if (rtrim($wanted, '/') !== rtrim($got, '/')) {
			$out['error'] = sprintf('The page redirected to %s instead of showing the checkout. Is the product in the URL still for sale and in stock?', $page['url']);

			return $out;
		}

		$items = [];

		foreach (self::SECURITY_HEADERS as $name) {
			$items['header:' . $name] = isset($page['headers'][$name]) ? self::normaliseHeader($page['headers'][$name]) : '(not sent)';
		}

		$dom = new \DOMDocument();
		$old = libxml_use_internal_errors(true);
		$dom->loadHTML('<?xml encoding="UTF-8">' . $page['body'], LIBXML_NONET | LIBXML_COMPACT);
		libxml_clear_errors();
		libxml_use_internal_errors($old);

		$base = $page['url'];

		foreach ($dom->getElementsByTagName('base') as $el) {
			if (trim($el->getAttribute('href')) !== '') {
				$items['base:' . $el->getAttribute('href')] = '';
				$base                                       = self::resolve($el->getAttribute('href'), $page['url']) ?: $base;
			}
		}

		foreach ($dom->getElementsByTagName('meta') as $el) {
			if (strtolower($el->getAttribute('http-equiv')) == 'content-security-policy') {
				$items['meta-csp:content-security-policy'] = self::normaliseHeader($el->getAttribute('content'));
			}
		}

		$fetched  = 0;
		$scripts  = ['site' => 0, 'other' => 0, 'inline' => 0];
		$inlineNo = 0;

		$addScript = function ($src, $integrity, $kind) use (&$items, &$fetched, &$scripts, $base, $page, $external) {
			$abs = self::resolve($src, $base);

			if (!$abs) {
				$items[$kind . ':' . self::short($src)] = 'not a web address';

				return;
			}

			[$label, $query, $host] = self::label($abs, $page['url']);
			$same                   = ($host === '');
			$scripts[$same ? 'site' : 'other']++;

			if (!$same) {
				$items['script-host:' . $host] = '';
			}

			if ($same || $external) {
				if ($fetched++ < self::MAX_RESOURCES) {
					$res   = self::fetch($abs);
					$value = $res['error'] ? 'not loaded: ' . self::short($res['error'], 40) : ($res['status'] == 200 ? 'sha256 ' . hash('sha256', $res['body']) : 'HTTP ' . $res['status']);
				} else {
					$value = 'not loaded: too many scripts';
				}
			} else {
				$value = 'other site, not loaded';
			}

			$value .= ' · ' . ($integrity ? 'SRI ' . $integrity : 'no SRI');

			if ($query !== '') {
				$value .= ' · ?' . self::short($query, 60);
			}

			$items[$kind . ':' . $label] = $value;
		};

		//CSP nonces change on every response: blank them inside inline scripts too (e.g. a config holding the nonce for a
		//loader), so the rest of the script can still be fingerprinted
		$nonces = [];
		$xpathN = new \DOMXPath($dom);

		foreach ($xpathN->query('//@nonce | //@data-csp-nonce') as $attr) {
			$nonces[] = $attr->nodeValue;
		}

		foreach (['content-security-policy', 'content-security-policy-report-only'] as $name) {
			if (isset($page['headers'][$name]) && preg_match_all("/'nonce-([^']+)'/", $page['headers'][$name], $m)) {
				$nonces = array_merge($nonces, $m[1]);
			}
		}

		$nonces = array_values(array_unique(array_filter($nonces, fn ($n) => strlen((string)$n) >= 8)));

		foreach ($dom->getElementsByTagName('script') as $el) {
			if ($el->hasAttribute('src')) {
				$addScript($el->getAttribute('src'), $el->getAttribute('integrity'), 'script');
			} else {
				$code = trim(preg_replace('/\s+/', ' ', $nonces ? str_replace($nonces, 'nonce-…', $el->textContent) : $el->textContent));

				if ($code === '') {
					continue;
				}

				$type = $el->getAttribute('type');
				$inlineNo++;
				$scripts['inline']++;
				$items['inline:#' . $inlineNo . ($type ? ' (' . $type . ')' : '')] = substr(hash('sha256', $code), 0, 16) . ' · ' . self::short($code, 60);
			}
		}

		foreach ($dom->getElementsByTagName('link') as $el) {
			$rel  = strtolower($el->getAttribute('rel'));
			$href = $el->getAttribute('href');

			if (!$href) {
				continue;
			}

			if ($rel == 'modulepreload' || ($rel == 'preload' && strtolower($el->getAttribute('as')) == 'script')) {
				$addScript($href, $el->getAttribute('integrity'), 'script');
			} elseif (strpos($rel, 'stylesheet') !== false) {
				$abs = self::resolve($href, $base);

				if ($abs) {
					[$label, $query, $host] = self::label($abs, $page['url']);
					$items['stylesheet:' . $label] = $el->getAttribute('integrity') ? 'SRI ' . $el->getAttribute('integrity') : '';
				}
			}
		}

		foreach (['iframe', 'frame', 'object', 'embed'] as $tag) {
			foreach ($dom->getElementsByTagName($tag) as $el) {
				$src = $el->getAttribute($tag == 'object' ? 'data' : 'src');

				if (!$src) {
					continue;
				}

				$abs = self::resolve($src, $base);

				if ($abs) {
					[$label, $query, $host] = self::label($abs, $page['url']);
					$items['iframe:' . $label] = $tag;

					if ($host) {
						$items['frame-host:' . $host] = '';
					}
				}
			}
		}

		foreach ($dom->getElementsByTagName('form') as $el) {
			$abs = self::resolve($el->getAttribute('action'), $page['url']);

			if ($abs) {
				[$label] = self::label($abs, $page['url']);
				$items['form:' . $label] = strtoupper($el->getAttribute('method') ?: 'get');
			}
		}

		//inline event handlers (onclick, onsubmit…) run code too
		$xpath = new \DOMXPath($dom);

		foreach ($xpath->query('//@*[starts-with(name(), "on")]') as $attr) {
			$items['handler:' . strtolower($attr->nodeName) . '="' . self::short($attr->nodeValue, 80) . '"'] = '';
		}

		$items['count:scripts on this site']   = (string)$scripts['site'];
		$items['count:scripts from other sites'] = (string)$scripts['other'];
		$items['count:inline scripts']         = (string)$scripts['inline'];

		ksort($items, SORT_STRING);

		$out['ok']    = true;
		$out['items'] = $items;

		return $out;
	}

	/**
	 * Load the page twice and keep what's stable.
	 */
	public static function check(array $settings): array {
		$start = microtime(true);
		$url   = $settings['page_url'];
		$a     = self::snapshot($url, !empty($settings['page_external']));

		if (!$a['ok']) {
			return $a + ['dynamic' => [], 'duration' => round(microtime(true) - $start, 2)];
		}

		$b = self::snapshot($url, !empty($settings['page_external']));

		if (!$b['ok']) {
			return $b + ['dynamic' => [], 'duration' => round(microtime(true) - $start, 2)];
		}

		$items   = [];
		$dynamic = [];

		foreach ($a['items'] + $b['items'] as $key => $value) {
			if (isset($a['items'][$key], $b['items'][$key])) {
				$items[$key] = ($a['items'][$key] === $b['items'][$key]) ? $b['items'][$key] : self::DYNAMIC;
			} else {
				//in one load only: still reported as new unless approved as intermittent, so a script served to some
				//visitors only can't slip through
				$items[$key] = self::SOMETIMES;
			}

			if (in_array($items[$key], [self::DYNAMIC, self::SOMETIMES], true)) {
				$dynamic[] = $key;
			}
		}

		ksort($items, SORT_STRING);

		return ['ok' => true, 'error' => '', 'status' => $b['status'], 'url' => $b['url'], 'items' => $items, 'dynamic' => $dynamic, 'duration' => round(microtime(true) - $start, 2)];
	}

	public static function diff(array $approved, array $current): array {
		$diff = ['added' => [], 'changed' => [], 'removed' => []];

		foreach ($current as $key => $value) {
			if (!array_key_exists($key, $approved)) {
				$diff['added'][$key] = $value;
			} elseif ($approved[$key] !== $value && !in_array($approved[$key], [self::DYNAMIC, self::SOMETIMES], true)) {
				$diff['changed'][$key] = [$approved[$key], $value];
			} elseif ($approved[$key] === self::DYNAMIC && !in_array($value, [self::DYNAMIC, self::SOMETIMES], true)) {
				//used to vary on every load, now stable (e.g. after an update): approve it once so its content is checked
				$diff['changed'][$key] = [$approved[$key], $value];
			}
		}

		foreach ($approved as $key => $value) {
			//approved as intermittent: absence is expected
			if (!array_key_exists($key, $current) && $value !== self::SOMETIMES) {
				$diff['removed'][$key] = $value;
			}
		}

		return $diff;
	}

	private static function fingerprint(array $diff, string $status, string $error = ''): string {
		return hash('sha256', $status . "\n" . $error . "\n" . json_encode($diff, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
	}

	public static function kindLabel(string $key): array {
		[$kind, $name] = array_pad(explode(':', $key, 2), 2, '');

		return [self::KINDS[$kind] ?? $kind, $name];
	}

	/* ---------- running ---------- */

	public static function last(): ?array {
		return Monitor::readJson('page-check.json', null) ?: null;
	}

	/**
	 * @param string $trigger cron, cli or admin
	 */
	public static function run(string $trigger = 'cron', string $by = ''): array {
		if (!Monitor::lock()) {
			return ['status' => 'busy', 'message' => 'A scan is running, try again in a moment.'];
		}

		try {
			@set_time_limit(0);
			$loaded   = Monitor::load();
			$settings = Monitor::settings($loaded);

			if (!in_array($loaded['integrity'], ['ok', 'none'])) {
				return ['status' => 'tampered', 'message' => 'The baseline failed its signature check. Re-create it on the Status tab first.'];
			}

			if (empty($settings['page_url'])) {
				return ['status' => 'off', 'message' => 'Set the checkout page URL in Settings first.'];
			}

			$check    = self::check($settings);
			$approved = $loaded['state']['page'] ?? null;
			$diff     = ['added' => [], 'changed' => [], 'removed' => []];

			if (!$check['ok']) {
				$status = 'error';
			} elseif (!$approved) {
				$status = 'no_baseline';
				$diff   = self::diff([], $check['items']);
			} else {
				$diff   = self::diff($approved['items'] ?? [], $check['items']);
				$status = array_filter($diff) ? 'changes' : 'clean';
			}

			//a different URL from the approved one means the snapshot isn't comparable
			if ($approved && $check['ok'] && ($approved['url'] ?? '') !== $settings['page_url']) {
				$status = 'changes';
			}

			$result = [
				'time'        => time(),
				'trigger'     => $trigger,
				'by'          => $by,
				'status'      => $status,
				'url'         => $settings['page_url'],
				'final_url'   => $check['url'] ?? '',
				'http'        => $check['status'] ?? 0,
				'error'       => $check['error'] ?? '',
				'items'       => $check['items'] ?? [],
				'dynamic'     => $check['dynamic'] ?? [],
				'diff'        => $diff,
				'counts'      => array_map('count', $diff),
				'fingerprint' => self::fingerprint($diff, $status, (string)($check['error'] ?? '')),
				'duration'    => $check['duration'] ?? 0,
				'approved_at' => $approved['approved_at'] ?? null,
				'approved_by' => $approved['approved_by'] ?? '',
				'approved_url'=> $approved['url'] ?? '',
			];

			$result['email'] = self::notify($result, $settings);

			Monitor::writeJson('page-check.json', $result);
			Monitor::addHistory('page', ['time' => $result['time'], 'trigger' => $trigger, 'by' => $by, 'status' => $status, 'url' => $result['url'], 'error' => $result['error'], 'counts' => $result['counts'], 'items' => count($result['items']), 'duration' => $result['duration'], 'email' => $result['email']]);

			return $result;
		} finally {
			Monitor::unlock();
		}
	}

	public static function cronRun(): array {
		$settings = Monitor::settings();

		if (empty($settings['page_url']) || empty($settings['page_frequency'])) {
			return ['skipped' => 'Checkout page check is off'];
		}

		if (!defined('CLI') && empty($settings['web_cron'])) {
			return ['skipped' => 'Web cron is off: run "php cli.php app module=cron" from the server cron.'];
		}

		$last = self::last();

		if ($last && isset($last['time']) && (time() - $last['time']) < max(0, (int)$settings['page_frequency'] - 900)) {
			return ['skipped' => 'Not due', 'next' => date('Y-m-d H:i', $last['time'] + (int)$settings['page_frequency'])];
		}

		$result = self::run(defined('CLI') ? 'cli' : 'cron');

		return ['status' => $result['status'], 'items' => is_array($result['items'] ?? null) ? count($result['items']) : 0, 'counts' => $result['counts'] ?? [], 'error' => $result['error'] ?? '', 'email' => $result['email'] ?? ''];
	}

	/**
	 * Approve the checkout page as it is now. Refused if it changed since the check the admin reviewed.
	 */
	public static function accept(string $by, string $note, string $expected): array {
		if (!Monitor::lock()) {
			return ['ok' => false, 'message' => 'A scan is running, try again in a moment.'];
		}

		try {
			$loaded   = Monitor::load();
			$settings = Monitor::settings($loaded);

			if (!in_array($loaded['integrity'], ['ok', 'none'])) {
				return ['ok' => false, 'message' => 'The baseline failed its signature check. Re-create it on the Status tab first.'];
			}

			if (empty($settings['page_url'])) {
				return ['ok' => false, 'message' => 'Set the checkout page URL in Settings first.'];
			}

			$check = self::check($settings);

			if (!$check['ok']) {
				return ['ok' => false, 'message' => $check['error'], 'recheck' => true];
			}

			$approved = $loaded['state']['page'] ?? null;
			$diff     = self::diff($approved['items'] ?? [], $check['items']);
			$status   = $approved ? ((array_filter($diff) || ($approved['url'] ?? '') !== $settings['page_url']) ? 'changes' : 'clean') : 'no_baseline';

			if (!hash_equals(self::fingerprint($diff, $status), $expected)) {
				return ['ok' => false, 'message' => 'The checkout page changed since it was last checked. Review the new check below before approving.', 'recheck' => true];
			}

			$key   = Monitor::key(true);
			$state = $loaded['state'] ?? ['version' => Monitor::VERSION, 'created_at' => time(), 'approved_at' => null, 'approved_by' => '', 'note' => '', 'settings' => $settings, 'files' => null];

			$state['page'] = [
				'url'         => $settings['page_url'],
				'items'       => $check['items'],
				'approved_at' => time(),
				'approved_by' => $by,
				'note'        => $note,
			];

			Monitor::save($state, $key);

			$first   = !$approved;
			$subject = $first ? 'Checkout page approved' : 'Checkout page changes accepted';
			$lines   = [sprintf('%s %s the checkout page %s (%d items).', $by, $first ? 'approved' : 'accepted changes to', $settings['page_url'], count($check['items']))];

			if ($note) {
				$lines[] = 'Note: ' . $note;
			}

			if (!$first) {
				$lines = array_merge($lines, [''], self::diffLines($diff));
			}

			$email = Monitor::sendEmail($subject, $lines, $settings);

			$result = [
				'time'         => time(),
				'trigger'      => 'accept',
				'by'           => $by,
				'status'       => 'clean',
				'url'          => $settings['page_url'],
				'final_url'    => $check['url'],
				'http'         => $check['status'],
				'error'        => '',
				'items'        => $check['items'],
				'dynamic'      => $check['dynamic'],
				'diff'         => ['added' => [], 'changed' => [], 'removed' => []],
				'counts'       => ['added' => 0, 'changed' => 0, 'removed' => 0],
				'fingerprint'  => self::fingerprint(['added' => [], 'changed' => [], 'removed' => []], 'clean'),
				'duration'     => $check['duration'],
				'approved_at'  => time(),
				'approved_by'  => $by,
				'approved_url' => $settings['page_url'],
				'email'        => $email,
			];

			Monitor::writeJson('page-check.json', $result);

			$alerts         = Monitor::readJson('alerts.json');
			$alerts['page'] = ['fingerprint' => '', 'sent_at' => 0, 'summary_at' => $alerts['page']['summary_at'] ?? 0];
			Monitor::writeJson('alerts.json', $alerts);

			Monitor::addHistory('page-accept', ['time' => time(), 'by' => $by, 'note' => $note, 'status' => $first ? 'approved' : 'accepted', 'url' => $settings['page_url'], 'counts' => array_map('count', $diff), 'items' => count($check['items']), 'email' => $email]);

			return ['ok' => true, 'message' => $subject . '.', 'email' => $email];
		} finally {
			Monitor::unlock();
		}
	}

	/* ---------- email ---------- */

	public static function diffLines(array $diff): array {
		$lines  = [];
		$titles = ['added' => 'Added', 'changed' => 'Changed', 'removed' => 'Removed'];

		foreach ($titles as $type => $title) {
			if (empty($diff[$type])) {
				continue;
			}

			$lines[] = sprintf('%s (%d):', $title, count($diff[$type]));

			foreach (array_slice($diff[$type], 0, 100, true) as $key => $value) {
				[$kind, $name] = self::kindLabel($key);

				if ($type == 'changed') {
					$lines[] = sprintf('  - %s: %s', $kind, $name);
					$lines[] = '      was: ' . ($value[0] === '' ? '(present)' : $value[0]);
					$lines[] = '      now: ' . ($value[1] === '' ? '(present)' : $value[1]);
				} else {
					$lines[] = sprintf('  - %s: %s%s', $kind, $name, $value !== '' ? ' (' . $value . ')' : '');
				}
			}

			if (count($diff[$type]) > 100) {
				$lines[] = sprintf('  … and %d more, see the admin page.', count($diff[$type]) - 100);
			}

			$lines[] = '';
		}

		return $lines;
	}

	private static function notify(array $result, array $settings): string {
		$alerts = Monitor::readJson('alerts.json');
		$state  = ($alerts['page'] ?? []) + ['fingerprint' => '', 'sent_at' => 0, 'summary_at' => 0];
		$now    = time();

		if ($result['status'] == 'clean') {
			$state['fingerprint'] = '';
			$sent                 = 'not needed';

			if (!empty($settings['daily_summary']) && ($now - (int)$state['summary_at']) >= Monitor::REMINDER_INTERVAL - 900) {
				$sent = Monitor::sendEmail('Checkout page unchanged', [
					sprintf('The checkout page %s matches the version approved %s by %s: %d items checked (security headers, scripts and their SHA-256, inline scripts and handlers, iframes, forms).', $result['url'], $result['approved_at'] ? date('Y-m-d H:i', $result['approved_at']) : '?', $result['approved_by'] ?: '?', count($result['items'])),
				], $settings);

				if (strncmp($sent, 'sent', 4) === 0) {
					$state['summary_at'] = $now;
				}
			}
		} elseif ($result['fingerprint'] === $state['fingerprint'] && ($now - (int)$state['sent_at']) < Monitor::REMINDER_INTERVAL) {
			return 'already alerted';
		} else {
			$reminder = ($result['fingerprint'] === $state['fingerprint']);

			if ($result['status'] == 'error') {
				$subject = 'Checkout page check failed';
				$lines   = [
					'The checkout page check could not run: ' . $result['error'],
					'',
					'Until it runs, changes to the payment page are not being detected. Check the URL in the monitor settings, and that the server can reach the site (a firewall or Imunify360 may need to allow the server\'s own IP).',
				];
			} elseif ($result['status'] == 'no_baseline') {
				$subject = 'Checkout page not approved yet';
				$lines   = [sprintf('The checkout page %s is being checked, but no version has been approved. Review it on the admin page (Checkout page tab) and approve it.', $result['url'])];
			} else {
				$c       = $result['counts'];
				$subject = sprintf('CHECKOUT PAGE CHANGED: %d added, %d changed, %d removed', $c['added'], $c['changed'], $c['removed']);
				$lines   = [
					sprintf('The checkout page %s is different from the approved version. A new or changed script on the payment page can be a card skimmer: if you didn\'t make this change, investigate now.', $result['url']),
					'',
				];

				if (($result['approved_url'] ?? '') && $result['approved_url'] !== $result['url']) {
					$lines[] = sprintf('The checked URL changed from %s to %s.', $result['approved_url'], $result['url']);
					$lines[] = '';
				}

				$lines = array_merge($lines, self::diffLines($result['diff']));
			}

			$lines[] = sprintf('Checked: %s, %s s.', date('Y-m-d H:i:s', $result['time']), $result['duration']);

			$sent = Monitor::sendEmail(($reminder ? 'Reminder: ' : '') . $subject, $lines, $settings);

			if (strncmp($sent, 'sent', 4) === 0) {
				$state['fingerprint'] = $result['fingerprint'];
				$state['sent_at']     = $now;
			}
		}

		$alerts['page'] = $state;
		Monitor::writeJson('alerts.json', $alerts);

		return $sent;
	}
}

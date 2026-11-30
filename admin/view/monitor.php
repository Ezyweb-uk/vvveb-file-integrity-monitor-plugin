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

// Admin page body, included by admin/template/monitor.tpl ($this is the Vvveb View).

if (!defined('V_VERSION') || empty($this->fim)) {
	exit;
}

$fim      = $this->fim;
$e        = fn ($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
$t        = fn ($s) => $e(\Vvveb\__($s));
$date     = fn ($ts) => $ts ? date('Y-m-d H:i:s', (int)$ts) : '—';
$icon     = fn ($name, $class = '') => '<svg class="svg-icon ' . $class . '" aria-hidden="true"><use href="/admin/default/img/icons.svg#' . $name . '"></use></svg>';
$last     = $fim['last'];
$settings = $fim['settings'];
$posted   = $this->postedSettings ?? null;
$tab      = $this->tab ?? 'status';
$url      = $fim['adminPath'] . 'index.php?module=plugins/file-integrity-monitor/monitor';
$status   = $last['status'] ?? null;

//signature problems found now take priority over the last stored scan
if (!in_array($fim['integrity'], ['ok', 'none'])) {
	$status = 'tampered';
} elseif ($fim['integrity'] == 'none' || $fim['state']['files'] === null) {
	$status = 'no_baseline';
}

$hidden = function ($action) use ($e, $fim) {
	return '<input type="hidden" name="action" value="' . $e($action) . '"><input type="hidden" name="csrf" value="' . $e($fim['csrf']) . '">';
};

$triggers = ['cron' => 'Web cron', 'cli' => 'Server cron', 'admin' => 'Manual', 'accept' => 'Accepted'];
$next     = ($last && $fim['settings']['frequency']) ? $last['time'] + $fim['settings']['frequency'] : null;
?>
<style>
	.fim-cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:1rem; margin:1rem 0 1.5rem; }
	.fim-card { border:1px solid var(--bs-border-color); border-radius:.5rem; padding:.9rem 1rem; background:var(--bs-body-bg); }
	.fim-card .fim-label { font-size:.8rem; color:var(--bs-secondary-color); text-transform:uppercase; letter-spacing:.03em; }
	.fim-card .fim-value { font-size:1.35rem; font-weight:600; margin-top:.2rem; }
	.fim-card .fim-sub { font-size:.82rem; color:var(--bs-secondary-color); }
	.fim-table td.fim-file { font-family:var(--bs-font-monospace); font-size:.85rem; word-break:break-all; }
	.fim-pre { font-family:var(--bs-font-monospace); font-size:.85rem; background:var(--bs-tertiary-bg); padding:.6rem .8rem; border-radius:.4rem; word-break:break-all; user-select:all; }
	.fim-tabs { margin-top:.5rem; }
	.fim-wrap { min-height:0 !important; height:auto !important; }
	.fim-settings textarea { font-family:var(--bs-font-monospace); font-size:.85rem; }
	.fim-mono { font-family:var(--bs-font-monospace); font-size:.82rem; word-break:break-all; }
	.fim-diff-added { background:rgba(var(--bs-warning-rgb),.12); }
	.fim-diff-removed, .fim-diff-changed { background:rgba(var(--bs-danger-rgb),.08); }
</style>

<ul class="nav nav-tabs fim-tabs" role="tablist">
	<?php foreach (['status' => 'Files', 'page' => 'Checkout page', 'settings' => 'Settings', 'history' => 'History', 'setup' => 'Cron setup'] as $id => $label) { ?>
	<li class="nav-item" role="presentation">
		<a class="nav-link <?php echo $tab == $id ? 'active' : ''; ?>" data-bs-toggle="tab" href="#fim-<?php echo $id; ?>" role="tab"><?php echo $t($label); ?></a>
	</li>
	<?php } ?>
</ul>

<div class="tab-content pt-3">

<!-- STATUS -->
<div class="tab-pane <?php echo $tab == 'status' ? 'active show' : ''; ?>" id="fim-status" role="tabpanel">

	<?php if ($status == 'tampered') { ?>
	<div class="alert alert-danger">
		<h5 class="alert-heading"><?php echo $icon('alert-triangle', 'me-1') . $t('Integrity failure'); ?></h5>
		<p class="mb-2"><?php echo $t('The baseline can\'t be trusted:'); ?> <strong><?php echo $e(\Vvveb\Plugins\FileIntegrityMonitor\Monitor::integrityLabel($fim['integrity'])); ?></strong>.
		<?php echo $t('Someone with access to the server may have tried to hide changes. Scans use the default settings until you re-create the baseline.'); ?></p>
		<p class="mb-0"><?php echo $t('Check the changes below (and the server, e.g. with Imunify360) before re-creating the baseline.'); ?></p>
	</div>
	<?php } elseif ($status == 'no_baseline') { ?>
	<div class="alert alert-warning">
		<h5 class="alert-heading"><?php echo $t('No baseline yet'); ?></h5>
		<p><?php echo $t('Files are not being checked until you create a baseline. Make sure the site is clean first (e.g. a fresh Imunify360 scan), then review the settings and create it.'); ?></p>
		<form method="post" action="<?php echo $e($url); ?>" onsubmit="return confirm('<?php echo $t('Record the current files as the trusted baseline?'); ?>')">
			<?php echo $hidden('accept'); ?>
			<input type="hidden" name="fingerprint" value="initial">
			<div class="mb-2" style="max-width:600px">
				<input type="text" name="note" class="form-control" maxlength="500" placeholder="<?php echo $t('Note (optional), e.g. Initial baseline after Vvveb 1.0.9.0 update'); ?>">
			</div>
			<button type="submit" class="btn btn-primary btn-icon"><?php echo $icon('circle-check'); ?> <span><?php echo $t('Create baseline'); ?></span></button>
		</form>
	</div>
	<?php } elseif ($status == 'changes') { ?>
	<div class="alert alert-warning">
		<h5 class="alert-heading"><?php echo $icon('alert-triangle', 'me-1') . $t('Changes detected: review required'); ?></h5>
		<p class="mb-0"><?php echo $t('If you made these changes (an update, a theme edit, a plugin install), accept them below. If not, investigate before accepting.'); ?></p>
	</div>
	<?php } elseif ($status == 'clean') { ?>
	<div class="alert alert-success">
		<?php echo $icon('circle-check', 'me-1'); ?> <strong><?php echo $t('All clear.'); ?></strong>
		<?php echo $t('Every monitored file matches the baseline.'); ?>
	</div>
	<?php } elseif (!$last) { ?>
	<div class="alert alert-info"><?php echo $t('No scan has run yet.'); ?></div>
	<?php } ?>

	<div class="fim-cards">
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Last scan'); ?></div>
			<div class="fim-value"><?php echo $last ? $e(date('d M H:i', $last['time'])) : '—'; ?></div>
			<div class="fim-sub"><?php echo $last ? $t($triggers[$last['trigger']] ?? $last['trigger']) . ($last['by'] ? ' · ' . $e(strtok($last['by'], ' ')) : '') . ' · ' . $e($last['duration']) . ' s' : $t('Never'); ?></div>
		</div>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Files monitored'); ?></div>
			<div class="fim-value"><?php echo $last ? number_format($last['files']) : '—'; ?></div>
			<div class="fim-sub"><?php echo ($last['unreadable'] ?? 0) ? $e($last['unreadable']) . ' ' . $t('unreadable') : $t('SHA-256'); ?></div>
		</div>
		<?php foreach (['new' => ['New', 'warning'], 'modified' => ['Modified', 'danger'], 'deleted' => ['Deleted', 'danger']] as $type => [$label, $color]) {
			$n = $last['counts'][$type] ?? 0; ?>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t($label); ?></div>
			<div class="fim-value <?php echo $n ? 'text-' . $color : 'text-success'; ?>"><?php echo $last ? number_format($n) : '—'; ?></div>
		</div>
		<?php } ?>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Baseline approved'); ?></div>
			<div class="fim-value"><?php echo $fim['state']['approved_at'] ? $e(date('d M Y', $fim['state']['approved_at'])) : '—'; ?></div>
			<div class="fim-sub"><?php echo $e(strtok((string)$fim['state']['approved_by'], ' ') ?: ''); ?><?php echo $fim['state']['files'] !== null ? ' · ' . number_format($fim['state']['files']) . ' ' . $t('files') : ''; ?></div>
		</div>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Signature'); ?></div>
			<div class="fim-value <?php echo $fim['integrity'] == 'ok' ? 'text-success' : ($fim['integrity'] == 'none' ? '' : 'text-danger'); ?>"><?php echo $fim['integrity'] == 'ok' ? $t('Valid') : ($fim['integrity'] == 'none' ? '—' : $t('Failed')); ?></div>
			<div class="fim-sub">HMAC-SHA256</div>
		</div>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Next scan'); ?></div>
			<div class="fim-value"><?php echo $next ? $e(date('d M H:i', max($next, time()))) : '—'; ?></div>
			<div class="fim-sub"><?php echo $t(\Vvveb\Plugins\FileIntegrityMonitor\Monitor::FREQUENCIES[$settings['frequency']] ?? ''); ?></div>
		</div>
	</div>

	<form method="post" action="<?php echo $e($url); ?>" class="mb-4">
		<?php echo $hidden('scan'); ?>
		<button type="submit" class="btn btn-outline-primary btn-icon"><?php echo $icon('refresh'); ?> <span><?php echo $t('Run scan now'); ?></span></button>
		<span class="text-muted small ms-2"><?php echo $t('Alerts go to'); ?> <?php echo $e(implode(', ', $fim['recipients']) ?: \Vvveb\__('nobody: set an email in Settings')); ?>, <?php echo $t('sent by'); ?> <strong><?php echo $e($fim['mailDriver'] == 'smtp' ? 'SMTP' : 'PHP mail'); ?></strong> <?php echo $t('(Vvveb mail settings).'); ?></span>
	</form>

	<?php if ($last && in_array($status, ['changes', 'tampered'])) {
		$labels = ['new' => 'New files', 'modified' => 'Modified files', 'deleted' => 'Deleted files'];

		foreach ($labels as $type => $label) {
			$list = $last['changes'][$type] ?? [];

			if (!$list) {
				continue;
			} ?>
		<h5 class="mt-3"><?php echo $t($label); ?> <span class="badge bg-secondary"><?php echo number_format($last['counts'][$type]); ?></span></h5>
		<div class="table-responsive fim-wrap">
		<table class="table table-sm table-striped fim-table align-middle">
			<thead><tr>
				<th><?php echo $t('File'); ?></th>
				<?php if ($type == 'modified') { ?>
				<th class="text-end"><?php echo $t('Size'); ?></th><th><?php echo $t('Changed'); ?></th><th><?php echo $t('Modified time'); ?></th>
				<?php } else { ?>
				<th class="text-end"><?php echo $t('Size'); ?></th><th><?php echo $t('Modified time'); ?></th>
				<?php } ?>
			</tr></thead>
			<tbody>
			<?php foreach ($list as $c) { ?>
				<tr>
					<td class="fim-file"><?php echo $e($c['file']); ?></td>
					<?php if ($type == 'modified') { ?>
					<td class="text-end text-nowrap"><?php echo $e(number_format($c['old_size'])) . ' → ' . $e(number_format($c['size'])); ?></td>
					<td class="text-nowrap"><?php echo $c['content'] ? $t('content') : ''; ?><?php echo $c['perms'] ? ($c['content'] ? ', ' : '') . $t('permissions') . ' ' . $e($c['perms']) : ''; ?></td>
					<td class="text-nowrap"><?php echo $e($date($c['mtime'])); ?></td>
					<?php } else { ?>
					<td class="text-end text-nowrap"><?php echo $e(number_format($c['size'])); ?></td>
					<td class="text-nowrap"><?php echo $e($date($c['mtime'])); ?></td>
					<?php } ?>
				</tr>
			<?php } ?>
			</tbody>
		</table>
		</div>
		<?php if ($last['counts'][$type] > count($list)) { ?>
			<p class="text-muted small"><?php echo $e(sprintf(\Vvveb\__('Showing the first %d.'), count($list))); ?></p>
		<?php } ?>
	<?php } ?>

		<div class="card mt-4 mb-4 <?php echo $status == 'tampered' ? 'border-danger' : 'border-success'; ?>">
			<div class="card-body">
				<h5 class="card-title"><?php echo $status == 'tampered' ? $t('Re-create the baseline') : $t('Accept these changes'); ?></h5>
				<p class="card-text small text-muted"><?php echo $status == 'tampered'
					? $t('Records the current files as trusted, signs a new baseline and resets the settings to the defaults. Only do this once you know why the signature failed.')
					: $t('The files are scanned again first. If anything changed since this scan ran, nothing is accepted and the new scan is shown instead.'); ?></p>
				<form method="post" action="<?php echo $e($url); ?>" onsubmit="return confirm('<?php echo $t('Accept the files listed on this page as legitimate?'); ?>')">
					<?php echo $hidden('accept'); ?>
					<input type="hidden" name="fingerprint" value="<?php echo $e($last['fingerprint']); ?>">
					<div class="mb-2" style="max-width:700px">
						<input type="text" name="note" class="form-control" maxlength="500" placeholder="<?php echo $t('Reason (recommended for your PCI records), e.g. Updated Global Payments plugin to 0.12'); ?>">
					</div>
					<button type="submit" class="btn <?php echo $status == 'tampered' ? 'btn-danger' : 'btn-success'; ?> btn-icon"><?php echo $icon('check'); ?> <span><?php echo $status == 'tampered' ? $t('Re-create baseline') : $t('Accept changes and update baseline'); ?></span></button>
				</form>
			</div>
		</div>
	<?php } ?>

	<?php if ($fim['state']['note']) { ?>
		<p class="text-muted small"><?php echo $t('Last approval note'); ?>: <?php echo $e($fim['state']['note']); ?></p>
	<?php } ?>
</div>

<!-- CHECKOUT PAGE -->
<div class="tab-pane <?php echo $tab == 'page' ? 'active show' : ''; ?>" id="fim-page" role="tabpanel">
	<?php
	$pc       = $fim['page'];
	$approved = $fim['pageApproved'];
	$pStatus  = $pc['status'] ?? null;

	if (empty($settings['page_url'])) {
		$pStatus = 'off';
	} elseif ($pc && ($pc['url'] ?? '') !== $settings['page_url']) {
		//URL changed in settings since the last check
		$pStatus = 'stale';
	}

	$kindsOrder = array_keys(\Vvveb\Plugins\FileIntegrityMonitor\PageCheck::KINDS);
	$groupItems = function ($items) use ($kindsOrder) {
		$groups = [];

		foreach ($items as $key => $value) {
			[$kind] = explode(':', $key, 2);
			$groups[$kind][$key] = $value;
		}

		uksort($groups, fn ($a, $b) => array_search($a, $kindsOrder) <=> array_search($b, $kindsOrder));

		return $groups;
	};
	?>
	<p class="text-muted" style="max-width:900px"><?php echo $t('Loads the checkout page the way a browser receives it and compares its security headers, scripts (with a SHA-256 of each file and its SRI), inline scripts and event handlers, iframes and form targets with the version you approved. This is the "payment page as received by the consumer browser" check of PCI DSS 11.6.1. Each check loads the page twice, so values that change on every load (nonces, tokens) don\'t raise alerts.'); ?></p>

	<?php if ($pStatus == 'off') { ?>
	<div class="alert alert-info">
		<?php echo $t('The checkout page check is off. Set the checkout page URL on the Settings tab, e.g.'); ?> <code><?php echo $e($fim['pageSuggest']); ?></code>
		<?php echo $t('(the product ID must be a product that is always for sale and in stock).'); ?>
	</div>
	<?php } else { ?>

	<?php if ($pStatus == 'error') { ?>
	<div class="alert alert-danger">
		<h5 class="alert-heading"><?php echo $icon('alert-triangle', 'me-1') . $t('The check could not run'); ?></h5>
		<p class="mb-0"><?php echo $e($pc['error']); ?></p>
	</div>
	<?php } elseif ($pStatus == 'no_baseline') { ?>
	<div class="alert alert-warning">
		<h5 class="alert-heading"><?php echo $t('Review and approve the checkout page'); ?></h5>
		<p class="mb-0"><?php echo $t('Below is everything found on the checkout page. Check that every script and site is one you expect (your theme, Vvveb, your payment provider), then approve it. Future checks compare against this version.'); ?></p>
	</div>
	<?php } elseif ($pStatus == 'changes') { ?>
	<div class="alert alert-danger">
		<h5 class="alert-heading"><?php echo $icon('alert-triangle', 'me-1') . $t('The checkout page changed'); ?></h5>
		<p class="mb-0"><?php echo $t('A new or changed script on the payment page can be a card skimmer. If you made this change (an update, a new plugin, a theme edit), accept it below. If not, investigate now.'); ?></p>
	</div>
	<?php } elseif ($pStatus == 'clean') { ?>
	<div class="alert alert-success"><?php echo $icon('circle-check', 'me-1'); ?> <strong><?php echo $t('Unchanged.'); ?></strong> <?php echo $t('The checkout page matches the approved version.'); ?></div>
	<?php } elseif ($pStatus == 'stale') { ?>
	<div class="alert alert-info"><?php echo $t('The URL changed in Settings. Run a check to see the page at the new URL.'); ?></div>
	<?php } else { ?>
	<div class="alert alert-info"><?php echo $t('Not checked yet.'); ?></div>
	<?php } ?>

	<div class="fim-cards">
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Last check'); ?></div>
			<div class="fim-value"><?php echo $pc ? $e(date('d M H:i', $pc['time'])) : '—'; ?></div>
			<div class="fim-sub"><?php echo $pc ? $t($triggers[$pc['trigger']] ?? $pc['trigger']) . ' · ' . $e($pc['duration']) . ' s' : ''; ?></div>
		</div>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Items checked'); ?></div>
			<div class="fim-value"><?php echo $pc ? count($pc['items']) : '—'; ?></div>
			<div class="fim-sub"><?php echo $pc ? $e(($pc['items']['count:scripts on this site'] ?? 0) . ' + ' . ($pc['items']['count:scripts from other sites'] ?? 0)) . ' ' . $t('scripts') . ', ' . $e($pc['items']['count:inline scripts'] ?? 0) . ' ' . $t('inline') : ''; ?></div>
		</div>
		<?php foreach (['added' => ['Added', 'warning'], 'changed' => ['Changed', 'danger'], 'removed' => ['Removed', 'danger']] as $type => [$label, $color]) {
			$n = ($pStatus == 'no_baseline') ? 0 : ($pc['counts'][$type] ?? 0); ?>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t($label); ?></div>
			<div class="fim-value <?php echo $n ? 'text-' . $color : 'text-success'; ?>"><?php echo ($pc && $pStatus != 'no_baseline') ? $n : '—'; ?></div>
		</div>
		<?php } ?>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Approved'); ?></div>
			<div class="fim-value"><?php echo $approved ? $e(date('d M Y', $approved['approved_at'])) : '—'; ?></div>
			<div class="fim-sub"><?php echo $approved ? $e(strtok((string)$approved['approved_by'], ' ')) : $t('not yet'); ?></div>
		</div>
		<div class="fim-card">
			<div class="fim-label"><?php echo $t('Next check'); ?></div>
			<div class="fim-value"><?php echo ($pc && $settings['page_frequency']) ? $e(date('d M H:i', max($pc['time'] + $settings['page_frequency'], time()))) : '—'; ?></div>
			<div class="fim-sub"><?php echo $t(\Vvveb\Plugins\FileIntegrityMonitor\PageCheck::FREQUENCIES[$settings['page_frequency']] ?? ''); ?></div>
		</div>
	</div>

	<form method="post" action="<?php echo $e($url); ?>" class="mb-3">
		<?php echo $hidden('pagecheck'); ?>
		<button type="submit" class="btn btn-outline-primary btn-icon"><?php echo $icon('refresh'); ?> <span><?php echo $t('Check checkout page now'); ?></span></button>
		<span class="text-muted small ms-2 fim-mono"><?php echo $e($settings['page_url']); ?></span>
	</form>

	<?php if ($pc && $pStatus == 'changes') {
		$rows = [];

		foreach (['added', 'changed', 'removed'] as $type) {
			foreach ($pc['diff'][$type] ?? [] as $key => $value) {
				$rows[] = [$type, $key, $value];
			}
		} ?>
		<?php if (($pc['approved_url'] ?? '') && $pc['approved_url'] !== $pc['url']) { ?>
			<p><?php echo $t('Checked URL changed from'); ?> <code><?php echo $e($pc['approved_url']); ?></code> <?php echo $t('to'); ?> <code><?php echo $e($pc['url']); ?></code>.</p>
		<?php } ?>
		<?php if ($rows) { ?>
		<h5><?php echo $t('Differences from the approved version'); ?></h5>
		<div class="table-responsive fim-wrap">
		<table class="table table-sm align-middle">
			<thead><tr><th><?php echo $t('Change'); ?></th><th><?php echo $t('Type'); ?></th><th style="min-width:16rem"><?php echo $t('Item'); ?></th><th><?php echo $t('Details'); ?></th></tr></thead>
			<tbody>
			<?php foreach ($rows as [$type, $key, $value]) {
				[$kind, $name] = \Vvveb\Plugins\FileIntegrityMonitor\PageCheck::kindLabel($key); ?>
				<tr class="fim-diff-<?php echo $type; ?>">
					<td><span class="badge bg-<?php echo $type == 'added' ? 'warning text-dark' : 'danger'; ?>"><?php echo $t(ucfirst($type)); ?></span></td>
					<td class="text-nowrap"><?php echo $t($kind); ?></td>
					<td class="fim-mono"><?php echo $e($name); ?></td>
					<td class="fim-mono"><?php echo $type == 'changed'
						? $t('was') . ': ' . $e($value[0] === '' ? '(present)' : $value[0]) . '<br>' . $t('now') . ': ' . $e($value[1] === '' ? '(present)' : $value[1])
						: $e($value); ?></td>
				</tr>
			<?php } ?>
			</tbody>
		</table>
		</div>
		<?php } ?>
	<?php } ?>

	<?php if ($pc && in_array($pStatus, ['changes', 'no_baseline'])) { ?>
	<div class="card mt-3 mb-4 border-success">
		<div class="card-body">
			<h5 class="card-title"><?php echo $pStatus == 'no_baseline' ? $t('Approve this checkout page') : $t('Accept these changes'); ?></h5>
			<p class="card-text small text-muted"><?php echo $t('The page is checked again first. If it changed since this check, nothing is approved and the new check is shown instead.'); ?></p>
			<form method="post" action="<?php echo $e($url); ?>" onsubmit="return confirm('<?php echo $t('Approve the checkout page as listed on this page?'); ?>')">
				<?php echo $hidden('pageaccept'); ?>
				<input type="hidden" name="fingerprint" value="<?php echo $e($pc['fingerprint']); ?>">
				<div class="mb-2" style="max-width:700px">
					<input type="text" name="note" class="form-control" maxlength="500" placeholder="<?php echo $t('Reason, e.g. Reviewed all checkout scripts; PayPal SDK updated'); ?>">
				</div>
				<button type="submit" class="btn btn-success btn-icon"><?php echo $icon('check'); ?> <span><?php echo $pStatus == 'no_baseline' ? $t('Approve checkout page') : $t('Accept changes'); ?></span></button>
			</form>
		</div>
	</div>
	<?php } ?>

	<?php if ($pc && !empty($pc['items'])) { ?>
	<details class="mb-4" <?php echo $pStatus == 'no_baseline' ? 'open' : ''; ?>>
		<summary class="fw-bold mb-2"><?php echo $t('Everything on the checkout page'); ?> (<?php echo count($pc['items']); ?>) <span class="fw-normal text-muted small"><?php echo $t('also your script inventory for PCI DSS 6.4.3'); ?></span></summary>
		<div class="table-responsive fim-wrap">
		<table class="table table-sm table-striped align-middle">
			<thead><tr><th><?php echo $t('Type'); ?></th><th style="min-width:16rem"><?php echo $t('Item'); ?></th><th><?php echo $t('Value'); ?></th></tr></thead>
			<tbody>
			<?php foreach ($groupItems($pc['items']) as $kind => $items) {
				foreach ($items as $key => $value) {
					[$label, $name] = \Vvveb\Plugins\FileIntegrityMonitor\PageCheck::kindLabel($key); ?>
				<tr>
					<td class="text-nowrap"><?php echo $t($label); ?></td>
					<td class="fim-mono"><?php echo $e($name); ?></td>
					<td class="fim-mono small"><?php echo $e($value); ?></td>
				</tr>
			<?php }
			} ?>
			</tbody>
		</table>
		</div>
		<?php if (!empty($pc['dynamic'])) { ?>
		<p class="small text-muted"><?php echo $t('Different between the two loads, so only their presence is compared:'); ?> <span class="fim-mono"><?php echo $e(implode(', ', $pc['dynamic'])); ?></span></p>
		<?php } ?>
	</details>
	<?php } ?>

	<?php if ($approved && $approved['note']) { ?>
		<p class="text-muted small"><?php echo $t('Approval note'); ?>: <?php echo $e($approved['note']); ?></p>
	<?php } ?>
	<?php } ?>
</div>

<!-- SETTINGS -->
<div class="tab-pane <?php echo $tab == 'settings' ? 'active show' : ''; ?>" id="fim-settings" role="tabpanel">
	<?php
	$value = function ($name) use ($posted, $settings) {
		if ($posted !== null && isset($posted[$name])) {
			return $posted[$name];
		}

		return is_array($settings[$name]) ? implode("\n", $settings[$name]) : $settings[$name];
	};
	?>
	<form method="post" action="<?php echo $e($url); ?>" class="fim-settings" style="max-width:900px">
		<?php echo $hidden('settings'); ?>

		<div class="mb-3">
			<label class="form-label fw-bold" for="fim-paths"><?php echo $t('Folders to monitor'); ?></label>
			<textarea class="form-control" id="fim-paths" name="settings[paths]" rows="3"><?php echo $e($value('paths')); ?></textarea>
			<div class="form-text"><?php echo $t('One absolute path per line. The Vvveb folder is'); ?> <code><?php echo $e($fim['root']); ?></code>.</div>
		</div>

		<div class="mb-3">
			<label class="form-label fw-bold" for="fim-exclude"><?php echo $t('Exclude'); ?></label>
			<textarea class="form-control" id="fim-exclude" name="settings[exclude]" rows="12"><?php echo $e($value('exclude')); ?></textarea>
			<div class="form-text">
				<?php echo $t('One pattern per line, matched against the path relative to the Vvveb folder (absolute for other folders).'); ?>
				<?php echo $t('* matches anything including /, ? one character, {a,b} either. Case-insensitive.'); ?>
				<?php echo $t('Exclude only files that change on their own (caches, logs, uploaded images). Keep PHP, JS and theme files monitored.'); ?>
				<details class="mt-1"><summary><?php echo $t('Default exclusions'); ?></summary><div class="fim-pre mt-1"><?php echo nl2br($e(implode("\n", $fim['defaults']['exclude']))); ?></div></details>
			</div>
		</div>

		<div class="mb-3">
			<label class="form-label fw-bold" for="fim-email"><?php echo $t('Alert email'); ?></label>
			<input type="text" class="form-control" id="fim-email" name="settings[email_to]" value="<?php echo $e($value('email_to')); ?>" placeholder="<?php echo $e(implode(', ', $fim['recipients'])); ?>">
			<div class="form-text"><?php echo $t('Comma-separated. Leave empty to use the site contact email. Sent with the mail method in Settings › System › Email settings'); ?> (<?php echo $e($fim['mailDriver'] == 'smtp' ? 'SMTP' : 'PHP mail'); ?>).</div>
		</div>

		<div class="mb-3">
			<label class="form-label fw-bold" for="fim-frequency"><?php echo $t('Scan frequency'); ?></label>
			<select class="form-select" id="fim-frequency" name="settings[frequency]" style="max-width:320px">
				<?php foreach ($fim['frequencies'] as $seconds => $label) { ?>
				<option value="<?php echo $seconds; ?>" <?php echo (string)$value('frequency') === (string)$seconds ? 'selected' : ''; ?>><?php echo $t($label); ?></option>
				<?php } ?>
			</select>
			<div class="form-text"><?php echo $t('Scans run when the Vvveb cron runs and the time is due, so the server cron must run at least this often. PCI DSS 11.5.2 needs at least weekly.'); ?></div>
		</div>

		<div class="form-check form-switch mb-2">
			<input type="hidden" name="settings[daily_summary]" value="0">
			<input class="form-check-input" type="checkbox" role="switch" id="fim-daily" name="settings[daily_summary]" value="1" <?php echo $value('daily_summary') ? 'checked' : ''; ?>>
			<label class="form-check-label" for="fim-daily"><?php echo $t('Send a daily "all clear" email when nothing changed'); ?></label>
			<div class="form-text"><?php echo $t('Recommended: if these stop arriving, the scans have stopped.'); ?></div>
		</div>

		<div class="form-check form-switch mb-4">
			<input type="hidden" name="settings[web_cron]" value="0">
			<input class="form-check-input" type="checkbox" role="switch" id="fim-webcron" name="settings[web_cron]" value="1" <?php echo $value('web_cron') ? 'checked' : ''; ?>>
			<label class="form-check-label" for="fim-webcron"><?php echo $t('Also scan when the cron is called over the web (cron key URL)'); ?></label>
			<div class="form-text"><?php echo $t('Off by default: scans only run from the server command line, so a leaked cron key can\'t be used to start scans.'); ?></div>
		</div>

		<h5 class="mt-2"><?php echo $t('Checkout page check'); ?></h5>

		<div class="mb-3">
			<label class="form-label fw-bold" for="fim-page-url"><?php echo $t('Checkout page URL'); ?></label>
			<input type="text" class="form-control fim-mono" id="fim-page-url" name="settings[page_url]" value="<?php echo $e($value('page_url')); ?>" placeholder="<?php echo $e($fim['pageSuggest']); ?>">
			<div class="form-text"><?php echo $t('Leave empty to turn the check off. Use /checkout?product_id=ID with a product that is always for sale and in stock: Vvveb adds it to a new cart, so the full checkout (with the payment step) loads without logging in. Each check leaves two abandoned carts.'); ?></div>
		</div>

		<div class="mb-3">
			<label class="form-label fw-bold" for="fim-page-frequency"><?php echo $t('Check frequency'); ?></label>
			<select class="form-select" id="fim-page-frequency" name="settings[page_frequency]" style="max-width:320px">
				<?php foreach (\Vvveb\Plugins\FileIntegrityMonitor\PageCheck::FREQUENCIES as $seconds => $label) { ?>
				<option value="<?php echo $seconds; ?>" <?php echo (string)$value('page_frequency') === (string)$seconds ? 'selected' : ''; ?>><?php echo $t($label); ?></option>
				<?php } ?>
			</select>
			<div class="form-text"><?php echo $t('PCI DSS 11.6.1 needs at least weekly. Off still allows checks from the Checkout page tab.'); ?></div>
		</div>

		<div class="form-check form-switch mb-4">
			<input type="hidden" name="settings[page_external]" value="0">
			<input class="form-check-input" type="checkbox" role="switch" id="fim-page-external" name="settings[page_external]" value="1" <?php echo $value('page_external') ? 'checked' : ''; ?>>
			<label class="form-check-label" for="fim-page-external"><?php echo $t('Also download scripts from other sites (payment provider, CDN) and check their SHA-256'); ?></label>
			<div class="form-text"><?php echo $t('Off: only their addresses and SRI attributes are compared. On: you are also alerted when a provider updates its script, which you then approve.'); ?></div>
		</div>

		<button type="submit" class="btn btn-primary btn-icon"><?php echo $icon('device-floppy'); ?> <span><?php echo $t('Save settings'); ?></span></button>
		<span class="small text-muted ms-2"><?php echo $t('Changes are signed and emailed. New folders show their files as new on the next scan.'); ?></span>
	</form>
</div>

<!-- HISTORY -->
<div class="tab-pane <?php echo $tab == 'history' ? 'active show' : ''; ?>" id="fim-history" role="tabpanel">
	<?php if (!$fim['history']) { ?>
		<p class="text-muted"><?php echo $t('Nothing yet.'); ?></p>
	<?php } else { ?>
	<div class="table-responsive fim-wrap">
	<table class="table table-sm table-striped align-middle">
		<thead><tr><th><?php echo $t('Time'); ?></th><th><?php echo $t('Event'); ?></th><th><?php echo $t('Result'); ?></th><th class="text-end"><?php echo $t('Files'); ?></th><th><?php echo $t('Changes (new or added / modified / deleted)'); ?></th><th><?php echo $t('Email'); ?></th></tr></thead>
		<tbody>
		<?php
		$badges = ['clean' => 'success', 'changes' => 'warning', 'tampered' => 'danger', 'no_baseline' => 'secondary', 'accepted' => 'primary', 'created' => 'primary', 're-created' => 'danger', 'settings' => 'info', 'approved' => 'primary', 'error' => 'danger'];

		foreach ($fim['history'] as $h) {
			$event = [
				'scan'        => ($triggers[$h['trigger'] ?? ''] ?? 'Scan') . ' ' . \Vvveb\__('scan'),
				'accept'      => \Vvveb\__('Baseline'),
				'settings'    => \Vvveb\__('Settings'),
				'page'        => \Vvveb\__('Checkout page check') . ' (' . ($triggers[$h['trigger'] ?? ''] ?? '') . ')',
				'page-accept' => \Vvveb\__('Checkout page'),
			][$h['type']] ?? $h['type'];
			$c     = $h['counts'] ?? null; ?>
			<tr>
				<td class="text-nowrap"><?php echo $e($date($h['time'] ?? 0)); ?></td>
				<td><?php echo $e($event); ?><?php echo !empty($h['by']) ? '<br><span class="small text-muted">' . $e($h['by']) . '</span>' : ''; ?>
					<?php echo !empty($h['note']) ? '<br><span class="small">' . $e($h['note']) . '</span>' : ''; ?>
					<?php echo !empty($h['changes']) ? '<br><span class="small">' . nl2br($e(implode("\n", $h['changes']))) . '</span>' : ''; ?></td>
				<td><span class="badge bg-<?php echo $badges[$h['status'] ?? ''] ?? 'secondary'; ?>"><?php echo $e(str_replace('_', ' ', $h['status'] ?? '')); ?></span></td>
				<td class="text-end"><?php echo isset($h['files']) ? number_format($h['files']) : (isset($h['items']) ? $e($h['items']) . ' ' . $t('items') : ''); ?></td>
				<td><?php echo $c ? (isset($c['added']) ? $e($c['added'] . ' / ' . $c['changed'] . ' / ' . $c['removed']) : $e(($c['new'] ?? 0) . ' / ' . ($c['modified'] ?? 0) . ' / ' . ($c['deleted'] ?? 0))) : ''; ?><?php echo !empty($h['error']) ? '<span class="small text-danger">' . $e($h['error']) . '</span>' : ''; ?></td>
				<td class="small"><?php echo $e($h['email'] ?? ''); ?></td>
			</tr>
		<?php } ?>
		</tbody>
	</table>
	</div>
	<p class="small text-muted"><?php echo $t('The last 100 events are kept here. Every non-routine event is also appended to'); ?> <code><?php echo $e($fim['dataDir']); ?>audit.log</code>.</p>
	<?php } ?>
</div>

<!-- CRON SETUP -->
<div class="tab-pane <?php echo $tab == 'setup' ? 'active show' : ''; ?>" id="fim-setup" role="tabpanel" style="max-width:900px">
	<h5><?php echo $t('1. Add a server cron job'); ?></h5>
	<p><?php echo $t('In cPanel › Cron Jobs (or crontab -e), run the Vvveb cron every 15 minutes. The monitor scans when its frequency is due; other plugins\' cron jobs run too.'); ?></p>
	<div class="fim-pre mb-3">*/15 * * * * cd <?php echo $e($fim['root']); ?> &amp;&amp; php cli.php app module=cron &gt;/dev/null 2&gt;&amp;1</div>
	<p class="small text-muted"><?php echo $t('Use the full PHP path if php is not found, e.g. /usr/local/bin/php or /opt/cpanel/ea-php83/root/usr/bin/php. Run the command once by hand to check: it prints a line starting file-integrity-monitor-scan.'); ?></p>

	<h5 class="mt-4"><?php echo $t('2. Check the first email'); ?></h5>
	<p><?php echo $t('Create the baseline on the Status tab. You get a "Baseline created" email, then alerts when files change and a daily all-clear if that option is on.'); ?></p>

	<h5 class="mt-4"><?php echo $t('Where the data is kept'); ?></h5>
	<ul>
		<li><?php echo $t('Baseline, history and audit log'); ?>: <code><?php echo $e($fim['dataDir']); ?></code> <?php echo $t('(storage folder, denied to web requests)'); ?></li>
		<li><?php echo $t('Signing key'); ?>: <code><?php echo $e($fim['keyFile']); ?></code></li>
	</ul>
	<p class="small text-muted"><?php echo $t('The baseline is signed so edits made outside this page are reported. On shared hosting PHP runs as your account, so code planted on the server could read the key too: the emails are the record that can\'t be changed afterwards. To keep the key elsewhere, define FIM_KEY_FILE in env.php with a path outside the site folder, then re-create the baseline.'); ?></p>

	<h5 class="mt-4"><?php echo $t('What this covers'); ?></h5>
	<p class="small"><?php echo $t('PCI DSS 11.5.2: change detection on critical files with alerts (Files tab). PCI DSS 11.6.1: the checkout page as received by the browser, its scripts and security headers, checked at least weekly with alerts (Checkout page tab). It sees what any visitor gets from your server; it can\'t see changes injected only into some visitors\' pages, so keep CSP reporting on as well. See the README.'); ?></p>
	<p class="small text-muted">File Integrity Monitor <?php echo $e($fim['version']); ?> by <a href="https://ezyweb.uk" target="_blank" rel="noopener">Ezyweb.uk</a>, for <a href="https://www.vvveb.com" target="_blank" rel="noopener">Vvveb CMS</a> by Ziadin Givan.
		<?php echo $t('Inspired by'); ?> <a href="https://github.com/greatmaildev/file-integrity-monitor" target="_blank" rel="noopener">greatmaildev/file-integrity-monitor</a> (Greatmail LLC). <?php echo $t('Licensed under the GNU AGPL v3 or later.'); ?></p>
</div>

</div>

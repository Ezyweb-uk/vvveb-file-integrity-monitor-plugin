# File Integrity Monitor for Vvveb

Detects new, modified and deleted files on a Vvveb site (PCI DSS 11.5.2), and changes to the checkout page as a
browser receives it: its scripts and security headers (PCI DSS 11.6.1). Emails an alert for both. Built for Vvveb 1.0.9.0.

Inspired by [greatmaildev/file-integrity-monitor](https://github.com/greatmaildev/file-integrity-monitor) and rewritten
as a Vvveb plugin (see Acknowledgements).

## Features

- **Super Administrator only.** The page sits under Tools › File integrity and is hidden from every other role.
  Opening it or posting to it as another role gives "permission denied" (HTTP 403). It uses the normal Vvveb admin
  login (including two-factor if you use it), and every form post goes through Vvveb's CSRF check.
- **SHA-256 of every monitored file**, plus permission changes (e.g. 0644 → 0777) and symlinks.
- **Signed baseline.** The approved file list and the settings are signed with HMAC-SHA256. If the baseline file or the
  signing key is changed or deleted outside the admin page, the next scan reports an **integrity failure**. The
  monitor never silently creates a new baseline.
- **Scans run from the server cron only** (by default), through Vvveb's own cron (`php cli.php app module=cron`). The
  web cron URL doesn't start scans unless you turn that on.
- **Email through Vvveb's mail settings** (Settings › System › Email settings: PHP mail or SMTP).
  - Alerts are sent for changes, a missing baseline and integrity failures. The same alert is repeated once a day
    until it's resolved, and a new alert goes out straight away if the changes are different.
  - A daily "All clear" email (on by default) means you notice if the scans stop.
  - Emails are also sent when changes are accepted and when settings change, so your inbox keeps a record that
    can't be edited on the server.
- **Review and accept.** Lists of new, modified and deleted files, with sizes and times. "Accept changes" rescans
  first and refuses if anything changed since the scan you reviewed. A note field records why, for your PCI records.
- **History** of the last 100 events on the page, and an `audit.log` of every non-routine event (never trimmed).
- A red badge on Tools › File integrity while something needs review.
- **Checkout page check** (Checkout page tab; see below).

## Screenshots

<p>
<img src="docs/screenshots/files.png" alt="Files tab: changes detected, waiting for review" width="1000">
</p>
<p>
<img src="docs/screenshots/checkout-page.png" alt="Checkout page tab: differences from the approved checkout page" width="1000">
</p>

## Requirements

- Vvveb 1.0.9.0 or later (PHP 8.3).
- A server cron job that runs Vvveb's cron (cPanel › Cron Jobs or crontab), at least as often as the scan frequency.
- For the checkout page check: the server must be able to load its own site over HTTPS (PHP curl, or `allow_url_fopen`).
- A Super Administrator account: no other role can open the plugin.

## Install

1. Upload the zip in Plugins › Add new (or copy the `file-integrity-monitor` folder into `plugins/`), then activate it.
2. Add a server cron job (cPanel › Cron Jobs), every 15 minutes:

   ```
   */15 * * * * cd /home/ACCOUNT/public_html && php cli.php app module=cron >/dev/null 2>&1
   ```

   Use your Vvveb folder; the Cron setup tab shows the exact command. If `php` isn't found, use the full path, e.g.
   `/opt/cpanel/ea-php83/root/usr/bin/php`. Run it once by hand: it prints `file-integrity-monitor-scan: {...}`.
3. Open Tools › File integrity. On the Settings tab, check the folders, exclusions, alert email and frequency.
4. Make sure the site is clean (e.g. run a malware scan first, such as Imunify360 if your hosting has it), then click **Create baseline** on the Files tab.
   You'll get a "Baseline created" email.

## Day-to-day

- After you update Vvveb, a plugin or a theme, or edit pages in the page builder (which saves theme HTML files),
  you'll get a "Changes detected" email. Check the list on the Files tab, add a reason and click **Accept changes**.
- If you get an alert you can't explain, don't accept it. Investigate first: the file times in the list help you
  match it against your access logs.
- An **integrity failure** means the signed baseline or the key changed outside the admin page. Treat it as a
  possible compromise. The scan falls back to the default settings, so files hidden by a tampered exclusion show up.
  After investigating, **Re-create baseline**, then set your settings again: they are reset to the defaults.

## Checkout page check

Weekly by default (daily is also available), the monitor requests the checkout page over HTTP, as a browser would, and
records:

- the security headers: `Content-Security-Policy` (and `-Report-Only`), `Strict-Transport-Security`, `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` and `Cross-Origin-Opener-Policy`;
- every script, with the SHA-256 of its content (downloaded separately) and its SRI `integrity` attribute;
- each inline script and every inline event handler (`onclick`, `onsubmit`, …);
- iframes and the sites they load, form targets, stylesheets, `<base>` and a meta CSP;
- how many scripts come from your site and from other sites.

The first check lists all of this for you to review and approve. The list doubles as your checkout script inventory
for PCI DSS 6.4.3. After that, any addition, change or removal triggers an email listing the differences, and a red
badge in the menu. Accept a legitimate change with a note, or investigate one you don't recognise.

**Set it up:** Settings tab › Checkout page URL, e.g. `https://shop.example/checkout?product_id=12`. That's Vvveb's
"buy now" link: it puts the product in a new cart, so the full checkout loads without logging in. Pick a product that
is always for sale and in stock. Each check leaves two abandoned carts.

**What it ignores, and what it doesn't:**

- Each check loads the page twice. A value that differs between the two loads (a CSP nonce, a token) is marked
  "changes on every load", and only its presence is compared afterwards.
- Something that appears in **only one** of the loads is still reported as new. A skimmer served to only some
  visitors therefore can't hide among the per-request values (this was tested).
- Scripts from other sites (your payment provider, a CDN) are downloaded and hashed too, unless you turn that
  off. A provider updating its script then raises an alert for you to approve.
- If the page can't be loaded (an error, a timeout, or a redirect to the cart because the product is out of stock),
  you get a "check failed" alert, because the weekly check hasn't happened.

**Limits:** it sees what your server sends to any visitor. It can't see changes made only for some visitors by
location or browser, or inside the customer's browser by an extension. It can't see the payment provider's own
iframe content (that's the provider's responsibility). Keep CSP reporting on (CSP Manager) for what real browsers see.
If the check fails with a connection error, a firewall (or Imunify360, if installed on your hosting) may be blocking the
server's requests to its own site: allow the server's own IP address.

## Default exclusions

Patterns are matched against the path relative to the Vvveb folder. `*` matches across folders, `{a,b}` means either,
and matching is case-insensitive.

```
*/.git/*                       .git/*
storage/cache/*                storage/compiled-templates/*
storage/model/*                storage/logs/*
storage/backup/*               storage/sqlite/*
storage/digital_assets/*
public/page-cache/*            public/image-cache/*            public/assets-cache/*
public/media/*.{jpg,jpeg,png,gif,webp,avif,svg,ico,bmp,pdf,mp4,webm,mp3,zip,csv,txt}
*error_log                     *.log
```

`public/media` is only excluded for image and document types, so a `.php` file uploaded there is still reported.
`storage/compiled-templates` and `storage/model` hold PHP that Vvveb regenerates whenever its cache is cleared, so
they can't be monitored without constant alerts. The root `.htaccess` stops the web from reaching them.

## Where data is kept

`storage/file-integrity-monitor/` (the storage folder is already denied to web requests; the plugin adds its own
`.htaccess` too):

| File | Contents |
|---|---|
| `baseline.dat` | signature line + JSON: settings and approved file hashes |
| `key.php` | the signing key (0600) |
| `last-scan.json`, `history.json`, `alerts.json` | page data and alert state |
| `audit.log` | every scan with changes, accept and settings change, one JSON line each |

To keep the key outside the site folder, add `define('FIM_KEY_FILE', '/home/ACCOUNT/fim-key.php');` to `env.php`, then
re-create the baseline.

Deactivating or deleting the plugin leaves this folder in place, so the record is kept. Delete it by hand if you want.

## Limits

- On shared hosting, PHP runs as your account, so code planted on the server can read the key too, and could forge
  a baseline. The signature catches tampering that isn't targeted at this plugin. The emails are the record an
  attacker can't change. If the daily "All clear" stops arriving, find out why.
- Only files are checked, not the database (e.g. scripts injected into page content stored in the database, or
  settings).
- Scans are only as frequent as the server cron. PCI DSS 11.5.2 asks for at least weekly; hourly is the default.

## PCI DSS coverage

- **11.5.2** (change-detection mechanism on critical files, comparisons at least weekly, alerts to personnel, a
  process to respond): yes, with the review and accept steps and their records. 11.5.2 is in SAQ A-EP and SAQ D,
  **not in SAQ A** (v4.0.1 r1). An SAQ A merchant uses this plugin as supporting evidence for the eligibility statement
  below, not to answer a requirement.
- **11.6.1** (detect unauthorised changes to the security-impacting HTTP headers and the script contents of the payment
  page **as received by the consumer browser**, at least weekly, and alert personnel): the checkout page check does
  this. It is the "external monitoring that requests and analyses the received web pages" technique in PCI SSC's
  guidance. It also catches what the file scan can't: Vvveb's regenerated templates and page cache, content stored in
  the database, and third-party scripts. Combine it with CSP reporting (CSP Manager), which shows what real browsers
  load.
  - Merchants who qualify for **SAQ A** (the payment form is fully hosted or embedded by the payment provider, e.g.
    Global Payments HPP) no longer answer 6.4.3 and 11.6.1 since the January 2025 SAQ A revision. Instead they
    confirm that their site isn't susceptible to script attacks that could affect the payment process. PCI FAQ 1588
    allows doing that with techniques like those for 6.4.3 and 11.6.1 (this plugin's checkout page check and CSP
    Manager) or with written confirmation from the payment provider. Check with your acquirer or QSA.
- **Imunify360**, if installed on your hosting, scans for known malware and can clean or quarantine files. This plugin
  is complementary: it reports *any* change, including ones Imunify360 makes, so expect an alert after it cleans a file.

## Version history

- **0.3** (2026-11-30): current release. Earlier versions were development releases.

## Acknowledgements

- **[File Integrity Monitor](https://github.com/greatmaildev/file-integrity-monitor)** by Greatmail LLC (MIT licence).
  This plugin follows its approach:
  - SHA-256 baselines;
  - exclusion patterns;
  - email alerts for new, modified and deleted files;
  - reviewing changes and accepting them into the baseline.

  It was rewritten from scratch for Vvveb, and no code was copied.
- **[Vvveb CMS](https://www.vvveb.com)** by Ziadin Givan (givanz), AGPLv3. The plugin uses Vvveb's admin, roles, CSRF
  protection, cron and mail system. The admin page layout follows Vvveb's bundled payment plugin, and the copied
  markup keeps Ziadin Givan's copyright line.
- **[Ezyweb.uk](https://ezyweb.uk)** designed, built and maintains this plugin.

## Licence

Copyright (C) 2026 Ezyweb.uk. Released under the GNU Affero General Public License v3 or later
(see LICENSE). Built for Vvveb CMS by Ziadin Givan, which is also AGPLv3.

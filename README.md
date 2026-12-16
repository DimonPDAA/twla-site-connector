# Site Connector 0.9.3

Version 0.9.3 checks Wordfence login methods and registered callbacks independently of the version number. Additional authentication, CAPTCHA, unrecognized handlers or incompatible policy checks require ordinary WordPress sign-in.

Version 0.9.1 checks login handlers independently of plugin and theme names.

WordPress plugin for local inventory and read-only file integrity checks. Install the ZIP under Plugins → Add New → Upload Plugin. Open Tools → Site Connector as an administrator. Use Start scan and Continue scan to process bounded batches. A running scan blocks self-update until it finishes. Authorized environment editors can install plugins from WordPress.org or a private ZIP, activate or deactivate them, delete inactive plugins and confirm one or more plugin updates from Hub without a verified backup. Each plugin is installed separately. Hub checks the inventory and homepage after successful installations before continuing. Hub lists installed versions and WordPress auto-update preferences across authorized sites. WordPress supplies the package. Site Connector itself uses its separate signed updater.

Version 0.9.0 adds manually confirmed WordPress core and theme upgrades. WordPress chooses its own packages. Hub checks the target version and confirms the database revision for core or the original active stylesheet and template for themes. Back up first. Updates may replace local changes. Scheduling a confirmed plugin update in Hub does not change WordPress auto-update preferences.

Requires standalone WordPress 6.6+, PHP 8.1+ and the tokenizer extension for full scanning. Signed updates require Ed25519 verification via Sodium. The inventory reads local update caches and marks entries older than 12 hours as stale. A missing reference means unverified. A clean report does not guarantee absence of malicious files. The scanner starts from the WordPress directory and skips symlinks, unreadable files and files outside processing limits.

## Connection

Activation or the first request after upgrading registers this installation with https://api.plainbase.fyi via WP-Cron. Registration sends home and site URLs, installation UUID, public key and version. Use Tools → Site Connector to check status or retry manually. Requires HTTPS, PHP Sodium, normal REST routes and reachable WP-Cron. Multisite is unsupported. A changed URL causes a new request.

An operator must approve a verified address before inventory is shared. The service then receives WordPress and PHP versions, installed plugins and themes and cached update status. Disconnect removes local trust and attempts to notify the service. Deactivation also disconnects. Reconnecting requires a new approval. Protect database backups because they contain the installation key.

## One-click WP Admin

Approval automatically enables one-click login, including on previously approved sites after updating. Staff with access to the project and environment and service super administrators can use the same WordPress administrator account. The first available administrator is selected by login priority (developer, Welcome, then lowest ID). No passwords are transmitted. For individual attribution use the service audit log. Do not connect sites where shared administrator accounts are forbidden.

The browser returns to wpsupport.plainbase.fyi to verify the original session within 60 seconds. The signed exchange with api.plainbase.fyi reports the local account ID. A separate WordPress session lasts up to one hour. Revoke access in the service or disconnect to revoke sessions. Unrelated plugins, MU plugins and custom themes are supported. Sites with unrecognized authentication handlers use ordinary sign-in. Existing signed-in accounts are never silently switched. Exclude the site_connector_login query parameter from page caches.

## External services

A scan requests core checksums from api.wordpress.org using the WordPress version and locale, and plugin checksums from downloads.wordpress.org using plugin slugs and versions. No file contents are sent. See [WordPress.org privacy](https://wordpress.org/about/privacy/).

WordPress checks [release metadata](https://updates.plainbase.fyi/site-connector/latest.json) over HTTPS. The update server receives normal HTTP request metadata including the source IP and the WordPress HTTP user agent. Use Check for updates to refresh the manifest. Install updates on Plugins or opt in to WordPress automatic updates for this plugin. WordPress and hosting restrictions still apply. Missing signatures, mismatched checksums, redirects and older versions block the updater. A manual ZIP upload bypasses the updater. Verify its SHA-256 against a trusted release before installing.

## Development

Run php tests/code-signals.php, php tests/inventory.php and php tools/build-release.php --preview with PHP CLI and ext-zip. See docs/releasing.md in the source repository for signing and verification.

License: GPL-2.0-or-later.

Approved sites support read-only integrity scans started and advanced by the Hub queue. The site verifies signed requests and persists a checkpoint for each batch.

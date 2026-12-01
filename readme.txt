=== Dottor Marc Security Checkup ===
Contributors: dottormarc
Tags: security, integrity, checksum, hardening, audit
Requires at least: 6.2
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 1.0.3
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Finds the risks that matter: modified core and plugin files, risky users and roles, weak login surface, backups and logs anyone can download.

== Description ==

Dottor Marc Security Checkup looks at your site the way an attacker would, and tells you what to fix first. It only reads: nothing on the site is changed.

**Integrity**

* WordPress core files against the official wordpress.org checksums. Core files should never be edited: a modified file is reported as critical because it is often the sign of a compromise, though it can also come from a manual edit or an incomplete update.
* Plugins hosted on wordpress.org against their official checksums, and PHP files that are not part of the plugin.
* Unknown PHP files inside wp-admin, wp-includes and the site root.
* PHP versions that no longer receive security fixes, outdated WordPress, plugins and themes, automatic updates.

**Who can do what**

* Roles compared with the capabilities WordPress gives them, not with themselves: plugins add capabilities on activation and leave them behind when deactivated.
* Capabilities written straight into single users, which survive a change of role.
* Roles left by plugins that were removed long ago.
* Administrators created recently, an administrator called "admin", no two-factor authentication.

**Authentication surface**

* XML-RPC and system.multicall (hundreds of passwords in one request).
* Usernames readable through the REST API or ?author=N.
* Application passwords, limits on login attempts, debug output, the file editor.
* wp-config.php permissions, HTTPS, secret keys missing or repeated.

**Files that should not be served**

Checked by actually downloading them as an anonymous visitor, not by reading the configuration:

* .bak, .old, ~ copies of files (a copy of a PHP file is sent as source code);
* .log files such as debug.log;
* .sql dumps and large archives;
* copies of wp-config.php, .git, .env;
* readme.html, license.txt and directory listings.

A backup copy inside a wordpress.org plugin that is identical to the published file is not reported: that code is public anyway.

**Dottor Box**

Some risks can only be seen from outside the site, and some vulnerabilities are known before they are public. [Dottor Box](https://dottorbox.it/) checks sites from outside every week. If you use it, you can let its scanner read this site's inventory (see "External services") and show a "Site protected by Dottor Marc" badge. Both are off by default and the plugin works fully without them.

== External services ==

This plugin connects to:

* **WordPress.org checksums** – `api.wordpress.org/core/checksums/` and `downloads.wordpress.org/plugin-checksums/`, when you run a checkup, to download the official checksums of your WordPress version and of your plugins. Only the WordPress version, locale, plugin slugs and versions are sent, as part of the URL. [Terms](https://wordpress.org/about/privacy/).
* **Your own site** – during a checkup the site sends requests to itself to check which files and endpoints an anonymous visitor can reach.

**Dottor Box (optional, off by default).** The plugin never contacts Dottor Box. If you turn on "Verification by Dottor Box", the site answers requests from the Dottor Box scanner that are signed with its private key for this site address; any other request gets "not found". The answer is encrypted and contains the versions of WordPress, PHP, plugins and themes, the findings of a checkup run at that moment (at most once every ten minutes). It never contains user names, e-mail addresses, passwords or content. Service provided by Dottor Marc S.r.l.: [privacy policy](https://dottorbox.it/privacy/).

== Frequently Asked Questions ==

= Does the checkup change anything on my site? =

No. It reads files, settings and users and sends requests to the site itself. To fix what it finds you decide what to do.

= Why is a check "not verifiable"? =

Some checks need the site to send requests to itself, and some hosts block them. A check that cannot run is never shown as passed.

= Will it slow down my site? =

No. The checkup runs only when you start it, one step at a time, from the Security Checkup menu.

== Changelog ==

= 1.0.3 =
* New name: Dottor Marc Security Checkup.
* Clearer wording for modified core and plugin files: they can also come from a manual edit.
* The answer to Dottor Box no longer contains anything derived from the secret keys.
* Translations are now provided by translate.wordpress.org.

= 1.0.2 =
* The "Site protected by Dottor Marc" badge links to my.dottorbox.it.

= 1.0.1 =
* Translations are loaded by WordPress itself (no load_plugin_textdomain()), as Plugin Check recommends.
* Readme: privacy policy of the Dottor Box service, more accurate tags.

= 1.0.0 =
* First public release.
* Integrity of core and wordpress.org plugins against the official checksums; English copies of localized core files are not reported on sites whose language was changed after installation.
* Roles and capabilities compared with the WordPress defaults, capabilities written into single users, leftover roles.
* Authentication surface: XML-RPC and system.multicall, user enumeration, application passwords, login limits, wp-config.php, HTTPS, secret keys.
* Files that should not be served, checked by downloading them.
* Optional verification by Dottor Box and "Site protected by Dottor Marc" badge, both off by default.
* Dedicated admin menu. Translations: Italian, German, Spanish.

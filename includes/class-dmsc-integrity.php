<?php
/**
 * Integrity: core and plugin files against the official wordpress.org
 * checksums, plus PHP and WordPress versions and automatic updates.
 *
 * A modified core file is reported as critical: core files should never be
 * edited, and a change is often the sign of a compromise.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Integrity {

	/**
	 * Extensions that the web server may execute.
	 */
	const EXECUTABLE = '/\.(php\d?|phtml|phar|inc|pht)$/i';

	/**
	 * PHP branches and the end of their security support (php.net).
	 */
	const PHP_EOL = array(
		'5.6' => '2018-12-31',
		'7.0' => '2019-01-10',
		'7.1' => '2019-12-01',
		'7.2' => '2020-11-30',
		'7.3' => '2021-12-06',
		'7.4' => '2022-11-28',
		'8.0' => '2023-11-26',
		'8.1' => '2025-12-31',
		'8.2' => '2026-12-31',
		'8.3' => '2027-12-31',
		'8.4' => '2028-12-31',
		'8.5' => '2029-12-31',
	);

	/**
	 * Core files against the official checksums.
	 *
	 * @return array Findings.
	 */
	public static function core() {
		global $wp_version;

		$checksums = self::core_checksums();
		if ( ! $checksums ) {
			return array(
				DMSC_Report::finding(
					'core-checksums-unavailable',
					'integrity',
					'unknown',
					__( 'Core integrity not verifiable', 'dottor-marc-security-checkup' ),
					__( 'The official checksums could not be downloaded from wordpress.org (the site may not reach the internet, or this version is not an official release).', 'dottor-marc-security-checkup' )
				),
			);
		}

		// A site whose language was changed after installation keeps the
		// English copies of the few localized files (readme.html,
		// wp-config-sample.php...): a file is modified only if it matches
		// neither the site language nor English.
		$english  = 'en_US' !== get_locale() ? self::core_checksums( 'en_US' ) : null;
		$modified = array();
		foreach ( $checksums as $path => $md5 ) {
			if ( 0 === strpos( $path, 'wp-content/' ) ) {
				continue; // Themes and plugins shipped with core change legitimately.
			}
			$file = ABSPATH . $path;
			if ( ! is_file( $file ) ) {
				continue;
			}
			$actual = md5_file( $file );
			if ( $actual !== $md5 && ! ( isset( $english[ $path ] ) && $english[ $path ] === $actual ) ) {
				$modified[] = $path;
			}
		}
		if ( $english ) {
			$checksums += $english; // Also for the "unknown files" check below.
		}

		$findings = array();
		if ( $modified ) {
			$findings[] = DMSC_Report::finding(
				'core-modified',
				'integrity',
				'critical',
				__( 'WordPress core files have been modified', 'dottor-marc-security-checkup' ),
				__( 'These files differ from the official release. WordPress core files should never be edited: a change is often the sign of a compromise, but it can also come from a manual edit or an incomplete update.', 'dottor-marc-security-checkup' ),
				__( 'Find out who changed these files and why. If nobody did it on purpose, treat the site as compromised: reinstall WordPress from Dashboard > Updates ("Re-install"), change all passwords and look for the entry point.', 'dottor-marc-security-checkup' ),
				$modified
			);
		}

		// Files that are not part of WordPress inside wp-admin and wp-includes.
		$extra = array();
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			foreach ( self::list_files( ABSPATH . $dir ) as $rel ) {
				$path = $dir . '/' . $rel;
				if ( ! isset( $checksums[ $path ] ) ) {
					$extra[] = $path;
				}
			}
		}
		$extra_exec = preg_grep( self::EXECUTABLE, $extra );
		if ( $extra_exec ) {
			$findings[] = DMSC_Report::finding(
				'core-extra-php',
				'integrity',
				'high',
				__( 'Unknown PHP files inside wp-admin or wp-includes', 'dottor-marc-security-checkup' ),
				__( 'WordPress never puts these files there and no plugin should. Hiding a backdoor among core files is a common technique.', 'dottor-marc-security-checkup' ),
				__( 'Check each file: if nobody knows where it comes from, investigate it as a possible compromise.', 'dottor-marc-security-checkup' ),
				array_values( $extra_exec )
			);
		}

		// PHP files in the root that are not part of WordPress.
		$known_root = array( 'wp-config.php', 'wordfence-waf.php' );
		$root_extra = array();
		foreach ( (array) glob( ABSPATH . '*.php' ) as $file ) {
			$name = basename( $file );
			if ( ! isset( $checksums[ $name ] ) && ! in_array( $name, $known_root, true ) ) {
				$root_extra[] = $name;
			}
		}
		if ( $root_extra ) {
			$findings[] = DMSC_Report::finding(
				'root-extra-php',
				'integrity',
				'medium',
				__( 'PHP files in the site root that are not part of WordPress', 'dottor-marc-security-checkup' ),
				__( 'They may be legitimate (hosting tools, verification files) but they are also where uploaded web shells usually end up.', 'dottor-marc-security-checkup' ),
				__( 'Make sure you know what each file is for and remove the ones nobody uses.', 'dottor-marc-security-checkup' ),
				$root_extra
			);
		}

		if ( ! $modified && ! $extra_exec ) {
			$findings[] = DMSC_Report::finding(
				'core-ok',
				'integrity',
				'ok',
				sprintf(
					/* translators: %s: WordPress version. */
					__( 'WordPress %s core files match the official release', 'dottor-marc-security-checkup' ),
					$wp_version
				)
			);
		}
		return $findings;
	}

	/**
	 * One plugin against the wordpress.org checksums.
	 *
	 * @param string $file Plugin file relative to the plugins folder.
	 * @return array Findings.
	 */
	public static function plugin( $file ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$all = get_plugins();
		if ( ! isset( $all[ $file ] ) || '.' === dirname( $file ) ) {
			return array(); // Single-file plugins have no checksums.
		}
		$data    = $all[ $file ];
		$slug    = DMSC_Inventory::plugin_slug( $file );
		$version = $data['Version'];
		$sums    = self::plugin_checksums( $slug, $version );
		if ( null === $sums ) {
			return array(
				DMSC_Report::finding(
					'plugin-not-verifiable:' . $slug,
					'integrity',
					'info',
					sprintf(
						/* translators: 1: plugin name, 2: version. */
						__( '%1$s %2$s: integrity not verifiable', 'dottor-marc-security-checkup' ),
						$data['Name'],
						$version
					),
					__( 'No official checksums for this plugin and version: it is not hosted on wordpress.org (premium or custom plugin) or this version is not published there.', 'dottor-marc-security-checkup' )
				),
			);
		}

		$dir      = WP_PLUGIN_DIR . '/' . $slug;
		$modified = array();
		foreach ( $sums as $path => $hashes ) {
			$f = $dir . '/' . $path;
			if ( is_file( $f ) && ! in_array( md5_file( $f ), $hashes, true ) ) {
				$modified[] = $slug . '/' . $path;
			}
		}
		$extra = array();
		foreach ( self::list_files( $dir ) as $rel ) {
			if ( ! isset( $sums[ $rel ] ) && preg_match( self::EXECUTABLE, $rel ) ) {
				$extra[] = $slug . '/' . $rel;
			}
		}

		$findings = array();
		if ( $modified ) {
			$findings[] = DMSC_Report::finding(
				'plugin-modified:' . $slug,
				'integrity',
				'critical',
				sprintf(
					/* translators: 1: plugin name, 2: version. */
					__( '%1$s %2$s: files differ from wordpress.org', 'dottor-marc-security-checkup' ),
					$data['Name'],
					$version
				),
				__( 'These files are not the ones published on wordpress.org for this version. A developer may have edited them on purpose; if nobody did, the site may have been compromised.', 'dottor-marc-security-checkup' ),
				__( 'If the changes were not made on purpose, delete the plugin folder, reinstall it from wordpress.org and investigate how the files were changed.', 'dottor-marc-security-checkup' ),
				$modified
			);
		}
		if ( $extra ) {
			$findings[] = DMSC_Report::finding(
				'plugin-extra-php:' . $slug,
				'integrity',
				'high',
				sprintf(
					/* translators: 1: plugin name, 2: version. */
					__( '%1$s %2$s: PHP files that are not part of the plugin', 'dottor-marc-security-checkup' ),
					$data['Name'],
					$version
				),
				__( 'The official package of this version does not contain these files.', 'dottor-marc-security-checkup' ),
				__( 'Check where they come from; reinstalling the plugin from wordpress.org removes them.', 'dottor-marc-security-checkup' ),
				$extra
			);
		}
		return $findings;
	}

	/**
	 * PHP and WordPress versions, automatic updates.
	 *
	 * @return array Findings.
	 */
	public static function versions() {
		global $wp_version;
		$findings = array();

		// PHP end of life.
		$branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
		if ( isset( self::PHP_EOL[ $branch ] ) && strtotime( self::PHP_EOL[ $branch ] ) < time() ) {
			$findings[] = DMSC_Report::finding(
				'php-eol',
				'integrity',
				'high',
				sprintf(
					/* translators: 1: PHP version, 2: date. */
					__( 'PHP %1$s no longer receives security fixes (since %2$s)', 'dottor-marc-security-checkup' ),
					PHP_VERSION,
					date_i18n( get_option( 'date_format' ), strtotime( self::PHP_EOL[ $branch ] ) )
				),
				__( 'Vulnerabilities found in this PHP version are not fixed any more.', 'dottor-marc-security-checkup' ),
				__( 'Ask your host to move the site to a supported PHP version, after testing it on a staging copy.', 'dottor-marc-security-checkup' )
			);
		} elseif ( isset( self::PHP_EOL[ $branch ] ) && strtotime( self::PHP_EOL[ $branch ] ) < time() + 180 * DAY_IN_SECONDS ) {
			$findings[] = DMSC_Report::finding(
				'php-eol-soon',
				'integrity',
				'low',
				sprintf(
					/* translators: 1: PHP version, 2: date. */
					__( 'PHP %1$s stops receiving security fixes on %2$s', 'dottor-marc-security-checkup' ),
					PHP_VERSION,
					date_i18n( get_option( 'date_format' ), strtotime( self::PHP_EOL[ $branch ] ) )
				),
				'',
				__( 'Plan the upgrade with your host.', 'dottor-marc-security-checkup' )
			);
		}

		// WordPress against the latest release.
		$inv = DMSC_Inventory::collect();
		if ( $inv['wordpress']['update'] ) {
			$findings[] = DMSC_Report::finding(
				'core-outdated',
				'integrity',
				version_compare( self::branch( $wp_version ), self::branch( $inv['wordpress']['update'] ), '<' ) ? 'medium' : 'high',
				sprintf(
					/* translators: 1: installed version, 2: latest version. */
					__( 'WordPress %1$s is not the latest version (%2$s)', 'dottor-marc-security-checkup' ),
					$wp_version,
					$inv['wordpress']['update']
				),
				__( 'Minor releases (for example 6.5.1 to 6.5.2) are mostly security fixes and should be installed as soon as they come out.', 'dottor-marc-security-checkup' ),
				__( 'Update from Dashboard > Updates.', 'dottor-marc-security-checkup' )
			);
		}

		$outdated = array();
		foreach ( $inv['plugins'] as $p ) {
			if ( $p['update'] ) {
				$outdated[] = sprintf( '%s %s → %s%s', $p['name'], $p['version'], $p['update'], $p['active'] ? '' : ' (' . __( 'inactive', 'dottor-marc-security-checkup' ) . ')' );
			}
		}
		foreach ( $inv['themes'] as $t ) {
			if ( $t['update'] ) {
				$outdated[] = sprintf( '%s %s → %s', $t['name'], $t['version'], $t['update'] );
			}
		}
		if ( $outdated ) {
			$findings[] = DMSC_Report::finding(
				'components-outdated',
				'integrity',
				'medium',
				__( 'Plugins or themes with an update available', 'dottor-marc-security-checkup' ),
				__( 'Most attacks on WordPress sites use vulnerabilities in plugins that have already been fixed. Inactive plugins count too: their files are still reachable.', 'dottor-marc-security-checkup' ),
				__( 'Update them, and delete the inactive ones you do not use.', 'dottor-marc-security-checkup' ),
				$outdated
			);
		}

		// Automatic updates.
		if ( ( defined( 'AUTOMATIC_UPDATER_DISABLED' ) && AUTOMATIC_UPDATER_DISABLED ) || ! wp_is_file_mod_allowed( 'automatic_updater' ) ) {
			$findings[] = DMSC_Report::finding(
				'autoupdate-disabled',
				'integrity',
				'medium',
				__( 'Automatic updates are disabled, security releases included', 'dottor-marc-security-checkup' ),
				__( 'AUTOMATIC_UPDATER_DISABLED or DISALLOW_FILE_MODS stop even the minor security releases of WordPress.', 'dottor-marc-security-checkup' ),
				__( 'Re-enable them unless updates are managed by your host or by a deployment process.', 'dottor-marc-security-checkup' )
			);
		} elseif ( defined( 'WP_AUTO_UPDATE_CORE' ) && false === WP_AUTO_UPDATE_CORE ) {
			$findings[] = DMSC_Report::finding(
				'autoupdate-core-disabled',
				'integrity',
				'medium',
				__( 'Automatic WordPress security releases are disabled', 'dottor-marc-security-checkup' ),
				__( 'WP_AUTO_UPDATE_CORE is false in wp-config.php.', 'dottor-marc-security-checkup' ),
				__( "Set it to 'minor' at least.", 'dottor-marc-security-checkup' )
			);
		}

		$auto  = (array) get_site_option( 'auto_update_plugins', array() );
		$total = count( $inv['plugins'] );
		$findings[] = DMSC_Report::finding(
			'autoupdate-plugins',
			'integrity',
			'info',
			sprintf(
				/* translators: 1: plugins with automatic updates, 2: total plugins. */
				__( 'Automatic updates enabled for %1$d of %2$d plugins', 'dottor-marc-security-checkup' ),
				count( array_intersect( $auto, wp_list_pluck( $inv['plugins'], 'file' ) ) ),
				$total
			)
		);

		return $findings;
	}

	/**
	 * Official core checksums, cached for a day.
	 *
	 * @return array|null path => md5
	 */
	private static function core_checksums( $locale = null ) {
		global $wp_version;
		$locale = $locale ? $locale : ( get_locale() ? get_locale() : 'en_US' );
		$key    = 'dmsc_core_cs_' . md5( $wp_version . $locale );
		$sums = get_transient( $key );
		if ( is_array( $sums ) ) {
			return $sums;
		}
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$sums = get_core_checksums( $wp_version, $locale );
		if ( ( ! is_array( $sums ) || ! $sums ) && 'en_US' !== $locale ) {
			$sums = get_core_checksums( $wp_version, 'en_US' );
		}
		if ( ! is_array( $sums ) || ! $sums ) {
			return null;
		}
		set_transient( $key, $sums, DAY_IN_SECONDS );
		return $sums;
	}

	/**
	 * Official checksums of a plugin version, cached for a day.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Version.
	 * @return array|null path => list of accepted md5, or null if not on wordpress.org.
	 */
	public static function plugin_checksums( $slug, $version ) {
		$key    = 'dmsc_plugin_cs_' . md5( $slug . '|' . $version );
		$cached = get_transient( $key );
		if ( is_array( $cached ) ) {
			return $cached['files'];
		}
		$url = sprintf(
			'https://downloads.wordpress.org/plugin-checksums/%s/%s.json',
			rawurlencode( $slug ),
			rawurlencode( $version )
		);
		$r   = wp_remote_get( $url, array( 'timeout' => 15 ) );
		if ( is_wp_error( $r ) ) {
			return null; // Network error: not cached, retried next time.
		}
		$files = null;
		if ( 200 === wp_remote_retrieve_response_code( $r ) ) {
			$body = json_decode( wp_remote_retrieve_body( $r ), true );
			if ( isset( $body['files'] ) && is_array( $body['files'] ) ) {
				$files = array();
				foreach ( $body['files'] as $path => $h ) {
					$files[ $path ] = isset( $h['md5'] ) ? array_values( (array) $h['md5'] ) : array();
				}
			}
		}
		set_transient( $key, array( 'files' => $files ), DAY_IN_SECONDS );
		return $files;
	}

	/**
	 * Files under a folder, relative paths with forward slashes.
	 *
	 * @param string $dir   Folder.
	 * @param int    $limit Maximum files.
	 * @return array
	 */
	public static function list_files( $dir, $limit = 20000 ) {
		$out = array();
		if ( ! is_dir( $dir ) ) {
			return $out;
		}
		$dir = rtrim( wp_normalize_path( $dir ), '/' ) . '/';
		try {
			$it = new RecursiveIteratorIterator(
				new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS ),
				RecursiveIteratorIterator::LEAVES_ONLY,
				RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $it as $f ) {
				if ( $f->isFile() ) {
					$out[] = substr( wp_normalize_path( $f->getPathname() ), strlen( $dir ) );
					if ( count( $out ) >= $limit ) {
						break;
					}
				}
			}
		} catch ( Exception $e ) {
			return $out;
		}
		return $out;
	}

	/**
	 * Major branch of a version: 6.5.2 → 6.5.
	 *
	 * @param string $v Version.
	 * @return string
	 */
	private static function branch( $v ) {
		return implode( '.', array_slice( explode( '.', $v ), 0, 2 ) );
	}
}

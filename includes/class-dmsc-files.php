<?php
/**
 * Files that are served but should not be.
 *
 * Checked by downloading them as an anonymous visitor, not by reading the
 * configuration. Measured on real sites: 54 of 55 .bak/~ files in the
 * document root returned 200 with the full source, and nine .log files in
 * wp-content (a debug.log among them, with SQL queries and payloads) were
 * served without credentials. chmod 0600 does not help: the web server user
 * owns the file. A "secret" name such as md5(home_url()) is a fixed name.
 *
 * A .bak of a plugin hosted on wordpress.org is not a finding when it is
 * identical to the published file: that source is public anyway.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Files {

	/**
	 * Most files downloaded in one run.
	 */
	const MAX_PROBES = 150;

	/**
	 * Most directory entries visited while looking for candidates.
	 */
	const MAX_VISIT = 60000;

	/**
	 * Archives and dumps above this size are reported.
	 */
	const BIG = 1048576;

	/**
	 * Runs the checks.
	 *
	 * @return array Findings.
	 */
	public static function run() {
		if ( ! DMSC_Http::loopback_ok() ) {
			return array( DMSC_Http::unknown( 'files-unknown', 'files', __( 'Exposed files not verifiable', 'security-checkup-by-dottor-marc' ) ) );
		}
		return array_merge( self::fixed_urls(), self::directory_listing(), self::candidates() );
	}

	/**
	 * readme.html, license.txt, .git, .env.
	 *
	 * @return array
	 */
	private static function fixed_urls() {
		$findings = array();

		$version = array();
		foreach ( array( 'readme.html', 'license.txt' ) as $name ) {
			if ( self::served( site_url( $name ) ) ) {
				$version[] = $name;
			}
		}
		if ( $version ) {
			$findings[] = DMSC_Report::finding(
				'version-files',
				'files',
				'low',
				__( 'readme.html or license.txt are served', 'security-checkup-by-dottor-marc' ),
				__( 'They tell anyone that the site runs WordPress and help guess its version.', 'security-checkup-by-dottor-marc' ),
				__( 'Delete them (they come back with each update) or block them on the web server.', 'security-checkup-by-dottor-marc' ),
				$version
			);
		}

		$secrets = array();
		foreach ( array( '.git/HEAD', '.git/config', '.env', '.svn/entries', '.DS_Store', 'wp-config.php.bak', 'wp-config.php~', 'wp-config.php.old', 'wp-config.php.save', 'wp-config.php.orig', 'wp-config.bak', '.wp-config.php.swp' ) as $name ) {
			if ( self::served( site_url( $name ), true ) ) {
				$secrets[] = $name;
			}
		}
		if ( $secrets ) {
			$findings[] = DMSC_Report::finding(
				'secret-files',
				'files',
				'critical',
				__( 'Configuration or source control files are served to anyone', 'security-checkup-by-dottor-marc' ),
				__( 'A copy of wp-config.php gives the database password; a .git folder gives the whole source code and its history; .env usually contains passwords and API keys.', 'security-checkup-by-dottor-marc' ),
				__( 'Remove them from the web root now, then change every password they contain.', 'security-checkup-by-dottor-marc' ),
				$secrets
			);
		}
		return $findings;
	}

	/**
	 * Directory listing in the usual folders.
	 *
	 * @return array
	 */
	private static function directory_listing() {
		$listed = array();
		$dirs   = array(
			content_url( '/uploads/' ),
			content_url( '/plugins/' ),
			content_url( '/' ),
			includes_url( '/' ),
		);
		$upload = wp_get_upload_dir();
		if ( empty( $upload['error'] ) ) {
			$dirs[] = trailingslashit( $upload['baseurl'] ) . gmdate( 'Y' ) . '/';
		}
		foreach ( array_unique( $dirs ) as $url ) {
			$r = DMSC_Http::get( $url, array( 'limit_response_size' => 8192 ) );
			if ( 200 === wp_remote_retrieve_response_code( $r ) && preg_match( '/<title>\s*Index of|<h1>\s*Index of|Directory listing for/i', wp_remote_retrieve_body( $r ) ) ) {
				$listed[] = wp_make_link_relative( $url );
			}
		}
		if ( ! $listed ) {
			return array();
		}
		return array(
			DMSC_Report::finding(
				'directory-listing',
				'files',
				'medium',
				__( 'Folder contents are listed to anyone', 'security-checkup-by-dottor-marc' ),
				__( 'Anyone can browse these folders and find backups, logs and files that were never meant to be linked.', 'security-checkup-by-dottor-marc' ),
				__( 'Disable directory listing on the web server (Options -Indexes on Apache).', 'security-checkup-by-dottor-marc' ),
				$listed
			),
		);
	}

	/**
	 * Backups, logs, dumps and archives found on disk and then requested.
	 *
	 * @return array
	 */
	private static function candidates() {
		$found = self::find_candidates();
		$probe = array_slice( $found, 0, self::MAX_PROBES );

		$groups = array(
			'backup'  => array(),
			'log'     => array(),
			'archive' => array(),
		);
		$sizes  = array_fill_keys( array_keys( $groups ), 0 );
		$public = array();

		foreach ( $probe as $c ) {
			if ( 'backup' === $c['type'] && self::is_public_plugin_copy( $c['path'] ) ) {
				$public[] = $c['rel'];
				continue;
			}
			if ( ! self::served( $c['url'] ) ) {
				continue;
			}
			$groups[ $c['type'] ][] = sprintf( '%s (%s)', $c['rel'], size_format( $c['size'] ) );
			$sizes[ $c['type'] ]   += $c['size'];
		}

		$findings = array();
		$meta     = array(
			'backup'  => array(
				'high',
				__( 'Backup copies of files are downloadable', 'security-checkup-by-dottor-marc' ),
				__( 'A .bak, .old or ~ copy of a PHP file is not executed: the web server sends its source code, with whatever it contains (passwords, keys, logic of custom code).', 'security-checkup-by-dottor-marc' ),
			),
			'log'     => array(
				'high',
				__( 'Log files are downloadable', 'security-checkup-by-dottor-marc' ),
				__( 'Logs such as debug.log contain file paths, SQL queries, sometimes personal data and the payloads of past attacks.', 'security-checkup-by-dottor-marc' ),
			),
			'archive' => array(
				'critical',
				__( 'Archives or database dumps are downloadable', 'security-checkup-by-dottor-marc' ),
				__( 'A .zip or .sql file left in the web root is often a full backup: the whole database, users and password hashes included.', 'security-checkup-by-dottor-marc' ),
			),
		);
		foreach ( $groups as $type => $items ) {
			if ( ! $items ) {
				continue;
			}
			$findings[] = DMSC_Report::finding(
				'served-' . $type,
				'files',
				$meta[ $type ][0],
				$meta[ $type ][1],
				$meta[ $type ][2] . ' ' . sprintf(
					/* translators: %s: total size, e.g. 5.7 MB. */
					__( 'Total downloadable: %s.', 'security-checkup-by-dottor-marc' ),
					size_format( $sizes[ $type ] )
				),
				__( 'Delete them or move them outside the web root. Changing permissions does not help: the web server owns the files.', 'security-checkup-by-dottor-marc' ),
				$items
			);
		}
		if ( $public ) {
			$findings[] = DMSC_Report::finding(
				'backup-public-plugin',
				'files',
				'info',
				__( 'Backup copies identical to public plugin files', 'security-checkup-by-dottor-marc' ),
				__( 'Their content is already published on wordpress.org, so they reveal nothing. They can be deleted anyway.', 'security-checkup-by-dottor-marc' ),
				'',
				$public
			);
		}
		if ( count( $found ) > self::MAX_PROBES ) {
			$findings[] = DMSC_Report::finding(
				'files-truncated',
				'files',
				'info',
				sprintf(
					/* translators: 1: files checked, 2: files found. */
					__( 'Checked %1$d of %2$d suspicious files', 'security-checkup-by-dottor-marc' ),
					self::MAX_PROBES,
					count( $found )
				),
				__( 'The rest were not requested to keep the check light. Run it again after cleaning up.', 'security-checkup-by-dottor-marc' )
			);
		}
		if ( ! $findings ) {
			$findings[] = DMSC_Report::finding( 'files-ok', 'files', 'ok', __( 'No backup, log or archive is served', 'security-checkup-by-dottor-marc' ) );
		}
		return $findings;
	}

	/**
	 * Looks for candidate files in the root (not recursive) and in
	 * wp-content (recursive), archives first.
	 *
	 * @return array
	 */
	private static function find_candidates() {
		$out     = array();
		$visited = 0;
		$roots   = array(
			array( ABSPATH, false, site_url( '/' ) ),
			array( WP_CONTENT_DIR, true, content_url( '/' ) ),
		);
		foreach ( $roots as $root ) {
			list( $dir, $recursive, $base_url ) = $root;
			$dir = trailingslashit( wp_normalize_path( $dir ) );
			try {
				$inner = new RecursiveDirectoryIterator( $dir, FilesystemIterator::SKIP_DOTS );
				$it    = $recursive
					? new RecursiveIteratorIterator( $inner, RecursiveIteratorIterator::LEAVES_ONLY, RecursiveIteratorIterator::CATCH_GET_CHILD )
					: new IteratorIterator( $inner );
				foreach ( $it as $f ) {
					if ( ++$visited > self::MAX_VISIT ) {
						break 2;
					}
					if ( ! $f->isFile() ) {
						continue;
					}
					$type = self::classify( $f->getFilename(), $f->getSize() );
					if ( ! $type ) {
						continue;
					}
					$path  = wp_normalize_path( $f->getPathname() );
					$rel   = substr( $path, strlen( $dir ) );
					$out[] = array(
						'type' => $type,
						'path' => $path,
						'rel'  => ( $recursive ? 'wp-content/' : '' ) . $rel,
						'url'  => $base_url . implode( '/', array_map( 'rawurlencode', explode( '/', $rel ) ) ),
						'size' => $f->getSize(),
					);
				}
			} catch ( Exception $e ) {
				continue;
			}
		}
		$rank = array(
			'archive' => 0,
			'log'     => 1,
			'backup'  => 2,
		);
		usort(
			$out,
			static function ( $a, $b ) use ( $rank ) {
				return $rank[ $a['type'] ] <=> $rank[ $b['type'] ] ?: $b['size'] <=> $a['size'];
			}
		);
		return $out;
	}

	/**
	 * Type of a suspicious file, or null.
	 *
	 * @param string $name File name.
	 * @param int    $size Size in bytes.
	 * @return string|null
	 */
	private static function classify( $name, $size ) {
		if ( preg_match( '/(\.(bak|old|orig|save|swp|backup|copy|tmp)|~)$/i', $name ) ) {
			return 'backup';
		}
		if ( preg_match( '/\.log$/i', $name ) || in_array( $name, array( 'error_log', 'php_errorlog', 'debug.txt' ), true ) ) {
			return 'log';
		}
		if ( preg_match( '/\.sql(\.gz|\.zip|\.bz2)?$/i', $name ) ) {
			return 'archive';
		}
		if ( $size > self::BIG && preg_match( '/\.(zip|tar|tgz|gz|bz2|7z|rar|wpress|jpa)$/i', $name ) ) {
			return 'archive';
		}
		return null;
	}

	/**
	 * Whether a URL is served to an anonymous visitor with some content.
	 *
	 * @param string $url    URL.
	 * @param bool   $strict Also reject HTML pages (custom 404s answering 200).
	 * @return bool
	 */
	private static function served( $url, $strict = false ) {
		$r = DMSC_Http::get( $url, array( 'limit_response_size' => 2048 ) );
		if ( is_wp_error( $r ) || 200 !== wp_remote_retrieve_response_code( $r ) || '' === wp_remote_retrieve_body( $r ) ) {
			return false;
		}
		if ( $strict ) {
			$type = (string) wp_remote_retrieve_header( $r, 'content-type' );
			$body = ltrim( wp_remote_retrieve_body( $r ) );
			if ( false !== stripos( $type, 'text/html' ) || 0 === stripos( $body, '<!doctype' ) || 0 === stripos( $body, '<html' ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Whether a backup file inside a wordpress.org plugin is identical to the
	 * published original (so it reveals nothing).
	 *
	 * @param string $path Absolute path of the backup.
	 * @return bool
	 */
	private static function is_public_plugin_copy( $path ) {
		$plugins = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
		if ( 0 !== strpos( $path, $plugins ) ) {
			return false;
		}
		$rel   = substr( $path, strlen( $plugins ) );
		$parts = explode( '/', $rel, 2 );
		if ( count( $parts ) < 2 ) {
			return false;
		}
		list( $slug, $inner ) = $parts;
		$original             = preg_replace( '/(\.(bak|old|orig|save|swp|backup|copy|tmp)|~)$/i', '', $inner );

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( get_plugins() as $file => $data ) {
			if ( DMSC_Inventory::plugin_slug( $file ) !== $slug ) {
				continue;
			}
			$sums = DMSC_Integrity::plugin_checksums( $slug, $data['Version'] );
			return is_array( $sums ) && isset( $sums[ $original ] ) && in_array( md5_file( $path ), $sums[ $original ], true );
		}
		return false;
	}
}

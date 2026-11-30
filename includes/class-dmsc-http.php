<?php
/**
 * Requests from the site to itself ("loopback").
 *
 * Exposed files are checked by downloading them, not by reading the
 * configuration: file permissions say nothing here, because the web server
 * user owns the files (a -rw------- file is still served to anyone).
 *
 * Many hosts block loopback requests: when the site cannot reach itself the
 * checks that depend on it are reported as "not verifiable", never as passed.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Http {

	/**
	 * Cached result of the loopback test.
	 *
	 * @var bool|null
	 */
	private static $loopback = null;

	/**
	 * Request arguments for an anonymous visitor: no cookies, no redirects.
	 *
	 * @param array $extra Extra arguments.
	 * @return array
	 */
	public static function args( $extra = array() ) {
		return array_merge(
			array(
				'timeout'             => 8,
				'redirection'         => 0,
				'cookies'             => array(),
				'limit_response_size' => 4096,
				/** This filter is documented in wp-includes/class-wp-http-streams.php */
				'sslverify'           => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound
				'user-agent'          => 'SecurityCheckupByDottorMarc/' . DMSC_VERSION . '; ' . home_url( '/' ),
			),
			$extra
		);
	}

	/**
	 * GET as an anonymous visitor.
	 *
	 * @param string $url  URL.
	 * @param array  $args Extra arguments.
	 * @return array|WP_Error
	 */
	public static function get( $url, $args = array() ) {
		return wp_remote_get( $url, self::args( $args ) );
	}

	/**
	 * POST as an anonymous visitor.
	 *
	 * @param string $url  URL.
	 * @param array  $args Extra arguments.
	 * @return array|WP_Error
	 */
	public static function post( $url, $args = array() ) {
		return wp_remote_post( $url, self::args( $args ) );
	}

	/**
	 * Whether the site can request its own home page.
	 *
	 * @return bool
	 */
	public static function loopback_ok() {
		if ( null === self::$loopback ) {
			$r              = self::get( home_url( '/' ) );
			self::$loopback = ! is_wp_error( $r ) && wp_remote_retrieve_response_code( $r ) > 0;
		}
		return self::$loopback;
	}

	/**
	 * "Not verifiable" finding for checks that need the loopback.
	 *
	 * @param string $id      Machine id.
	 * @param string $section Section.
	 * @param string $what    What could not be checked.
	 * @return array
	 */
	public static function unknown( $id, $section, $what ) {
		return DMSC_Report::finding(
			$id,
			$section,
			'unknown',
			$what,
			__( 'The site cannot send requests to itself (the host or a firewall blocks them), so this check cannot run from here. It is not a pass: it has to be verified from outside.', 'security-checkup-by-dottor-marc' )
		);
	}
}

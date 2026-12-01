<?php
/**
 * Authentication surface: XML-RPC, application passwords, user enumeration,
 * login rate limiting, wp-config.php, HTTPS and secret keys.
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Auth {

	/**
	 * Known plugins that limit login attempts.
	 */
	const LOGIN_LIMIT_PLUGINS = array(
		'limit-login-attempts-reloaded',
		'limit-login-attempts',
		'wp-limit-login-attempts',
		'login-lockdown',
		'loginizer',
		'wordfence',
		'better-wp-security',
		'ithemes-security-pro',
		'all-in-one-wp-security-and-firewall',
		'sucuri-scanner',
		'wp-cerber',
		'shield-security',
		'defender-security',
		'wp-defender',
		'jetpack',
		'cleantalk-spam-protect',
	);

	/**
	 * Secret keys and salts in wp-config.php.
	 */
	const SALTS = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );

	/**
	 * Runs the checks.
	 *
	 * @return array Findings.
	 */
	public static function run() {
		$findings = array_merge(
			self::xmlrpc(),
			self::user_enumeration(),
			self::application_passwords(),
			self::login_limit(),
			self::wp_config(),
			self::https(),
			self::salts()
		);
		return $findings;
	}

	/**
	 * XML-RPC and system.multicall.
	 *
	 * @return array
	 */
	private static function xmlrpc() {
		if ( ! DMSC_Http::loopback_ok() ) {
			return array( DMSC_Http::unknown( 'xmlrpc-unknown', 'auth', __( 'XML-RPC not verifiable', 'dottor-marc-security-checkup' ) ) );
		}
		$r = DMSC_Http::post(
			site_url( 'xmlrpc.php' ),
			array(
				'headers' => array( 'Content-Type' => 'text/xml' ),
				'body'    => '<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>',
				'limit_response_size' => 65536,
			)
		);
		$body = is_wp_error( $r ) ? '' : wp_remote_retrieve_body( $r );
		if ( 200 !== wp_remote_retrieve_response_code( $r ) || false === strpos( $body, '<methodResponse>' ) ) {
			return array(
				DMSC_Report::finding( 'xmlrpc-off', 'auth', 'ok', __( 'XML-RPC is not reachable', 'dottor-marc-security-checkup' ) ),
			);
		}
		$multicall = false !== strpos( $body, 'system.multicall' );
		return array(
			DMSC_Report::finding(
				'xmlrpc-on',
				'auth',
				$multicall ? 'medium' : 'low',
				$multicall
					? __( 'XML-RPC is active, with system.multicall', 'dottor-marc-security-checkup' )
					: __( 'XML-RPC is active', 'dottor-marc-security-checkup' ),
				$multicall
					? __( 'system.multicall lets an attacker try hundreds of passwords in a single request, which also slips past many login limits.', 'dottor-marc-security-checkup' )
					: __( 'XML-RPC is an old remote access interface, rarely needed today (the Jetpack plugin and some mobile apps still use it).', 'dottor-marc-security-checkup' ),
				__( 'If nothing uses it, block xmlrpc.php on the web server or disable it with a security plugin.', 'dottor-marc-security-checkup' )
			),
		);
	}

	/**
	 * Usernames readable by anyone through the REST API or ?author=N.
	 *
	 * @return array
	 */
	private static function user_enumeration() {
		if ( ! DMSC_Http::loopback_ok() ) {
			return array( DMSC_Http::unknown( 'user-enum-unknown', 'auth', __( 'User enumeration not verifiable', 'dottor-marc-security-checkup' ) ) );
		}
		$ways = array();

		$r = DMSC_Http::get( rest_url( 'wp/v2/users' ), array( 'limit_response_size' => 65536 ) );
		if ( 200 === wp_remote_retrieve_response_code( $r ) ) {
			$list = json_decode( wp_remote_retrieve_body( $r ), true );
			if ( is_array( $list ) && isset( $list[0]['slug'] ) ) {
				$ways[] = sprintf(
					/* translators: %d: number of users listed. */
					__( '/wp-json/wp/v2/users lists %d users with their login slug', 'dottor-marc-security-checkup' ),
					count( $list )
				);
			}
		}

		$admins = get_users(
			array(
				'role'   => 'administrator',
				'number' => 1,
				'fields' => 'ID',
			)
		);
		if ( $admins ) {
			$r        = DMSC_Http::get( add_query_arg( 'author', (int) $admins[0], home_url( '/' ) ) );
			$location = wp_remote_retrieve_header( $r, 'location' );
			if ( $location && false !== strpos( $location, '/author/' ) ) {
				$ways[] = __( '?author=N redirects to the author page, which contains the username', 'dottor-marc-security-checkup' );
			}
		}

		if ( ! $ways ) {
			return array( DMSC_Report::finding( 'user-enum-off', 'auth', 'ok', __( 'Usernames are not exposed', 'dottor-marc-security-checkup' ) ) );
		}
		return array(
			DMSC_Report::finding(
				'user-enum',
				'auth',
				'low',
				__( 'Usernames can be read by anyone', 'dottor-marc-security-checkup' ),
				__( 'A brute-force attack that knows the usernames only has to guess the passwords.', 'dottor-marc-security-checkup' ),
				__( 'Restrict the users endpoint of the REST API to logged-in users and block ?author= requests (most security plugins do both).', 'dottor-marc-security-checkup' ),
				$ways
			),
		);
	}

	/**
	 * Application passwords.
	 *
	 * @return array
	 */
	private static function application_passwords() {
		if ( ! wp_is_application_passwords_available() ) {
			return array( DMSC_Report::finding( 'app-passwords-off', 'auth', 'ok', __( 'Application passwords are disabled', 'dottor-marc-security-checkup' ) ) );
		}
		$with = array();
		foreach ( get_users( array( 'fields' => array( 'ID', 'user_login' ), 'number' => 2000 ) ) as $u ) {
			$n = count( WP_Application_Passwords::get_user_application_passwords( $u->ID ) );
			if ( $n ) {
				$with[] = sprintf( '%s: %d', $u->user_login, $n );
			}
		}
		return array(
			DMSC_Report::finding(
				'app-passwords',
				'auth',
				$with ? 'low' : 'info',
				$with
					? __( 'Application passwords in use', 'dottor-marc-security-checkup' )
					: __( 'Application passwords are enabled but nobody uses them', 'dottor-marc-security-checkup' ),
				__( 'An application password gives access to the REST API and XML-RPC and is not covered by two-factor authentication.', 'dottor-marc-security-checkup' ),
				$with
					? __( 'Revoke the ones that are no longer used (Users > Profile).', 'dottor-marc-security-checkup' )
					: __( 'If no integration needs them, disable them (filter wp_is_application_passwords_available or a security plugin).', 'dottor-marc-security-checkup' ),
				$with
			),
		);
	}

	/**
	 * A limit on login attempts.
	 *
	 * @return array
	 */
	private static function login_limit() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( array_keys( get_plugins() ) as $file ) {
			if ( is_plugin_active( $file ) && in_array( DMSC_Inventory::plugin_slug( $file ), self::LOGIN_LIMIT_PLUGINS, true ) ) {
				return array( DMSC_Report::finding( 'login-limit', 'auth', 'ok', __( 'A plugin limits login attempts', 'dottor-marc-security-checkup' ) ) );
			}
		}
		return array(
			DMSC_Report::finding(
				'no-login-limit',
				'auth',
				'medium',
				__( 'No limit on login attempts found', 'dottor-marc-security-checkup' ),
				__( 'WordPress accepts unlimited password attempts. The limit may exist at server level (firewall, host), which a plugin cannot see.', 'dottor-marc-security-checkup' ),
				__( 'Ask your host, or install a plugin that limits login attempts.', 'dottor-marc-security-checkup' )
			),
		);
	}

	/**
	 * Position and permissions of wp-config.php, debug, file editor.
	 *
	 * @return array
	 */
	private static function wp_config() {
		$findings = array();
		$file     = file_exists( ABSPATH . 'wp-config.php' ) ? ABSPATH . 'wp-config.php' : dirname( ABSPATH ) . '/wp-config.php';
		if ( is_file( $file ) ) {
			$perms = fileperms( $file ) & 0777;
			if ( $perms & 0002 ) {
				$findings[] = DMSC_Report::finding(
					'wpconfig-world-writable',
					'auth',
					'high',
					__( 'wp-config.php can be modified by any user of the server', 'dottor-marc-security-checkup' ),
					sprintf(
						/* translators: %s: permissions, e.g. 0666. */
						__( 'Permissions %s. On shared hosting, other accounts on the same server can change the database credentials or add code.', 'dottor-marc-security-checkup' ),
						sprintf( '%04o', $perms )
					),
					__( 'Set the permissions to 0640 or 0600.', 'dottor-marc-security-checkup' )
				);
			} elseif ( $perms & 0004 ) {
				$findings[] = DMSC_Report::finding(
					'wpconfig-world-readable',
					'auth',
					'low',
					__( 'wp-config.php can be read by any user of the server', 'dottor-marc-security-checkup' ),
					sprintf(
						/* translators: %s: permissions, e.g. 0644. */
						__( 'Permissions %s. It matters on shared hosting, where other accounts on the same server could read the database password. It does not protect against the web: the web server owns the file anyway.', 'dottor-marc-security-checkup' ),
						sprintf( '%04o', $perms )
					),
					__( 'Set the permissions to 0640 or 0600 if the host allows it.', 'dottor-marc-security-checkup' )
				);
			}
		}

		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ) && ini_get( 'display_errors' ) ) {
			$findings[] = DMSC_Report::finding(
				'debug-display',
				'auth',
				'high',
				__( 'PHP errors are shown to visitors', 'dottor-marc-security-checkup' ),
				__( 'WP_DEBUG is on and errors are displayed: they reveal file paths, queries and plugin internals.', 'dottor-marc-security-checkup' ),
				__( 'Set WP_DEBUG to false on the live site, or at least WP_DEBUG_DISPLAY to false.', 'dottor-marc-security-checkup' )
			);
		}

		if ( ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) && ! ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) ) {
			$findings[] = DMSC_Report::finding(
				'file-editor',
				'auth',
				'low',
				__( 'Plugins and themes can be edited from the dashboard', 'dottor-marc-security-checkup' ),
				__( 'Whoever gets an administrator session can write PHP code into the site in two clicks.', 'dottor-marc-security-checkup' ),
				__( "Add define( 'DISALLOW_FILE_EDIT', true ); to wp-config.php.", 'dottor-marc-security-checkup' )
			);
		}
		return $findings;
	}

	/**
	 * HTTPS and secure cookies.
	 *
	 * @return array
	 */
	private static function https() {
		if ( 'https' !== wp_parse_url( home_url(), PHP_URL_SCHEME ) ) {
			return array(
				DMSC_Report::finding(
					'no-https',
					'auth',
					'high',
					__( 'The site does not use HTTPS', 'dottor-marc-security-checkup' ),
					__( 'Passwords and login cookies travel in clear text, and session cookies cannot be marked as secure.', 'dottor-marc-security-checkup' ),
					__( 'Enable a certificate (free with most hosts) and change the site address to https:// in Settings > General.', 'dottor-marc-security-checkup' )
				),
			);
		}
		if ( ! force_ssl_admin() && 'https' !== wp_parse_url( site_url(), PHP_URL_SCHEME ) ) {
			return array(
				DMSC_Report::finding(
					'admin-no-https',
					'auth',
					'medium',
					__( 'The dashboard is not forced to HTTPS', 'dottor-marc-security-checkup' ),
					__( 'The login cookie may be sent over plain HTTP.', 'dottor-marc-security-checkup' ),
					__( "Add define( 'FORCE_SSL_ADMIN', true ); to wp-config.php.", 'dottor-marc-security-checkup' )
				),
			);
		}
		return array( DMSC_Report::finding( 'https', 'auth', 'ok', __( 'Site and dashboard use HTTPS', 'dottor-marc-security-checkup' ) ) );
	}

	/**
	 * Secret keys and salts. Values are never shown or sent anywhere.
	 *
	 * @return array
	 */
	private static function salts() {
		$weak   = array();
		$values = array();
		foreach ( self::SALTS as $c ) {
			$v = defined( $c ) ? (string) constant( $c ) : '';
			if ( '' === $v || 'put your unique phrase here' === $v || strlen( $v ) < 32 ) {
				$weak[] = $c;
			}
			$values[ $c ] = $v;
		}
		$dupes = array_keys( array_filter( array_count_values( array_filter( $values ) ), static function ( $n ) {
			return $n > 1;
		} ) );
		foreach ( $values as $c => $v ) {
			if ( '' !== $v && in_array( $v, $dupes, true ) && ! in_array( $c, $weak, true ) ) {
				$weak[] = $c;
			}
		}
		if ( ! $weak ) {
			return array( DMSC_Report::finding( 'salts-ok', 'auth', 'ok', __( 'Secret keys are set and unique', 'dottor-marc-security-checkup' ) ) );
		}
		return array(
			DMSC_Report::finding(
				'salts-weak',
				'auth',
				'low',
				__( 'Secret keys missing, default, short or repeated', 'dottor-marc-security-checkup' ),
				__( 'WordPress replaces them with random values stored in the database, so the site is not open; but whoever reads the database also gets the keys that sign login cookies.', 'dottor-marc-security-checkup' ),
				__( 'Generate new keys at https://api.wordpress.org/secret-key/1.1/salt/ and paste them into wp-config.php (everyone will be logged out). Use different keys on staging and live sites.', 'dottor-marc-security-checkup' ),
				$weak
			),
		);
	}
}

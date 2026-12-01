<?php
/**
 * Verification by Dottor Box: an inventory endpoint for the Dottor Box
 * scanner, off by default.
 *
 * Nothing leaves the site on its own. When the site owner turns the option
 * on, the endpoint answers ONLY requests signed with the Dottor Box private
 * key (Ed25519), for this very site, at most five minutes old and never seen
 * before. Anything else gets the same 404 as a route that does not exist.
 * The answer is encrypted for the scanner (X25519 + HKDF-SHA256 +
 * ChaCha20-Poly1305), so even a proxy that terminates HTTPS cannot read it.
 *
 * The scanner uses the exact inventory to check vulnerabilities by version
 * and to choose which tests to run, instead of guessing from outside.
 *
 * Request:  POST /wp-json/dmsc/v1/inventory
 *           body:   {"v":1,"kid":"k1","enc":"e1","host":"example.com","ts":1764000000,"nonce":"<base64 16 bytes>","lang":"it_IT"}
 *           header: X-DMSC-Signature: base64(Ed25519 signature of the raw body)
 * Response: {"v":1,"kid":"e1","epk":"<b64>","nonce":"<b64>","ct":"<b64>"}
 *           key   = HKDF-SHA256(X25519(eph_sk, scanner_pk), 32, info "dmsc-v1-inventory", salt epk||scanner_pk)
 *           ct    = ChaCha20-Poly1305-IETF(json, aad epk, nonce, key) (tag appended)
 *
 * @package DottorMarcSecurityCheckup
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Remote {

	/**
	 * Dottor Box public keys that may sign requests. Two are shipped so the
	 * private key can be rotated without breaking installed plugins.
	 */
	const SIGN_KEYS = array(
		'k1' => 'jYWcq9j9ZZHADU/jcGBW/EQHCp8Ly7n1ur4Mp/cryIM=',
		'k2' => 'Ey2dcY9Tfhmdy6mde8Man8cMF1h+3ZstZHkB7/gmaOM=',
	);

	/**
	 * Dottor Box public keys the answer is encrypted for.
	 */
	const ENC_KEYS = array(
		'e1' => 'XrUfYt7zN2hkNQJYbgxriFQVOdt8WyWqkMitOPBgxT8=',
		'e2' => 'Ixa5+aV8XuxCFGQimsZtHROMjc43BwFBQ0iaOouUlgQ=',
	);

	const MAX_AGE       = 300;
	const NONCES        = 'dmsc_nonces';
	const LAST_VERIFIED = 'dmsc_last_verified';
	const RATE          = 'dmsc_rate';

	/**
	 * Registers the route, only when the owner allowed it.
	 */
	public static function register() {
		if ( ! DMSC_Plugin::setting( 'remote' ) ) {
			return;
		}
		register_rest_route(
			'dmsc/v1',
			'/inventory',
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'handle' ),
				'show_in_index'       => false,
				// Public on purpose: the request is authenticated by its signature, checked in handle().
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Answers a signed request.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function handle( $request ) {
		$raw = $request->get_body();
		$req = self::verify( $raw, (string) $request->get_header( 'x_dmsc_signature' ) );
		if ( ! $req ) {
			return self::not_found();
		}
		update_option( self::LAST_VERIFIED, time(), false );

		$payload = array(
			'v'         => 1,
			'plugin'    => DMSC_VERSION,
			'host'      => $req['host'],
			'time'      => time(),
			'inventory' => DMSC_Inventory::collect(),
			'findings'  => self::fresh_findings( isset( $req['lang'] ) ? (string) $req['lang'] : 'en_US' ),
		);
		$sealed  = self::seal( wp_json_encode( $payload ), $req['enc'] );
		if ( ! $sealed ) {
			return self::not_found();
		}
		$response = new WP_REST_Response( $sealed, 200 );
		$response->header( 'Cache-Control', 'no-store' );
		return $response;
	}

	/**
	 * Checks signature, host, age, nonce and rate. Returns the decoded request
	 * or null.
	 *
	 * @param string $raw       Raw body.
	 * @param string $signature Base64 signature.
	 * @return array|null
	 */
	public static function verify( $raw, $signature ) {
		if ( ! self::rate_ok() || strlen( $raw ) > 2048 ) {
			return null;
		}
		$req = json_decode( $raw, true );
		if ( ! is_array( $req ) || ! isset( $req['v'], $req['kid'], $req['enc'], $req['host'], $req['ts'], $req['nonce'] ) || 1 !== $req['v'] ) {
			return null;
		}
		if ( ! isset( self::SIGN_KEYS[ $req['kid'] ], self::ENC_KEYS[ $req['enc'] ] ) ) {
			return null;
		}
		$sig = base64_decode( $signature, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Signature transport.
		$pub = base64_decode( self::SIGN_KEYS[ $req['kid'] ], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Public key.
		if ( ! $sig || 64 !== strlen( $sig ) ) {
			return null;
		}
		if ( ! self::signature_ok( $raw, $sig, $pub ) ) {
			return null;
		}
		if ( ! self::host_matches( (string) $req['host'] ) ) {
			return null;
		}
		if ( abs( time() - (int) $req['ts'] ) > self::MAX_AGE ) {
			return null;
		}
		if ( ! self::nonce_fresh( (string) $req['nonce'] ) ) {
			return null;
		}
		return $req;
	}

	/**
	 * Ed25519 signature check.
	 *
	 * @param string $raw Signed bytes.
	 * @param string $sig Raw 64-byte signature.
	 * @param string $pub Raw 32-byte public key.
	 * @return bool
	 */
	public static function signature_ok( $raw, $sig, $pub ) {
		try {
			return sodium_crypto_sign_verify_detached( $sig, $raw, $pub );
		} catch ( Exception $e ) {
			return false;
		}
	}

	/**
	 * Whether the signed host is this site (with or without www.).
	 *
	 * @param string $host Host in the request.
	 * @return bool
	 */
	private static function host_matches( $host ) {
		$own  = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$host = strtolower( $host );
		$bare = static function ( $h ) {
			return 0 === strpos( $h, 'www.' ) ? substr( $h, 4 ) : $h;
		};
		return '' !== $own && $bare( $own ) === $bare( $host );
	}

	/**
	 * Accepts a nonce once within the validity window.
	 *
	 * @param string $nonce Nonce.
	 * @return bool
	 */
	private static function nonce_fresh( $nonce ) {
		if ( strlen( $nonce ) < 16 || strlen( $nonce ) > 64 ) {
			return false;
		}
		$seen = get_option( self::NONCES, array() );
		$seen = is_array( $seen ) ? $seen : array();
		$now  = time();
		foreach ( $seen as $n => $t ) {
			if ( $t < $now - 2 * self::MAX_AGE ) {
				unset( $seen[ $n ] );
			}
		}
		$key = hash( 'sha256', $nonce );
		if ( isset( $seen[ $key ] ) ) {
			return false;
		}
		$seen[ $key ] = $now;
		update_option( self::NONCES, $seen, false );
		return true;
	}

	/**
	 * At most 30 requests a minute, valid or not.
	 *
	 * @return bool
	 */
	private static function rate_ok() {
		$minute = (int) floor( time() / 60 );
		$rate   = get_transient( self::RATE );
		if ( ! is_array( $rate ) || $rate['m'] !== $minute ) {
			$rate = array(
				'm' => $minute,
				'n' => 0,
			);
		}
		++$rate['n'];
		set_transient( self::RATE, $rate, 120 );
		return $rate['n'] <= 30;
	}

	/**
	 * Encrypts the answer for the Dottor Box scanner.
	 *
	 * @param string $plain Plain text.
	 * @param string $kid   Encryption key id.
	 * @return array|null
	 */
	public static function seal( $plain, $kid ) {
		$scanner = base64_decode( self::ENC_KEYS[ $kid ], true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Public key.
		return self::seal_for( $plain, $kid, $scanner );
	}

	/**
	 * Encrypts for a raw X25519 public key.
	 *
	 * @param string $plain   Plain text.
	 * @param string $kid     Key id written in the envelope.
	 * @param string $scanner Raw 32-byte public key.
	 * @return array|null
	 */
	public static function seal_for( $plain, $kid, $scanner ) {
		try {
			$eph     = sodium_crypto_box_keypair();
			$eph_sk  = sodium_crypto_box_secretkey( $eph );
			$eph_pk  = sodium_crypto_box_publickey( $eph );
			$shared  = sodium_crypto_scalarmult( $eph_sk, $scanner );
			$key     = hash_hkdf( 'sha256', $shared, 32, 'dmsc-v1-inventory', $eph_pk . $scanner );
			$nonce   = random_bytes( 12 );
			$ct      = sodium_crypto_aead_chacha20poly1305_ietf_encrypt( $plain, $eph_pk, $nonce, $key );
		} catch ( Exception $e ) {
			return null;
		}
		return array(
			'v'     => 1,
			'kid'   => $kid,
			'epk'   => base64_encode( $eph_pk ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary transport.
			'nonce' => base64_encode( $nonce ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary transport.
			'ct'    => base64_encode( $ct ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary transport.
		);
	}

	/**
	 * Languages the findings can be returned in.
	 */
	const LANGS = array( 'en_US', 'it_IT', 'de_DE', 'es_ES' );

	/**
	 * Findings that list user names: only their count leaves the site.
	 */
	const PERSONAL = array( 'user-direct-caps', 'admins-recent', 'admins-count', 'app-passwords' );

	/**
	 * A checkup run now, in the requested language, cached for ten minutes so
	 * that repeated requests do not load the site. Findings that would list
	 * user names keep only their count.
	 *
	 * @param string $lang Locale.
	 * @return array
	 */
	private static function fresh_findings( $lang ) {
		$lang  = in_array( $lang, self::LANGS, true ) ? $lang : 'en_US';
		$cache = get_transient( 'dmsc_remote_' . $lang );
		if ( is_array( $cache ) ) {
			return $cache;
		}
		$domain = 'dottor-marc-security-checkup';
		unload_textdomain( $domain );
		if ( 'en_US' !== $lang ) {
			// Language pack from translate.wordpress.org, if installed.
			load_textdomain( $domain, WP_LANG_DIR . '/plugins/' . $domain . '-' . $lang . '.mo' );
		}
		$findings = DMSC_Plugin::run_all();
		// Back to the site language: WordPress reloads it when next needed.
		unload_textdomain( $domain, true );

		foreach ( $findings as $i => $f ) {
			if ( in_array( $f['id'], self::PERSONAL, true ) ) {
				$findings[ $i ]['items'] = array();
			}
		}
		set_transient( 'dmsc_remote_' . $lang, $findings, 10 * MINUTE_IN_SECONDS );
		return $findings;
	}

	/**
	 * Same answer as a route that does not exist.
	 *
	 * @return WP_Error
	 */
	private static function not_found() {
		return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
	}

	/**
	 * Time of the last valid request from Dottor Box, or 0.
	 *
	 * @return int
	 */
	public static function last_verified() {
		return (int) get_option( self::LAST_VERIFIED, 0 );
	}
}

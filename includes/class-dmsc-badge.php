<?php
/**
 * "Site protected by Dottor Marc" badge in the site footer.
 *
 * Off by default (wordpress.org does not allow credits on the public site
 * without the owner's consent) and available only while Dottor Box is
 * actually verifying the site: a valid signed request in the last 30 days.
 * Otherwise anyone could switch it on and the badge would mean nothing.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Badge {

	const VALID_FOR = 30 * DAY_IN_SECONDS;

	/**
	 * Whether the badge can be shown now.
	 *
	 * @return bool
	 */
	public static function available() {
		$last = DMSC_Remote::last_verified();
		return DMSC_Plugin::setting( 'remote' ) && $last && $last > time() - self::VALID_FOR;
	}

	/**
	 * Prints the badge in the footer.
	 */
	public static function render() {
		if ( ! DMSC_Plugin::setting( 'badge' ) || ! self::available() ) {
			return;
		}
		$host = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$url  = add_query_arg( 'sito', rawurlencode( $host ), 'https://dottorbox.it/verifica/' );
		printf(
			'<div class="dmsc-badge" style="%1$s"><a href="%2$s" target="_blank" rel="noopener" style="%3$s">%4$s</a></div>',
			esc_attr( 'text-align:center;font-size:12px;line-height:1.5;padding:8px 0;' ),
			esc_url( $url ),
			esc_attr( 'color:inherit;text-decoration:none;opacity:.8;' ),
			'&#128737;&#xFE0F; ' . esc_html__( 'Site protected by Dottor Marc', 'security-checkup-by-dottor-marc' )
		);
	}
}

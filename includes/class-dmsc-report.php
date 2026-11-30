<?php
/**
 * Findings and the stored report.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

/**
 * A finding is a plain array:
 *   id       stable machine id, also used by the Dottor Box scanner
 *   section  integrity | users | auth | files | inventory
 *   severity critical | high | medium | low | info | ok | unknown
 *   title    one line, translated
 *   detail   explanation, translated
 *   fix      what to do, translated (optional)
 *   items    list of strings (files, users, roles...) (optional)
 *
 * "unknown" means the check could not run from here (for example the site
 * cannot request itself): it is never reported as passed.
 */
class DMSC_Report {

	const OPTION = 'dmsc_report';

	const SEVERITIES = array( 'critical', 'high', 'medium', 'low', 'info', 'unknown', 'ok' );

	/**
	 * Most items shown for a single finding: the rest is summarised.
	 */
	const MAX_ITEMS = 50;

	/**
	 * Builds a finding.
	 *
	 * @param string $id       Machine id.
	 * @param string $section  Section.
	 * @param string $severity Severity.
	 * @param string $title    Title.
	 * @param string $detail   Detail.
	 * @param string $fix      Suggested fix.
	 * @param array  $items    Affected items.
	 * @return array
	 */
	public static function finding( $id, $section, $severity, $title, $detail = '', $fix = '', $items = array() ) {
		$total = count( $items );
		if ( $total > self::MAX_ITEMS ) {
			$items   = array_slice( $items, 0, self::MAX_ITEMS );
			$items[] = sprintf(
				/* translators: %d: number of further items not listed. */
				__( '…and %d more', 'security-checkup-by-dottor-marc' ),
				$total - self::MAX_ITEMS
			);
		}
		return array(
			'id'       => $id,
			'section'  => $section,
			'severity' => $severity,
			'title'    => $title,
			'detail'   => $detail,
			'fix'      => $fix,
			'items'    => array_values( $items ),
			'count'    => $total,
		);
	}

	/**
	 * Section labels, in display order.
	 *
	 * @return array
	 */
	public static function sections() {
		return array(
			'integrity' => __( 'Integrity and updates', 'security-checkup-by-dottor-marc' ),
			'users'     => __( 'Who can do what', 'security-checkup-by-dottor-marc' ),
			'auth'      => __( 'Authentication surface', 'security-checkup-by-dottor-marc' ),
			'files'     => __( 'Files that should not be served', 'security-checkup-by-dottor-marc' ),
		);
	}

	/**
	 * Severity labels.
	 *
	 * @return array
	 */
	public static function severity_labels() {
		return array(
			'critical' => __( 'Critical', 'security-checkup-by-dottor-marc' ),
			'high'     => __( 'High', 'security-checkup-by-dottor-marc' ),
			'medium'   => __( 'Medium', 'security-checkup-by-dottor-marc' ),
			'low'      => __( 'Low', 'security-checkup-by-dottor-marc' ),
			'info'     => __( 'Info', 'security-checkup-by-dottor-marc' ),
			'unknown'  => __( 'Not verifiable', 'security-checkup-by-dottor-marc' ),
			'ok'       => __( 'OK', 'security-checkup-by-dottor-marc' ),
		);
	}

	/**
	 * Sorts findings by severity, worst first.
	 *
	 * @param array $findings Findings.
	 * @return array
	 */
	public static function sort( $findings ) {
		$order = array_flip( self::SEVERITIES );
		usort(
			$findings,
			function ( $a, $b ) use ( $order ) {
				return $order[ $a['severity'] ] <=> $order[ $b['severity'] ];
			}
		);
		return $findings;
	}

	/**
	 * Counts findings per severity.
	 *
	 * @param array $findings Findings.
	 * @return array
	 */
	public static function counts( $findings ) {
		$counts = array_fill_keys( self::SEVERITIES, 0 );
		foreach ( $findings as $f ) {
			++$counts[ $f['severity'] ];
		}
		return $counts;
	}

	/**
	 * Saves a finished report.
	 *
	 * @param array $findings Findings.
	 */
	public static function save( $findings ) {
		update_option(
			self::OPTION,
			array(
				'time'     => time(),
				'version'  => DMSC_VERSION,
				'findings' => self::sort( $findings ),
			),
			false
		);
	}

	/**
	 * Last saved report, or null.
	 *
	 * @return array|null
	 */
	public static function load() {
		$r = get_option( self::OPTION );
		return is_array( $r ) && isset( $r['findings'] ) ? $r : null;
	}
}

<?php
/**
 * Removes everything the plugin stored.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

foreach ( array( 'dmsc_settings', 'dmsc_report', 'dmsc_last_verified', 'dmsc_nonces' ) as $dmsc_option ) {
	delete_option( $dmsc_option );
}
delete_transient( 'dmsc_rate' );

global $wpdb;
// Cached checksums and runs in progress.
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\\_transient\\_dmsc\\_%' OR option_name LIKE '\\_transient\\_timeout\\_dmsc\\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

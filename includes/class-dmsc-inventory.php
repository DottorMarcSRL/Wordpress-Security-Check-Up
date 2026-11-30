<?php
/**
 * Inventory: WordPress, PHP, plugins and themes with exact versions.
 *
 * It is what the Dottor Box scanner cannot reliably see from outside (many
 * sites hide plugin readme files), and it is the base of the integrity check.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Inventory {

	/**
	 * Collects the inventory.
	 *
	 * @return array
	 */
	public static function collect() {
		global $wp_version, $wpdb;

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$updates = get_site_transient( 'update_plugins' );
		$plugins = array();
		foreach ( get_plugins() as $file => $data ) {
			$plugins[] = array(
				'file'           => $file,
				'slug'           => self::plugin_slug( $file ),
				'name'           => $data['Name'],
				'version'        => $data['Version'],
				'active'         => is_plugin_active( $file ),
				'network_active' => is_multisite() && is_plugin_active_for_network( $file ),
				'update'         => isset( $updates->response[ $file ]->new_version ) ? $updates->response[ $file ]->new_version : null,
				'auto_update'    => in_array( $file, (array) get_site_option( 'auto_update_plugins', array() ), true ),
			);
		}

		$mu = array();
		foreach ( get_mu_plugins() as $file => $data ) {
			$mu[] = array(
				'file'    => $file,
				'name'    => $data['Name'],
				'version' => $data['Version'],
			);
		}

		$theme_updates = get_site_transient( 'update_themes' );
		$active_theme  = get_stylesheet();
		$parent_theme  = get_template();
		$themes        = array();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$themes[] = array(
				'slug'    => $slug,
				'name'    => $theme->get( 'Name' ),
				'version' => $theme->get( 'Version' ),
				'active'  => $slug === $active_theme,
				'parent'  => $slug === $parent_theme && $parent_theme !== $active_theme,
				'update'  => isset( $theme_updates->response[ $slug ]['new_version'] ) ? $theme_updates->response[ $slug ]['new_version'] : null,
			);
		}

		$core_update = null;
		$core        = get_site_transient( 'update_core' );
		if ( isset( $core->updates ) && is_array( $core->updates ) ) {
			foreach ( $core->updates as $u ) {
				if ( isset( $u->response, $u->current ) && 'upgrade' === $u->response ) {
					$core_update = $u->current;
					break;
				}
			}
		}

		return array(
			'wordpress'   => array(
				'version'   => $wp_version,
				'update'    => $core_update,
				'locale'    => get_locale(),
				'multisite' => is_multisite(),
			),
			'php'         => PHP_VERSION,
			'database'    => $wpdb->db_server_info(),
			'server'      => isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '',
			'plugins'     => $plugins,
			'mu_plugins'  => $mu,
			'dropins'     => array_keys( get_dropins() ),
			'themes'      => $themes,
			'collected'   => time(),
		);
	}

	/**
	 * Slug of a plugin from its file: the folder, or the file name for a
	 * single-file plugin.
	 *
	 * @param string $file Plugin file relative to the plugins folder.
	 * @return string
	 */
	public static function plugin_slug( $file ) {
		$dir = dirname( $file );
		return '.' === $dir ? basename( $file, '.php' ) : $dir;
	}
}

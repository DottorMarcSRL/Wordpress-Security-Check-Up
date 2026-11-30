<?php
/**
 * Plugin Name:       Security Checkup by Dottor Marc
 * Plugin URI:        https://dottorbox.it/
 * Description:       Finds the main security risks of this WordPress site: modified core and plugin files, risky users and roles, authentication weak spots and files that should not be served.
 * Version:           1.0.1
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            Dottor Marc
 * Author URI:        https://www.dottormarc.it/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       security-checkup-by-dottor-marc
 * Domain Path:       /languages
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

define( 'DMSC_VERSION', '1.0.1' );
define( 'DMSC_FILE', __FILE__ );
define( 'DMSC_DIR', plugin_dir_path( __FILE__ ) );
define( 'DMSC_URL', plugin_dir_url( __FILE__ ) );

require_once DMSC_DIR . 'includes/class-dmsc-report.php';
require_once DMSC_DIR . 'includes/class-dmsc-http.php';
require_once DMSC_DIR . 'includes/class-dmsc-inventory.php';
require_once DMSC_DIR . 'includes/class-dmsc-integrity.php';
require_once DMSC_DIR . 'includes/class-dmsc-users.php';
require_once DMSC_DIR . 'includes/class-dmsc-auth.php';
require_once DMSC_DIR . 'includes/class-dmsc-files.php';
require_once DMSC_DIR . 'includes/class-dmsc-remote.php';
require_once DMSC_DIR . 'includes/class-dmsc-badge.php';
require_once DMSC_DIR . 'includes/class-dmsc-plugin.php';

DMSC_Plugin::init();

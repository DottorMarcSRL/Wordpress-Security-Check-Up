<?php
/**
 * Hooks, settings, admin page and the step-by-step run.
 *
 * The checkup runs in steps from the browser (one request per step) so that a
 * site with many plugins never hits the PHP time limit of a single request.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Plugin {

	const SETTINGS = 'dmsc_settings';
	const PAGE     = 'security-checkup-by-dottor-marc';
	const RUN      = 'dmsc_run_';

	/**
	 * Registers the hooks.
	 */
	public static function init() {
		add_action( 'init', array( __CLASS__, 'load_textdomain' ) );
		add_action( 'rest_api_init', array( 'DMSC_Remote', 'register' ) );
		add_action( 'wp_footer', array( 'DMSC_Badge', 'render' ) );

		if ( is_admin() ) {
			add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
			add_action( 'admin_init', array( __CLASS__, 'register_settings' ) );
			add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
			add_action( 'wp_ajax_dmsc_start', array( __CLASS__, 'ajax_start' ) );
			add_action( 'wp_ajax_dmsc_step', array( __CLASS__, 'ajax_step' ) );
			add_action( 'wp_ajax_dmsc_finish', array( __CLASS__, 'ajax_finish' ) );
			add_filter( 'plugin_action_links_' . plugin_basename( DMSC_FILE ), array( __CLASS__, 'action_links' ) );
		}
	}

	/**
	 * Translations shipped with the plugin (wordpress.org language packs take
	 * precedence when available).
	 */
	public static function load_textdomain() {
		load_plugin_textdomain( 'security-checkup-by-dottor-marc', false, dirname( plugin_basename( DMSC_FILE ) ) . '/languages' );
	}

	/**
	 * A setting: remote (verification by Dottor Box), badge.
	 *
	 * @param string $key Key.
	 * @return bool
	 */
	public static function setting( $key ) {
		$s = get_option( self::SETTINGS, array() );
		return ! empty( $s[ $key ] );
	}

	/**
	 * Top-level menu entry "Security Checkup".
	 */
	public static function menu() {
		add_menu_page(
			__( 'Security Checkup by Dottor Marc', 'security-checkup-by-dottor-marc' ),
			__( 'Security Checkup', 'security-checkup-by-dottor-marc' ),
			'manage_options',
			self::PAGE,
			array( __CLASS__, 'page' ),
			'dashicons-shield',
			80
		);
	}

	/**
	 * URL of the admin page, optionally on a tab.
	 *
	 * @param string $tab Tab.
	 * @return string
	 */
	public static function page_url( $tab = '' ) {
		$args = array( 'page' => self::PAGE );
		if ( $tab ) {
			$args['tab'] = $tab;
		}
		return add_query_arg( $args, admin_url( 'admin.php' ) );
	}

	/**
	 * Settings link in the plugins list.
	 *
	 * @param array $links Links.
	 * @return array
	 */
	public static function action_links( $links ) {
		array_unshift(
			$links,
			sprintf(
				'<a href="%s">%s</a>',
				esc_url( self::page_url() ),
				esc_html__( 'Run checkup', 'security-checkup-by-dottor-marc' )
			)
		);
		return $links;
	}

	/**
	 * Settings API.
	 */
	public static function register_settings() {
		register_setting(
			'dmsc',
			self::SETTINGS,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( __CLASS__, 'sanitize_settings' ),
				'default'           => array(
					'remote' => false,
					'badge'  => false,
				),
				'show_in_rest'      => false,
			)
		);
	}

	/**
	 * Sanitizes the settings. The badge needs a recent verification.
	 *
	 * @param mixed $input Input.
	 * @return array
	 */
	public static function sanitize_settings( $input ) {
		$input  = is_array( $input ) ? $input : array();
		$remote = ! empty( $input['remote'] );
		$badge  = ! empty( $input['badge'] ) && $remote && DMSC_Remote::last_verified() > time() - DMSC_Badge::VALID_FOR;
		return array(
			'remote' => $remote,
			'badge'  => $badge,
		);
	}

	/**
	 * Scripts and styles, on our page only.
	 *
	 * @param string $hook Admin page hook.
	 */
	public static function assets( $hook ) {
		if ( 'toplevel_page_' . self::PAGE !== $hook ) {
			return;
		}
		wp_enqueue_style( 'dmsc-admin', DMSC_URL . 'assets/admin.css', array(), DMSC_VERSION );
		wp_enqueue_script( 'dmsc-admin', DMSC_URL . 'assets/admin.js', array(), DMSC_VERSION, true );
		wp_localize_script(
			'dmsc-admin',
			'dmscData',
			array(
				'ajax'  => admin_url( 'admin-ajax.php' ),
				'nonce' => wp_create_nonce( 'dmsc_run' ),
				'i18n'  => array(
					'starting' => __( 'Starting…', 'security-checkup-by-dottor-marc' ),
					'saving'   => __( 'Saving the report…', 'security-checkup-by-dottor-marc' ),
					'error'    => __( 'The checkup stopped with an error. Reload the page and try again.', 'security-checkup-by-dottor-marc' ),
				),
			)
		);
	}

	/**
	 * Common checks of the AJAX calls.
	 */
	private static function ajax_guard() {
		check_ajax_referer( 'dmsc_run', 'nonce' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}
	}

	/**
	 * Starts a run: the list of steps.
	 */
	public static function ajax_start() {
		self::ajax_guard();
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$steps = array(
			array( 'versions', __( 'Versions and updates', 'security-checkup-by-dottor-marc' ) ),
			array( 'core', __( 'WordPress core files', 'security-checkup-by-dottor-marc' ) ),
		);
		foreach ( get_plugins() as $file => $data ) {
			if ( '.' !== dirname( $file ) ) {
				$steps[] = array(
					'plugin:' . $file,
					/* translators: %s: plugin name. */
					sprintf( __( 'Plugin files: %s', 'security-checkup-by-dottor-marc' ), $data['Name'] ),
				);
			}
		}
		$steps[] = array( 'users', __( 'Users, roles and capabilities', 'security-checkup-by-dottor-marc' ) );
		$steps[] = array( 'auth', __( 'Authentication surface', 'security-checkup-by-dottor-marc' ) );
		$steps[] = array( 'files', __( 'Files served to visitors', 'security-checkup-by-dottor-marc' ) );

		set_transient(
			self::RUN . get_current_user_id(),
			array(
				'steps'    => wp_list_pluck( $steps, 0 ),
				'findings' => array(),
			),
			HOUR_IN_SECONDS
		);
		wp_send_json_success( array( 'labels' => wp_list_pluck( $steps, 1 ) ) );
	}

	/**
	 * Runs one step.
	 */
	public static function ajax_step() {
		self::ajax_guard();
		$run   = get_transient( self::RUN . get_current_user_id() );
		$index = isset( $_POST['index'] ) ? absint( $_POST['index'] ) : -1; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Checked in ajax_guard().
		if ( ! is_array( $run ) || ! isset( $run['steps'][ $index ] ) ) {
			wp_send_json_error( null, 400 );
		}
		$step = $run['steps'][ $index ];
		if ( 'versions' === $step ) {
			$found = DMSC_Integrity::versions();
		} elseif ( 'core' === $step ) {
			$found = DMSC_Integrity::core();
		} elseif ( 0 === strpos( $step, 'plugin:' ) ) {
			$found = DMSC_Integrity::plugin( substr( $step, 7 ) );
		} elseif ( 'users' === $step ) {
			$found = DMSC_Users::run();
		} elseif ( 'auth' === $step ) {
			$found = DMSC_Auth::run();
		} elseif ( 'files' === $step ) {
			$found = DMSC_Files::run();
		} else {
			$found = array();
		}
		$run['findings'] = array_merge( $run['findings'], $found );
		set_transient( self::RUN . get_current_user_id(), $run, HOUR_IN_SECONDS );
		wp_send_json_success();
	}

	/**
	 * Saves the report of the run.
	 */
	public static function ajax_finish() {
		self::ajax_guard();
		$run = get_transient( self::RUN . get_current_user_id() );
		if ( ! is_array( $run ) ) {
			wp_send_json_error( null, 400 );
		}
		$findings = $run['findings'];
		// Plugins on wordpress.org with no finding: one summary line.
		$checked = count( array_filter( $run['steps'], static function ( $s ) {
			return 0 === strpos( $s, 'plugin:' );
		} ) );
		$issues  = count( array_filter( $findings, static function ( $f ) {
			return 0 === strpos( $f['id'], 'plugin-modified:' ) || 0 === strpos( $f['id'], 'plugin-extra-php:' );
		} ) );
		if ( $checked && ! $issues ) {
			$findings[] = DMSC_Report::finding( 'plugins-ok', 'integrity', 'ok', __( 'Plugin files match wordpress.org', 'security-checkup-by-dottor-marc' ) );
		}
		DMSC_Report::save( $findings );
		delete_transient( self::RUN . get_current_user_id() );
		wp_send_json_success();
	}

	/**
	 * Runs every check in one go (used for the Dottor Box verification; the
	 * admin page runs the same steps one request at a time).
	 *
	 * @return array Findings, worst first.
	 */
	public static function run_all() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$findings = array_merge( DMSC_Integrity::versions(), DMSC_Integrity::core() );
		$checked  = 0;
		foreach ( array_keys( get_plugins() ) as $file ) {
			if ( '.' !== dirname( $file ) ) {
				++$checked;
				$findings = array_merge( $findings, DMSC_Integrity::plugin( $file ) );
			}
		}
		$issues = count( array_filter( $findings, static function ( $f ) {
			return 0 === strpos( $f['id'], 'plugin-modified:' ) || 0 === strpos( $f['id'], 'plugin-extra-php:' );
		} ) );
		if ( $checked && ! $issues ) {
			$findings[] = DMSC_Report::finding( 'plugins-ok', 'integrity', 'ok', __( 'Plugin files match wordpress.org', 'security-checkup-by-dottor-marc' ) );
		}
		$findings = array_merge( $findings, DMSC_Users::run(), DMSC_Auth::run(), DMSC_Files::run() );
		return DMSC_Report::sort( $findings );
	}

	/**
	 * The admin page.
	 */
	public static function page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$tabs = array(
			'report'    => __( 'Checkup', 'security-checkup-by-dottor-marc' ),
			'inventory' => __( 'Inventory', 'security-checkup-by-dottor-marc' ),
			'settings'  => __( 'Dottor Box', 'security-checkup-by-dottor-marc' ),
		);
		$tab  = isset( $_GET['tab'] ) && isset( $tabs[ $_GET['tab'] ] ) ? sanitize_key( $_GET['tab'] ) : 'report'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
		echo '<div class="wrap dmsc">';
		echo '<h1>' . esc_html__( 'Security Checkup by Dottor Marc', 'security-checkup-by-dottor-marc' ) . '</h1>';
		echo '<nav class="nav-tab-wrapper">';
		foreach ( $tabs as $key => $label ) {
			printf(
				'<a href="%s" class="nav-tab%s">%s</a>',
				esc_url( self::page_url( $key ) ),
				$key === $tab ? ' nav-tab-active' : '',
				esc_html( $label )
			);
		}
		echo '</nav>';
		if ( 'inventory' === $tab ) {
			self::page_inventory();
		} elseif ( 'settings' === $tab ) {
			self::page_settings();
		} else {
			self::page_report();
		}
		echo '</div>';
	}

	/**
	 * Checkup tab.
	 */
	private static function page_report() {
		$report = DMSC_Report::load();
		echo '<div class="dmsc-run">';
		printf( '<button type="button" class="button button-primary button-hero" id="dmsc-start">%s</button>', esc_html__( 'Run the checkup', 'security-checkup-by-dottor-marc' ) );
		echo '<div class="dmsc-progress" hidden><progress max="100" value="0"></progress> <span class="dmsc-progress-label"></span></div>';
		if ( $report ) {
			printf(
				'<p class="description">%s</p>',
				esc_html(
					sprintf(
						/* translators: %s: date and time. */
						__( 'Last checkup: %s', 'security-checkup-by-dottor-marc' ),
						wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $report['time'] )
					)
				)
			);
		}
		echo '</div>';

		if ( ! $report ) {
			echo '<p>' . esc_html__( 'The checkup looks for modified core and plugin files, risky users and roles, weak spots in authentication and files that should not be downloadable. It only reads: nothing on the site is changed.', 'security-checkup-by-dottor-marc' ) . '</p>';
			return;
		}

		$labels = DMSC_Report::severity_labels();
		$counts = DMSC_Report::counts( $report['findings'] );
		echo '<ul class="dmsc-summary">';
		foreach ( $counts as $sev => $n ) {
			if ( $n ) {
				printf( '<li class="dmsc-sev dmsc-sev-%1$s"><strong>%2$d</strong> %3$s</li>', esc_attr( $sev ), (int) $n, esc_html( $labels[ $sev ] ) );
			}
		}
		echo '</ul>';

		foreach ( DMSC_Report::sections() as $section => $title ) {
			$items = array_filter(
				$report['findings'],
				static function ( $f ) use ( $section ) {
					return $f['section'] === $section;
				}
			);
			if ( ! $items ) {
				continue;
			}
			echo '<h2>' . esc_html( $title ) . '</h2><div class="dmsc-findings">';
			foreach ( $items as $f ) {
				self::render_finding( $f, $labels );
			}
			echo '</div>';
		}

		echo '<div class="dmsc-box"><h2>' . esc_html__( 'What a plugin cannot see', 'security-checkup-by-dottor-marc' ) . '</h2><p>';
		echo esc_html__( 'Some risks are only visible from outside the site, and some vulnerabilities are known before they are public. Dottor Box checks the site from outside every week and tells you what to fix.', 'security-checkup-by-dottor-marc' );
		printf( ' <a href="%s" target="_blank" rel="noopener">%s</a>', esc_url( 'https://dottorbox.it/' ), esc_html__( 'Discover Dottor Box', 'security-checkup-by-dottor-marc' ) );
		echo '</p></div>';
	}

	/**
	 * One finding.
	 *
	 * @param array $f      Finding.
	 * @param array $labels Severity labels.
	 */
	private static function render_finding( $f, $labels ) {
		printf( '<div class="dmsc-finding dmsc-sev-%s">', esc_attr( $f['severity'] ) );
		printf( '<span class="dmsc-badge-sev">%s</span> <strong>%s</strong>', esc_html( $labels[ $f['severity'] ] ), esc_html( $f['title'] ) );
		if ( '' !== $f['detail'] ) {
			echo '<p>' . esc_html( $f['detail'] ) . '</p>';
		}
		if ( '' !== $f['fix'] ) {
			echo '<p class="dmsc-fix"><em>' . esc_html__( 'What to do:', 'security-checkup-by-dottor-marc' ) . '</em> ' . esc_html( $f['fix'] ) . '</p>';
		}
		if ( $f['items'] ) {
			printf(
				'<details><summary>%s</summary><ul>',
				esc_html(
					sprintf(
						/* translators: %d: number of items. */
						_n( '%d item', '%d items', $f['count'], 'security-checkup-by-dottor-marc' ),
						$f['count']
					)
				)
			);
			foreach ( $f['items'] as $item ) {
				echo '<li><code>' . esc_html( $item ) . '</code></li>';
			}
			echo '</ul></details>';
		}
		echo '</div>';
	}

	/**
	 * Inventory tab.
	 */
	private static function page_inventory() {
		$inv = DMSC_Inventory::collect();
		$yes = __( 'yes', 'security-checkup-by-dottor-marc' );
		$no  = __( 'no', 'security-checkup-by-dottor-marc' );
		echo '<table class="widefat striped dmsc-table"><tbody>';
		$rows = array(
			__( 'WordPress', 'security-checkup-by-dottor-marc' ) => $inv['wordpress']['version'] . ( $inv['wordpress']['update'] ? ' → ' . $inv['wordpress']['update'] : '' ),
			__( 'PHP', 'security-checkup-by-dottor-marc' )       => $inv['php'],
			__( 'Database', 'security-checkup-by-dottor-marc' )  => $inv['database'],
			__( 'Web server', 'security-checkup-by-dottor-marc' ) => $inv['server'],
			__( 'Language', 'security-checkup-by-dottor-marc' )  => $inv['wordpress']['locale'],
			__( 'Multisite', 'security-checkup-by-dottor-marc' ) => $inv['wordpress']['multisite'] ? $yes : $no,
		);
		foreach ( $rows as $k => $v ) {
			printf( '<tr><th>%s</th><td>%s</td></tr>', esc_html( $k ), esc_html( $v ) );
		}
		echo '</tbody></table>';

		printf( '<h2>%s</h2>', esc_html( sprintf( /* translators: %d: number of plugins. */ __( 'Plugins (%d)', 'security-checkup-by-dottor-marc' ), count( $inv['plugins'] ) ) ) );
		echo '<table class="widefat striped dmsc-table"><thead><tr>';
		foreach ( array( __( 'Plugin', 'security-checkup-by-dottor-marc' ), __( 'Version', 'security-checkup-by-dottor-marc' ), __( 'Active', 'security-checkup-by-dottor-marc' ), __( 'Update', 'security-checkup-by-dottor-marc' ), __( 'Auto-update', 'security-checkup-by-dottor-marc' ) ) as $h ) {
			echo '<th>' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $inv['plugins'] as $p ) {
			printf(
				'<tr><td>%s<br><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>',
				esc_html( $p['name'] ),
				esc_html( $p['slug'] ),
				esc_html( $p['version'] ),
				esc_html( $p['active'] ? $yes : $no ),
				esc_html( $p['update'] ? $p['update'] : '—' ),
				esc_html( $p['auto_update'] ? $yes : $no )
			);
		}
		echo '</tbody></table>';

		printf( '<h2>%s</h2>', esc_html( sprintf( /* translators: %d: number of themes. */ __( 'Themes (%d)', 'security-checkup-by-dottor-marc' ), count( $inv['themes'] ) ) ) );
		echo '<table class="widefat striped dmsc-table"><thead><tr>';
		foreach ( array( __( 'Theme', 'security-checkup-by-dottor-marc' ), __( 'Version', 'security-checkup-by-dottor-marc' ), __( 'Active', 'security-checkup-by-dottor-marc' ), __( 'Update', 'security-checkup-by-dottor-marc' ) ) as $h ) {
			echo '<th>' . esc_html( $h ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $inv['themes'] as $t ) {
			$state = $t['active'] ? $yes : ( $t['parent'] ? __( 'parent', 'security-checkup-by-dottor-marc' ) : $no );
			printf(
				'<tr><td>%s<br><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>',
				esc_html( $t['name'] ),
				esc_html( $t['slug'] ),
				esc_html( $t['version'] ),
				esc_html( $state ),
				esc_html( $t['update'] ? $t['update'] : '—' )
			);
		}
		echo '</tbody></table>';

		if ( $inv['mu_plugins'] || $inv['dropins'] ) {
			echo '<h2>' . esc_html__( 'Must-use plugins and drop-ins', 'security-checkup-by-dottor-marc' ) . '</h2><ul>';
			foreach ( $inv['mu_plugins'] as $m ) {
				echo '<li><code>' . esc_html( $m['file'] ) . '</code> ' . esc_html( $m['name'] . ' ' . $m['version'] ) . '</li>';
			}
			foreach ( $inv['dropins'] as $d ) {
				echo '<li><code>' . esc_html( $d ) . '</code></li>';
			}
			echo '</ul>';
		}
	}

	/**
	 * Dottor Box tab: verification consent and badge.
	 */
	private static function page_settings() {
		$last      = DMSC_Remote::last_verified();
		$available = DMSC_Badge::available();
		echo '<form method="post" action="options.php">';
		settings_fields( 'dmsc' );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">' . esc_html__( 'Verification by Dottor Box', 'security-checkup-by-dottor-marc' ) . '</th><td><label>';
		printf( '<input type="checkbox" name="%s[remote]" value="1" %s> ', esc_attr( self::SETTINGS ), checked( self::setting( 'remote' ), true, false ) );
		echo esc_html__( 'Allow the Dottor Box scanner to read the inventory of this site', 'security-checkup-by-dottor-marc' ) . '</label>';
		echo '<p class="description">' . esc_html__( 'Off by default. When on, the site answers only requests signed by Dottor Box for this site address, at most five minutes old and never repeated; any other request gets "not found". The answer is encrypted and contains the versions of WordPress, PHP, plugins and themes and the findings of a checkup run at that moment, never user names, e-mail addresses, passwords or content. The site never contacts Dottor Box by itself.', 'security-checkup-by-dottor-marc' ) . '</p>';
		echo '<p class="description">' . esc_html(
			$last
				? sprintf(
					/* translators: %s: date and time. */
					__( 'Last verification by Dottor Box: %s', 'security-checkup-by-dottor-marc' ),
					wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $last )
				)
				: __( 'Dottor Box has never verified this site.', 'security-checkup-by-dottor-marc' )
		) . '</p></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Badge', 'security-checkup-by-dottor-marc' ) . '</th><td><label>';
		printf(
			'<input type="checkbox" name="%s[badge]" value="1" %s %s> ',
			esc_attr( self::SETTINGS ),
			checked( self::setting( 'badge' ) && $available, true, false ),
			disabled( $available, false, false )
		);
		echo esc_html__( 'Show "Site protected by Dottor Marc" in the site footer', 'security-checkup-by-dottor-marc' ) . '</label>';
		echo '<p class="description">' . esc_html__( 'Available only while Dottor Box is verifying the site (a verification in the last 30 days). The badge links to a page where visitors can check that the protection is real.', 'security-checkup-by-dottor-marc' ) . '</p></td></tr>';

		echo '</tbody></table>';
		submit_button();
		echo '</form>';
	}
}

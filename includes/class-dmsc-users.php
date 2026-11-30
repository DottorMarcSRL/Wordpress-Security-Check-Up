<?php
/**
 * Who can do what: roles and capabilities against the WordPress defaults.
 *
 * The comparison is with the set WordPress installs, never with the site
 * itself. Plugins add capabilities on activation and do not remove them when
 * they are deactivated: one test activation took "administrator" from 61 to
 * 115 capabilities. They also write capabilities straight into a user's meta,
 * where changing the user's role does not remove them.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

class DMSC_Users {

	/**
	 * Capabilities that give control of the site or of its users.
	 */
	const DANGEROUS = array(
		'activate_plugins',
		'create_users',
		'delete_plugins',
		'delete_themes',
		'delete_users',
		'edit_files',
		'edit_plugins',
		'edit_themes',
		'edit_theme_options',
		'edit_users',
		'install_plugins',
		'install_themes',
		'manage_options',
		'promote_users',
		'remove_users',
		'switch_themes',
		'unfiltered_html',
		'unfiltered_upload',
		'update_core',
		'update_plugins',
		'update_themes',
		'upload_plugins',
		'upload_themes',
	);

	/**
	 * Known plugins that add two-factor authentication.
	 */
	const TWO_FACTOR_PLUGINS = array(
		'two-factor',
		'wp-2fa',
		'wordfence',
		'miniorange-2-factor-authentication',
		'google-authenticator',
		'two-factor-authentication',
		'two-factor-login-telegram',
		'wp-google-authenticator',
		'better-wp-security',
		'ithemes-security-pro',
		'loginizer-security',
		'all-in-one-wp-security-and-firewall',
		'shield-security',
		'defender-security',
		'wp-defender',
	);

	/**
	 * Runs the checks.
	 *
	 * @return array Findings.
	 */
	public static function run() {
		$defaults = require DMSC_DIR . 'includes/data/default-caps.php';
		$findings = array();
		$roles    = wp_roles()->roles;

		// 1. Default roles with capabilities WordPress does not give them.
		foreach ( $defaults as $role => $caps ) {
			if ( ! isset( $roles[ $role ] ) ) {
				continue;
			}
			$have  = array_keys( array_filter( $roles[ $role ]['capabilities'] ) );
			$added = array_values( array_diff( $have, $caps ) );
			if ( ! $added ) {
				continue;
			}
			$dangerous = array_values( array_intersect( $added, self::DANGEROUS ) );
			if ( 'administrator' === $role ) {
				$severity = 'low'; // Already all-powerful: residue, not escalation.
			} elseif ( $dangerous ) {
				$severity = 'high';
			} else {
				$severity = 'medium';
			}
			$findings[] = DMSC_Report::finding(
				'role-extra-caps:' . $role,
				'users',
				$severity,
				sprintf(
					/* translators: 1: role name, 2: number of capabilities added, 3: number of default capabilities. */
					_n( 'Role "%1$s" has %2$d capability WordPress does not give it (default: %3$d)', 'Role "%1$s" has %2$d capabilities WordPress does not give it (default: %3$d)', count( $added ), 'security-checkup-by-dottor-marc' ),
					translate_user_role( $roles[ $role ]['name'] ),
					count( $added ),
					count( $caps )
				),
				$dangerous
					? sprintf(
						/* translators: %s: list of capabilities. */
						__( 'Among them, capabilities that give control of the site: %s.', 'security-checkup-by-dottor-marc' ),
						implode( ', ', $dangerous )
					)
					: __( 'Plugins add capabilities when activated and do not remove them when deactivated: they stay with every user of this role.', 'security-checkup-by-dottor-marc' ),
				__( 'Remove the capabilities that belong to plugins you no longer use, with a role editor plugin or WP-CLI (wp cap remove).', 'security-checkup-by-dottor-marc' ),
				$added
			);
		}

		// 2. Roles that are not part of WordPress.
		$counts = count_users();
		$extra  = array();
		$risky  = array();
		foreach ( $roles as $role => $r ) {
			if ( isset( $defaults[ $role ] ) ) {
				continue;
			}
			$caps  = array_keys( array_filter( $r['capabilities'] ) );
			$users = isset( $counts['avail_roles'][ $role ] ) ? (int) $counts['avail_roles'][ $role ] : 0;
			$line  = sprintf(
				/* translators: 1: role slug, 2: number of capabilities, 3: number of users. */
				__( '%1$s: %2$d capabilities, %3$d users', 'security-checkup-by-dottor-marc' ),
				$role,
				count( $caps ),
				$users
			);
			$danger = array_intersect( $caps, self::DANGEROUS );
			if ( $danger ) {
				$risky[] = $line . ' (' . implode( ', ', $danger ) . ')';
			} else {
				$extra[] = $line;
			}
		}
		if ( $risky ) {
			$findings[] = DMSC_Report::finding(
				'roles-extra-dangerous',
				'users',
				'medium',
				__( 'Non-standard roles with capabilities that control the site', 'security-checkup-by-dottor-marc' ),
				__( 'These roles were added by plugins, possibly removed long ago, and can manage plugins, users or settings.', 'security-checkup-by-dottor-marc' ),
				__( 'Delete the roles of plugins you no longer use, after moving their users to a standard role.', 'security-checkup-by-dottor-marc' ),
				$risky
			);
		}
		if ( $extra ) {
			$findings[] = DMSC_Report::finding(
				'roles-extra',
				'users',
				'low',
				__( 'Roles that are not part of WordPress', 'security-checkup-by-dottor-marc' ),
				__( 'Usually left behind by plugins. A role with no users and no plugin is just clutter; one with users keeps granting what it grants.', 'security-checkup-by-dottor-marc' ),
				'',
				$extra
			);
		}

		// 3. Capabilities granted to single users, outside their roles.
		$per_user = array();
		$severe   = false;
		$users    = get_users(
			array(
				'fields'      => array( 'ID', 'user_login' ),
				'number'      => 2000,
				'count_total' => false,
			)
		);
		foreach ( $users as $u ) {
			$user   = new WP_User( $u->ID );
			$direct = array();
			foreach ( $user->caps as $cap => $grant ) {
				if ( $grant && ! isset( $roles[ $cap ] ) ) {
					$direct[] = $cap;
				}
			}
			if ( ! $direct ) {
				continue;
			}
			$danger = array_intersect( $direct, self::DANGEROUS );
			if ( $danger && ! in_array( 'administrator', $user->roles, true ) ) {
				$severe = true;
			}
			$per_user[] = sprintf(
				/* translators: 1: user login, 2: number of capabilities, 3: roles. */
				__( '%1$s: %2$d capabilities of its own (roles: %3$s)', 'security-checkup-by-dottor-marc' ),
				$u->user_login,
				count( $direct ),
				$user->roles ? implode( ', ', $user->roles ) : '—'
			) . ( $danger ? ' — ' . implode( ', ', $danger ) : '' );
		}
		if ( $per_user ) {
			$findings[] = DMSC_Report::finding(
				'user-direct-caps',
				'users',
				$severe ? 'high' : 'medium',
				__( 'Users with capabilities of their own, outside their role', 'security-checkup-by-dottor-marc' ),
				__( 'Plugins sometimes write capabilities straight into a user. They are not visible in the user screen and survive a change of role: a demoted user keeps them.', 'security-checkup-by-dottor-marc' ),
				__( 'Remove them with WP-CLI (wp user remove-cap) or a role editor plugin.', 'security-checkup-by-dottor-marc' ),
				$per_user
			);
		}

		// 4. Administrators.
		$admins = get_users(
			array(
				'role'   => 'administrator',
				'fields' => array( 'ID', 'user_login', 'user_registered' ),
				'number' => 500,
			)
		);
		$recent = array();
		$named  = false;
		foreach ( $admins as $a ) {
			if ( strtotime( $a->user_registered . ' UTC' ) > time() - 30 * DAY_IN_SECONDS ) {
				$recent[] = sprintf( '%s (%s)', $a->user_login, $a->user_registered );
			}
			if ( 'admin' === strtolower( $a->user_login ) ) {
				$named = true;
			}
		}
		if ( $recent ) {
			$findings[] = DMSC_Report::finding(
				'admins-recent',
				'users',
				'medium',
				__( 'Administrators created in the last 30 days', 'security-checkup-by-dottor-marc' ),
				__( 'Creating an administrator is the first thing an attacker does after getting in.', 'security-checkup-by-dottor-marc' ),
				__( 'Make sure you know who each of them is.', 'security-checkup-by-dottor-marc' ),
				$recent
			);
		}
		if ( $named ) {
			$findings[] = DMSC_Report::finding(
				'admin-username',
				'users',
				'medium',
				__( 'An administrator is called "admin"', 'security-checkup-by-dottor-marc' ),
				__( 'It is the first username every brute-force attack tries: half of the login is already guessed.', 'security-checkup-by-dottor-marc' ),
				__( 'Create a new administrator with a different name, move the content to it and delete "admin".', 'security-checkup-by-dottor-marc' )
			);
		}
		$findings[] = DMSC_Report::finding(
			'admins-count',
			'users',
			count( $admins ) > 3 ? 'low' : 'info',
			sprintf(
				/* translators: %d: number of administrators. */
				_n( '%d administrator', '%d administrators', count( $admins ), 'security-checkup-by-dottor-marc' ),
				count( $admins )
			),
			count( $admins ) > 3 ? __( 'Every administrator account is a way in. Give the role only to who really needs it.', 'security-checkup-by-dottor-marc' ) : '',
			'',
			wp_list_pluck( $admins, 'user_login' )
		);

		// 5. Two-factor authentication.
		if ( ! self::has_two_factor() ) {
			$findings[] = DMSC_Report::finding(
				'no-2fa',
				'users',
				'medium',
				__( 'No two-factor authentication plugin found', 'security-checkup-by-dottor-marc' ),
				__( 'With a password only, a leaked or guessed password is enough to take the site. (If 2FA is enforced elsewhere, for example by your host, ignore this.)', 'security-checkup-by-dottor-marc' ),
				__( 'Install a two-factor plugin and require it at least for administrators.', 'security-checkup-by-dottor-marc' )
			);
		}

		return $findings;
	}

	/**
	 * Whether an active plugin provides two-factor authentication.
	 *
	 * @return bool
	 */
	public static function has_two_factor() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( array_keys( get_plugins() ) as $file ) {
			if ( is_plugin_active( $file ) && in_array( DMSC_Inventory::plugin_slug( $file ), self::TWO_FACTOR_PLUGINS, true ) ) {
				return true;
			}
		}
		return false;
	}
}

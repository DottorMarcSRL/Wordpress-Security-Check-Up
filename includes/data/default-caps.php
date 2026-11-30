<?php
/**
 * Capabilities of the default roles on a fresh single-site install
 * (populate_roles(), unchanged from WordPress 3.0 to 7.1).
 *
 * Taken from a clean WordPress 7.1.5: administrator 61, editor 34, author 10,
 * contributor 5, subscriber 2. The check compares against this set, never
 * against the site itself.
 *
 * @package SecurityCheckupByDottorMarc
 */

defined( 'ABSPATH' ) || exit;

$dmsc_levels = static function ( $max ) {
	$l = array();
	for ( $i = 0; $i <= $max; $i++ ) {
		$l[] = 'level_' . $i;
	}
	return $l;
};

$dmsc_subscriber  = array( 'read' );
$dmsc_contributor = array_merge( $dmsc_subscriber, array( 'delete_posts', 'edit_posts' ) );
$dmsc_author      = array_merge( $dmsc_contributor, array( 'delete_published_posts', 'edit_published_posts', 'publish_posts', 'upload_files' ) );
$dmsc_editor      = array_merge(
	$dmsc_author,
	array(
		'delete_others_pages',
		'delete_others_posts',
		'delete_pages',
		'delete_private_pages',
		'delete_private_posts',
		'delete_published_pages',
		'edit_others_pages',
		'edit_others_posts',
		'edit_pages',
		'edit_private_pages',
		'edit_private_posts',
		'edit_published_pages',
		'manage_categories',
		'manage_links',
		'moderate_comments',
		'publish_pages',
		'read_private_pages',
		'read_private_posts',
		'unfiltered_html',
	)
);
$dmsc_administrator = array_merge(
	$dmsc_editor,
	array(
		'activate_plugins',
		'create_users',
		'delete_plugins',
		'delete_themes',
		'delete_users',
		'edit_dashboard',
		'edit_files',
		'edit_plugins',
		'edit_theme_options',
		'edit_themes',
		'edit_users',
		'export',
		'import',
		'install_plugins',
		'install_themes',
		'list_users',
		'manage_options',
		'promote_users',
		'remove_users',
		'switch_themes',
		'unfiltered_upload',
		'update_core',
		'update_plugins',
		'update_themes',
	)
);

return array(
	'administrator' => array_merge( $dmsc_administrator, $dmsc_levels( 10 ) ),
	'editor'        => array_merge( $dmsc_editor, $dmsc_levels( 7 ) ),
	'author'        => array_merge( $dmsc_author, $dmsc_levels( 2 ) ),
	'contributor'   => array_merge( $dmsc_contributor, $dmsc_levels( 1 ) ),
	'subscriber'    => array_merge( $dmsc_subscriber, $dmsc_levels( 0 ) ),
);

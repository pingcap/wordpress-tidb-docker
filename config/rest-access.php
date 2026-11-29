<?php
/**
 * Plugin Name: REST user directory access
 * Description: Require authentication for the WordPress REST user directory.
 */

defined('ABSPATH') || exit;

add_filter('rest_pre_dispatch', static function ($result, $server, $request) {
    if (!is_user_logged_in() && preg_match('~^/wp/v2/users(?:/|$)~i', $request->get_route())) {
        return new WP_Error(
            'rest_user_directory_requires_login',
            __('Please sign in to access the user directory.'),
            array('status' => 401)
        );
    }
    return $result;
}, 10, 3);

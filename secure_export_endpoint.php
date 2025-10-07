<?php
/**
 * Plugin Name: Secure Export Endpoint
 * Description: Secure REST API export endpoint with HMAC, IP whitelist and performance optimizations.
 * Version: 2.0
 * Author: Ismael Kouddane
 */

defined('ABSPATH') || exit;

/**
 * CONFIG:
 * - EXPORT_SECRET       (string) in wp-config.php
 * - EXPORT_ALLOWED_IPS  (comma-separated IPs, optional)
 */

add_action('rest_api_init', function () {
    $host = parse_url(get_site_url(), PHP_URL_HOST);
    $slug = sanitize_title($host);
    $namespace = $slug . '/v1';

    register_rest_route($namespace, '/export', [
        'methods'  => 'GET',
        'callback' => 'secure_export_callback',
        'permission_callback' => 'secure_export_permission',
        'args' => [
            'signature' => ['required' => true, 'type' => 'string'],
            'timestamp' => ['required' => true, 'type' => 'integer'],
            'types'     => ['required' => false, 'type' => 'string', 'default' => 'posts,pages'],
            'limit'     => ['required' => false, 'type' => 'integer', 'default' => 100],
        ],
    ]);
});

/**
 * Permission check:
 * - HMAC signature
 * - Timestamp ≤5min
 * - IP whitelist (optional)
 * - Rate limiting (optional)
 */
function secure_export_permission(WP_REST_Request $req) {
    $secret = defined('EXPORT_SECRET') ? EXPORT_SECRET : null;
    if (!$secret) {
        return new WP_Error('missing_secret', 'EXPORT_SECRET not defined', ['status' => 500]);
    }

    $signature = (string) $req->get_param('signature');
    $timestamp = (int) $req->get_param('timestamp');

    // 1️⃣ check timestamp freshness
    if (abs(time() - $timestamp) > 300) {
        return new WP_Error('signature_expired', 'Signature expired', ['status' => 403]);
    }

    // 2️⃣ recompute HMAC
    $query = $_SERVER['QUERY_STRING'] ?? '';
    $query = preg_replace('/(&|^)signature=[^&]*/', '', $query);
    $expected = hash_hmac('sha256', $query, $secret);

    if (!hash_equals($expected, $signature)) {
        return new WP_Error('invalid_signature', 'Invalid signature', ['status' => 403]);
    }

    // 3️⃣ IP whitelist
    if (defined('EXPORT_ALLOWED_IPS')) {
        $allowed = array_map('trim', explode(',', EXPORT_ALLOWED_IPS));
        $ip = get_client_ip();
        if (!in_array($ip, $allowed, true)) {
            return new WP_Error('forbidden_ip', sprintf('IP %s not allowed', esc_html($ip)), ['status' => 403]);
        }
    }

    // 4️⃣ lightweight rate limit (per IP / minute)
    $ip = get_client_ip();
    $key = 'export_rate_' . md5($ip);
    $count = (int) get_transient($key);
    if ($count > 10) {
        return new WP_Error('rate_limited', 'Too many requests', ['status' => 429]);
    }
    set_transient($key, $count + 1, MINUTE_IN_SECONDS);

    return true;
}

/**
 * Main callback — supports pagination & caching.
 */
function secure_export_callback(WP_REST_Request $req) {
    $types = explode(',', $req->get_param('types'));
    $limit = min(max((int) $req->get_param('limit'), 1), 500);
    $response = [];

    foreach ($types as $type) {
        $type = trim($type);
        if (!in_array($type, ['posts', 'pages', 'media'], true)) {
            continue;
        }

        // transient cache 5min per type
        $cache_key = 'export_' . $type;
        $cached = get_transient($cache_key);
        if ($cached) {
            $response[$type] = $cached;
            continue;
        }

        if ($type === 'media') {
            $items = export_media($limit);
        } else {
            $post_type = $type === 'pages' ? 'page' : 'post';
            $items = export_posts($post_type, $limit);
        }

        $response[$type] = $items;
        set_transient($cache_key, $items, 5 * MINUTE_IN_SECONDS);
    }

    $response['_exported_at'] = gmdate('c');

    /**
     * Filter to extend output (e.g., custom post types)
     */
    $response = apply_filters('secure_export_response', $response, $req);

    return rest_ensure_response($response);
}

/**
 * Export posts/pages
 */
function export_posts(string $post_type, int $limit): array {
    $q = new WP_Query([
        'post_type' => $post_type,
        'post_status' => 'publish',
        'posts_per_page' => $limit,
        'orderby' => 'date',
        'order' => 'DESC',
        'no_found_rows' => true,
        'fields' => 'ids',
    ]);

    $items = [];
    foreach ($q->posts as $id) {
        $featured = get_post_thumbnail_id($id);
        $items[] = [
            'id' => $id,
            'type' => $post_type,
            'title' => get_the_title($id),
            'slug' => get_post_field('post_name', $id),
            'link' => get_permalink($id),
            'date' => get_post_field('post_date', $id),
            'modified' => get_post_field('post_modified', $id),
            'featured' => $featured ? wp_get_attachment_url($featured) : null,
            'content' => apply_filters('the_content', get_post_field('post_content', $id)),
            'excerpt' => get_the_excerpt($id),
        ];
    }
    return $items;
}

/**
 * Export media
 */
function export_media(int $limit): array {
    $q = new WP_Query([
        'post_type' => 'attachment',
        'post_status' => 'inherit',
        'posts_per_page' => $limit,
        'no_found_rows' => true,
        'fields' => 'ids',
    ]);

    $items = [];
    foreach ($q->posts as $id) {
        $items[] = [
            'id' => $id,
            'title' => get_the_title($id),
            'mime' => get_post_mime_type($id),
            'url' => wp_get_attachment_url($id),
            'alt' => get_post_meta($id, '_wp_attachment_image_alt', true),
        ];
    }
    return $items;
}

/**
 * Utility: IP detection (with proxy fallback)
 */
function get_client_ip(): string {
    $keys = ['HTTP_CLIENT_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'];
    foreach ($keys as $k) {
        if (!empty($_SERVER[$k])) {
            $ipList = explode(',', $_SERVER[$k]);
            return trim($ipList[0]);
        }
    }
    return '0.0.0.0';
}

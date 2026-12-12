<?php

return [

    /*
    |--------------------------------------------------------------------------
    | SSO V2 UIN Raden Fatah — OIDC & OAuth 2.0 Configuration
    |--------------------------------------------------------------------------
    */

    'issuer' => rtrim((string) env('SSO_ISSUER', 'https://sso.radenfatah.ac.id'), '/'),

    'client_id' => env('SSO_CLIENT_ID'),

    'client_secret' => env('SSO_CLIENT_SECRET'),

    'redirect_uri' => env(
        'SSO_REDIRECT_URI',
        rtrim((string) env('APP_URL', 'http://localhost:8000'), '/') . '/oauth/callback'
    ),

    'post_logout_redirect_uri' => env(
        'SSO_POST_LOGOUT_REDIRECT_URI',
        rtrim((string) env('APP_URL', 'http://localhost:8000'), '/') . '/'
    ),

    'scopes' => env('SSO_SCOPES', 'openid profile email offline_access kampus app_access'),

    /*
    |--------------------------------------------------------------------------
    | App-to-App REST API Credentials (Authorization: AppID|Secret)
    |--------------------------------------------------------------------------
    */

    'app_id' => env('SSO_APP_ID'),

    'app_secret' => env('SSO_APP_SECRET'),

    'api_url' => env(
        'SSO_API_URL',
        rtrim((string) env('SSO_ISSUER', 'https://sso.radenfatah.ac.id'), '/') . '/api'
    ),

    /*
    |--------------------------------------------------------------------------
    | Authentication, Session, & MFA Policies
    |--------------------------------------------------------------------------
    */

    'guard' => env('SSO_AUTH_GUARD', 'web'),

    'login_route' => env('SSO_LOGIN_ROUTE', 'login'),

    'home_path' => env('SSO_HOME_PATH', '/dashboard'),

    'enforce_mfa' => (bool) env('SSO_ENFORCE_MFA', false),

    'mfa_url' => env(
        'SSO_MFA_URL',
        rtrim((string) env('SSO_ISSUER', 'https://sso.radenfatah.ac.id'), '/') . '/mfa'
    ),

    'auto_append_web_middleware' => (bool) env('SSO_AUTO_WEB_MIDDLEWARE', true),

    'jwks_cache_ttl' => (int) env('SSO_JWKS_CACHE_TTL', 3600),

    'jwt_leeway' => (int) env('SSO_JWT_LEEWAY', 60),

    /*
    |--------------------------------------------------------------------------
    | Default Eloquent User Mapping (Overridable via SsoUinrf::authenticateUsing)
    |--------------------------------------------------------------------------
    */

    'user_model' => env('SSO_USER_MODEL', 'App\\Models\\User'),

    'username_column' => env('SSO_USERNAME_COLUMN', 'username'),

    /*
    |--------------------------------------------------------------------------
    | Package Routes
    |--------------------------------------------------------------------------
    */

    'routes' => [
        'enabled' => (bool) env('SSO_ROUTES_ENABLED', true),
        'redirect_path' => env('SSO_ROUTE_REDIRECT_PATH', 'oauth/redirect'),
        'redirect_name' => 'sso.redirect',
        'callback_path' => env('SSO_ROUTE_CALLBACK_PATH', 'oauth/callback'),
        'callback_name' => 'sso.callback',
        'register_logout' => (bool) env('SSO_REGISTER_LOGOUT_ROUTE', true),
        'logout_path' => env('SSO_ROUTE_LOGOUT_PATH', 'logout'),
        'logout_name' => 'logout',
    ],

];

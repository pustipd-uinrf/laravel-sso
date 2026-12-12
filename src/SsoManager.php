<?php

namespace Pustipd\SsoUinrf;

use Closure;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Pustipd\SsoUinrf\Data\SsoUser;
use Pustipd\SsoUinrf\Exceptions\SsoAuthenticationException;
use UnexpectedValueException;

class SsoManager
{
    public const SESSION_KEY = 'sso_oidc';
    private const JWKS_CACHE_KEY = 'sso_uinrf_oauth_jwks';
    private const DISCOVERY_ISSUER_CACHE_KEY = 'sso_uinrf_discovery_issuer';

    /**
     * Custom callback to map SsoUser into the host application's Authenticatable user.
     *
     * @var (Closure(SsoUser, Request): (?Authenticatable))|null
     */
    protected ?Closure $userResolver = null;

    /**
     * Register a custom callback to resolve/sync the local user after OIDC verification.
     *
     * @param  Closure(SsoUser, Request): (?Authenticatable)  $callback
     */
    public function authenticateUsing(Closure $callback): self
    {
        $this->userResolver = $callback;

        return $this;
    }

    public function issuer(): string
    {
        return rtrim((string) config('sso-uinrf.issuer', 'https://sso.radenfatah.ac.id'), '/');
    }

    public function guardName(): string
    {
        return (string) config('sso-uinrf.guard', 'web');
    }

    /**
     * Step 2: Build PKCE (S256) + state + nonce authorization redirect response.
     */
    public function buildAuthorizationRedirect(Request $request): RedirectResponse
    {
        $clientId = (string) config('sso-uinrf.client_id');
        $redirectUri = (string) config('sso-uinrf.redirect_uri');
        $scopes = (string) config('sso-uinrf.scopes', 'openid profile email offline_access kampus app_access');

        if ($clientId === '' || $redirectUri === '') {
            throw new SsoAuthenticationException('Konfigurasi SSO OAuth belum lengkap. Hubungi administrator.');
        }

        $state = Str::random(40);
        $nonce = Str::random(40);
        $codeVerifier = Str::random(64);
        $codeChallenge = rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');

        $request->session()->put([
            'oidc_state' => $state,
            'oidc_nonce' => $nonce,
            'oidc_code_verifier' => $codeVerifier,
        ]);

        $query = http_build_query([
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'response_type' => 'code',
            'scope' => $scopes,
            'state' => $state,
            'nonce' => $nonce,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        return redirect()->away($this->issuer() . '/oauth/authorize?' . $query);
    }

    /**
     * Step 3 & 4: Validate OAuth callback, exchange authorization code, verify JWKS ID token, and return SsoUser.
     */
    public function exchangeCodeForSsoUser(Request $request): SsoUser
    {
        if ($request->filled('error')) {
            $error = (string) $request->input('error');
            $message = $error === 'access_denied'
                ? 'Akses ditolak oleh SSO: Akun Anda belum memiliki izin akses ke aplikasi ini.'
                : (string) $request->input('error_description', 'Autentikasi SSO gagal atau dibatalkan.');

            throw new SsoAuthenticationException($message);
        }

        $expectedState = (string) $request->session()->pull('oidc_state', '');
        $expectedNonce = (string) $request->session()->pull('oidc_nonce', '');
        $codeVerifier = (string) $request->session()->pull('oidc_code_verifier', '');
        $code = (string) $request->input('code', '');

        if (
            $expectedState === '' ||
            $codeVerifier === '' ||
            $code === '' ||
            ! hash_equals($expectedState, (string) $request->input('state', ''))
        ) {
            throw new SsoAuthenticationException(
                'Sesi login kedaluwarsa atau state OAuth tidak valid. Silakan klik tombol login SSO kembali.'
            );
        }

        $clientId = (string) config('sso-uinrf.client_id');
        $clientSecret = (string) config('sso-uinrf.client_secret');
        $redirectUri = (string) config('sso-uinrf.redirect_uri');

        try {
            $tokenReq = Http::asForm()->timeout(15);
            $payload = [
                'grant_type' => 'authorization_code',
                'code' => $code,
                'redirect_uri' => $redirectUri,
                'code_verifier' => $codeVerifier,
            ];

            if ($clientSecret !== '') {
                $tokenReq = $tokenReq->withBasicAuth($clientId, $clientSecret);
            } else {
                $payload['client_id'] = $clientId;
            }

            $tokenRes = $tokenReq->post($this->issuer() . '/oauth/token', $payload);
        } catch (\Throwable $e) {
            Log::error('SSO UINRF token exchange connection error', ['error' => $e->getMessage()]);
            throw new SsoAuthenticationException(
                'Tidak dapat menghubungi server SSO UIN Raden Fatah. Silakan coba beberapa saat lagi.'
            );
        }

        if ($tokenRes->failed()) {
            Log::warning('SSO UINRF token exchange failed', [
                'status' => $tokenRes->status(),
                'body' => $tokenRes->json(),
            ]);
            throw new SsoAuthenticationException(
                'Gagal memverifikasi kode otorisasi SSO. Silakan coba login kembali.'
            );
        }

        $tokens = (array) $tokenRes->json();
        $idToken = (string) ($tokens['id_token'] ?? '');

        if ($idToken === '') {
            throw new SsoAuthenticationException(
                'Respons SSO tidak menyertakan ID Token (pastikan scope openid diaktifkan).'
            );
        }

        try {
            $claims = $this->decodeAndVerifyIdToken($idToken, $clientId, $expectedNonce);
        } catch (\Throwable $e) {
            Log::warning('SSO UINRF ID token verification failed', ['error' => $e->getMessage()]);
            throw new SsoAuthenticationException(
                'Verifikasi keamanan token SSO gagal. Silakan coba login kembali.'
            );
        }

        // Fallback to /oauth/userinfo if profile attributes were omitted from id_token
        if (empty($claims['name']) && ! empty($tokens['access_token'])) {
            try {
                $userInfoRes = Http::withToken((string) $tokens['access_token'])
                    ->timeout(10)
                    ->get($this->issuer() . '/oauth/userinfo');

                if ($userInfoRes->successful() && is_array($userInfoRes->json())) {
                    $claims = array_merge($userInfoRes->json(), $claims);
                }
            } catch (\Throwable $e) {
                Log::notice('SSO UINRF userinfo fallback skipped', ['error' => $e->getMessage()]);
            }
        }

        $ssoUser = SsoUser::fromClaims($claims, $tokens);
        if ($ssoUser->username === '') {
            throw new SsoAuthenticationException('Identitas pengguna (NIM/NIP) dari SSO tidak ditemukan.');
        }

        return $ssoUser;
    }

    /**
     * Resolve local Authenticatable user via custom callback or default Eloquent model mapping.
     */
    public function resolveUser(SsoUser $ssoUser, Request $request): ?Authenticatable
    {
        if ($this->userResolver !== null) {
            return ($this->userResolver)($ssoUser, $request);
        }

        $modelClass = (string) config('sso-uinrf.user_model', 'App\\Models\\User');
        $usernameCol = (string) config('sso-uinrf.username_column', 'username');

        if (! class_exists($modelClass)) {
            throw new SsoAuthenticationException("Model user [{$modelClass}] tidak ditemukan.");
        }

        /** @var Authenticatable $user */
        $user = $modelClass::query()->updateOrCreate(
            [$usernameCol => $ssoUser->username],
            [
                'name' => $ssoUser->name,
                'email' => $ssoUser->email ?? '-',
                'password' => 'not cached',
            ]
        );

        return $user;
    }

    /**
     * Enforce Account-Switch Hygiene, establish authenticated guard session, and store OIDC metadata.
     */
    public function loginAuthenticatedUser(Request $request, Authenticatable $user, SsoUser $ssoUser): RedirectResponse
    {
        if ((bool) config('sso-uinrf.enforce_mfa', false) && ! $ssoUser->isMfaEnabled) {
            return redirect()->away((string) config('sso-uinrf.mfa_url', $this->issuer() . '/mfa'));
        }

        $homePath = (string) config('sso-uinrf.home_path', '/dashboard');
        $intendedUrl = (string) $request->session()->pull('url.intended', $homePath);

        $guard = Auth::guard($this->guardName());
        $guard->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $guard->login($user);
        $request->session()->regenerate();

        $request->session()->put(self::SESSION_KEY, [
            'sub' => $ssoUser->username,
            'id_token' => $ssoUser->idToken(),
            'access_token' => $ssoUser->accessToken(),
            'refresh_token' => $ssoUser->refreshToken(),
            'expires_at' => now()->timestamp + $ssoUser->expiresIn(),
            'is_mfa_enabled' => $ssoUser->isMfaEnabled,
            'app_id' => $ssoUser->appId,
            'level' => $ssoUser->level,
            'app_prodi_id' => $ssoUser->appProdiId,
        ]);

        return redirect()->to($intendedUrl);
    }

    /**
     * Step 5: Perform Refresh Token Rotation (or Introspection fallback) when access_token nears expiry.
     *
     * Returns false ONLY when SSO explicitly signals token revocation / invalid_grant / inactive session.
     */
    public function refreshSessionIfNeeded(Request $request): bool
    {
        if (! $request->session()->has(self::SESSION_KEY)) {
            return true;
        }

        $ssoSession = (array) $request->session()->get(self::SESSION_KEY, []);
        $expiresAt = (int) ($ssoSession['expires_at'] ?? 0);

        if ($expiresAt > 0 && now()->timestamp < ($expiresAt - 60)) {
            return true;
        }

        $clientId = (string) config('sso-uinrf.client_id');
        $clientSecret = (string) config('sso-uinrf.client_secret');

        if (! empty($ssoSession['refresh_token']) && $clientId !== '') {
            try {
                $refreshReq = Http::asForm()->timeout(10);
                $payload = [
                    'grant_type' => 'refresh_token',
                    'refresh_token' => (string) $ssoSession['refresh_token'],
                ];

                if ($clientSecret !== '') {
                    $refreshReq = $refreshReq->withBasicAuth($clientId, $clientSecret);
                } else {
                    $payload['client_id'] = $clientId;
                }

                $response = $refreshReq->post($this->issuer() . '/oauth/token', $payload);

                if ($response->successful()) {
                    $refreshed = (array) $response->json();
                    $ssoSession['access_token'] = $refreshed['access_token'] ?? $ssoSession['access_token'];
                    $ssoSession['refresh_token'] = $refreshed['refresh_token'] ?? $ssoSession['refresh_token'];
                    if (! empty($refreshed['id_token'])) {
                        $ssoSession['id_token'] = $refreshed['id_token'];
                    }
                    $ssoSession['expires_at'] = now()->timestamp + (int) ($refreshed['expires_in'] ?? 900);

                    $request->session()->put(self::SESSION_KEY, $ssoSession);

                    return true;
                }

                if (in_array($response->status(), [400, 401], true)) {
                    return false;
                }
            } catch (\Throwable $e) {
                Log::notice('SSO UINRF token refresh deferred due to network error', ['error' => $e->getMessage()]);
            }

            $ssoSession['expires_at'] = now()->timestamp + 60;
            $request->session()->put(self::SESSION_KEY, $ssoSession);

            return true;
        }

        if (! empty($ssoSession['access_token']) && $clientId !== '' && $clientSecret !== '') {
            try {
                $introspected = $this->introspectToken((string) $ssoSession['access_token']);
                if (array_key_exists('active', $introspected) && $introspected['active'] === false) {
                    return false;
                }
            } catch (\Throwable $e) {
                Log::notice('SSO UINRF token introspection deferred due to network error', ['error' => $e->getMessage()]);
            }

            $ssoSession['expires_at'] = now()->timestamp + 60;
            $request->session()->put(self::SESSION_KEY, $ssoSession);
        }

        return true;
    }

    /**
     * Step 6: RP-Initiated Global Logout (revoke refresh token, clear local session, redirect to SSO /oauth/logout).
     */
    public function logout(Request $request): RedirectResponse
    {
        $ssoSession = (array) $request->session()->get(self::SESSION_KEY, []);
        $clientId = (string) config('sso-uinrf.client_id');
        $clientSecret = (string) config('sso-uinrf.client_secret');

        if (! empty($ssoSession['refresh_token']) && $clientId !== '') {
            try {
                $revokeReq = Http::asForm()->timeout(5);
                $payload = ['token' => (string) $ssoSession['refresh_token']];

                if ($clientSecret !== '') {
                    $revokeReq = $revokeReq->withBasicAuth($clientId, $clientSecret);
                } else {
                    $payload['client_id'] = $clientId;
                }

                $revokeReq->post($this->issuer() . '/oauth/revoke', $payload);
            } catch (\Throwable $e) {
                Log::notice('SSO UINRF refresh token revocation failed during logout', ['error' => $e->getMessage()]);
            }
        }

        setcookie('ssoApp', '', time() - 3600, '/', '.radenfatah.ac.id');
        setcookie('ssoAuth', '', time() - 3600, '/', '.radenfatah.ac.id');

        Auth::guard($this->guardName())->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        $params = array_filter([
            'id_token_hint' => $ssoSession['id_token'] ?? null,
            'client_id' => $clientId ?: null,
            'post_logout_redirect_uri' => config('sso-uinrf.post_logout_redirect_uri'),
        ], fn ($value) => $value !== null && $value !== '');

        return redirect()->away($this->issuer() . '/oauth/logout?' . http_build_query($params, '', '&', PHP_QUERY_RFC3986));
    }

    /**
     * Read active OIDC session metadata stored in Laravel session.
     *
     * @return array<string, mixed>
     */
    public function sessionData(?Request $request = null): array
    {
        $req = $request ?? request();

        return $req->hasSession() ? (array) $req->session()->get(self::SESSION_KEY, []) : [];
    }

    public function isMfaEnabled(?Request $request = null): bool
    {
        return (bool) ($this->sessionData($request)['is_mfa_enabled'] ?? false);
    }

    /*
    |--------------------------------------------------------------------------
    | OAuth 2.0 Introspection & Client Credentials (M2M)
    |--------------------------------------------------------------------------
    */

    /**
     * RFC 7662 Token Introspection (Confidential clients only).
     *
     * @return array<string, mixed>
     */
    public function introspectToken(string $token): array
    {
        $clientId = (string) config('sso-uinrf.client_id');
        $clientSecret = (string) config('sso-uinrf.client_secret');

        $res = Http::asForm()
            ->timeout(8)
            ->withBasicAuth($clientId, $clientSecret)
            ->post($this->issuer() . '/oauth/introspect', ['token' => $token]);

        $res->throw();

        return (array) $res->json();
    }

    /**
     * Request a Machine-to-Machine (client_credentials) access token.
     *
     * @return array<string, mixed>
     */
    public function clientCredentialsToken(string $scope = ''): array
    {
        $clientId = (string) config('sso-uinrf.client_id');
        $clientSecret = (string) config('sso-uinrf.client_secret');

        $payload = ['grant_type' => 'client_credentials'];
        if ($scope !== '') {
            $payload['scope'] = $scope;
        }

        $res = Http::asForm()
            ->timeout(10)
            ->withBasicAuth($clientId, $clientSecret)
            ->post($this->issuer() . '/oauth/token', $payload);

        $res->throw();

        return (array) $res->json();
    }

    /*
    |--------------------------------------------------------------------------
    | App-to-App REST API (Authorization: AppID|Secret)
    |--------------------------------------------------------------------------
    */

    /**
     * Search campus users by username (NIM/NIP), full name, or employee code (minimum 3 characters).
     *
     * @return list<array{username: string, nama: string, email: ?string}>
     */
    public function searchUsers(string $query, int $limit = 20): array
    {
        $trimmed = trim($query);
        if (mb_strlen($trimmed) < 3) {
            return [];
        }

        $clampedLimit = max(1, min(100, $limit));

        $res = $this->appApiRequest()->get($this->appApiUrl('user/search'), [
            'q' => $trimmed,
            'limit' => $clampedLimit,
        ]);

        if ($res->failed()) {
            return [];
        }

        return (array) $res->json('data', []);
    }

    /**
     * Get basic user info by exact username (NIM/NIP).
     *
     * @return array<string, mixed>|null
     */
    public function findUser(string $username): ?array
    {
        $trimmed = trim($username);
        if ($trimmed === '') {
            return null;
        }

        $res = $this->appApiRequest()->get($this->appApiUrl('user/' . rawurlencode($trimmed)));

        return $res->successful() && is_array($res->json()) ? $res->json() : null;
    }

    /**
     * Check if a username exists in SSO master userlogin.
     */
    public function userExists(string $username): bool
    {
        $res = $this->appApiRequest()->post($this->appApiUrl('user/check'), [
            'userid' => trim($username),
        ]);

        return $res->status() === 200;
    }

    /**
     * Check if a user has active access to this application (SSO_APP_ID).
     */
    public function checkAccess(string $username): bool
    {
        $res = $this->appApiRequest()->post($this->appApiUrl('app/checkaccess'), [
            'userid' => trim($username),
        ]);

        return $res->status() === 200;
    }

    /**
     * Fetch the list of authorized ProdiID codes assigned to a user for this application.
     *
     * @return list<string>
     */
    public function getUserProdi(string $username): array
    {
        $res = $this->appApiRequest()->get($this->appApiUrl('app/prodi/' . rawurlencode(trim($username))));
        if ($res->failed()) {
            return [];
        }

        $prodiString = trim((string) $res->json('prodi', ''));
        if ($prodiString === '') {
            return [];
        }

        return array_values(array_filter(array_map('trim', explode(',', $prodiString)), fn ($v) => $v !== ''));
    }

    /**
     * Grant or update a user's access level and prodi list on the SSO Dashboard for this application.
     *
     * @param  string|int|array<int, string|int>  $level
     * @param  string|int|array<int, string|int>|null  $prodiId
     */
    public function grantAccess(string $username, string|int|array $level, string|int|array|null $prodiId = ''): bool
    {
        $formattedLevel = is_array($level)
            ? implode(',', array_map(fn ($v) => trim((string) $v), $level))
            : trim((string) $level);

        $formattedProdi = match (true) {
            is_array($prodiId) => implode(',', array_map(fn ($v) => trim((string) $v), $prodiId)),
            $prodiId === null => '',
            default => trim((string) $prodiId),
        };

        $res = $this->appApiRequest()->post($this->appApiUrl('app/grantaccess'), [
            'userid' => trim($username),
            'level' => $formattedLevel,
            'prodiid' => $formattedProdi,
        ]);

        return $res->status() === 200;
    }

    /**
     * Revoke/soft-delete a user's access to this application on the SSO Dashboard.
     */
    public function deleteAccess(string $username): bool
    {
        $res = $this->appApiRequest()->post($this->appApiUrl('app/deleteaccess'), [
            'userid' => trim($username),
        ]);

        return $res->status() === 200;
    }

    /*
    |--------------------------------------------------------------------------
    | Internal Helpers (JWKS, OIDC Discovery, & AppID|Secret Client)
    |--------------------------------------------------------------------------
    */

    /**
     * @return array<string, mixed>
     */
    protected function decodeAndVerifyIdToken(string $idToken, string $clientId, string $expectedNonce): array
    {
        JWT::$leeway = max(0, (int) config('sso-uinrf.jwt_leeway', 60));

        $jwks = $this->getJwks();

        try {
            $decoded = (array) JWT::decode($idToken, JWK::parseKeySet($jwks, 'RS256'));
        } catch (UnexpectedValueException $e) {
            $jwks = $this->getJwks(forceRefresh: true);
            $decoded = (array) JWT::decode($idToken, JWK::parseKeySet($jwks, 'RS256'));
        }

        $tokenIssuer = rtrim((string) ($decoded['iss'] ?? ''), '/');
        if ($tokenIssuer === '' || ! in_array($tokenIssuer, $this->allowedIssuers(), true)) {
            throw new UnexpectedValueException('Invalid ID token issuer: ' . $tokenIssuer);
        }

        $audiences = is_array($decoded['aud'] ?? null) ? $decoded['aud'] : [(string) ($decoded['aud'] ?? '')];
        if (! in_array($clientId, $audiences, true)) {
            throw new UnexpectedValueException('Invalid ID token audience.');
        }

        if ($expectedNonce === '' || ! hash_equals($expectedNonce, (string) ($decoded['nonce'] ?? ''))) {
            throw new UnexpectedValueException('Invalid ID token nonce.');
        }

        return $decoded;
    }

    /**
     * @return array<string, mixed>
     */
    protected function getJwks(bool $forceRefresh = false): array
    {
        if ($forceRefresh) {
            Cache::forget(self::JWKS_CACHE_KEY);
        }

        $cached = Cache::get(self::JWKS_CACHE_KEY);
        if (is_array($cached) && ! empty($cached['keys'])) {
            return $cached;
        }

        $response = Http::timeout(10)->get($this->issuer() . '/.well-known/jwks.json');
        if ($response->failed()) {
            throw new UnexpectedValueException('Failed to fetch JWKS from SSO.');
        }

        $jwks = $response->json();
        if (! is_array($jwks) || empty($jwks['keys'])) {
            throw new UnexpectedValueException('Malformed JWKS payload from SSO.');
        }

        $ttl = max(60, (int) config('sso-uinrf.jwks_cache_ttl', 3600));
        Cache::put(self::JWKS_CACHE_KEY, $jwks, $ttl);

        return $jwks;
    }

    /**
     * @return list<string>
     */
    protected function allowedIssuers(): array
    {
        $configured = $this->issuer();
        $allowed = [$configured];
        $configuredHost = strtolower((string) parse_url($configured, PHP_URL_HOST));

        $discovered = Cache::get(self::DISCOVERY_ISSUER_CACHE_KEY);
        if (! is_string($discovered) || $discovered === '') {
            try {
                $res = Http::timeout(8)->get($configured . '/.well-known/openid-configuration');
                if ($res->successful()) {
                    $discovered = rtrim((string) $res->json('issuer', ''), '/');
                    if ($discovered !== '') {
                        $ttl = max(60, (int) config('sso-uinrf.jwks_cache_ttl', 3600));
                        Cache::put(self::DISCOVERY_ISSUER_CACHE_KEY, $discovered, $ttl);
                    }
                }
            } catch (\Throwable $e) {
                Log::notice('SSO UINRF discovery issuer lookup skipped', ['error' => $e->getMessage()]);
            }
        }

        if (is_string($discovered) && $discovered !== '') {
            $discoveredHost = strtolower((string) parse_url($discovered, PHP_URL_HOST));
            if ($configuredHost !== '' && $discoveredHost === $configuredHost) {
                $allowed[] = $discovered;
            }
        }

        return array_values(array_unique($allowed));
    }

    protected function appApiUrl(string $path): string
    {
        $base = rtrim((string) config('sso-uinrf.api_url', $this->issuer() . '/api'), '/');

        return $base . '/' . ltrim($path, '/');
    }

    protected function appApiRequest(): PendingRequest
    {
        $appId = trim((string) config('sso-uinrf.app_id'));
        $appSecret = trim((string) config('sso-uinrf.app_secret'));

        return Http::timeout(10)->withHeaders([
            'Authorization' => $appId . '|' . $appSecret,
            'Accept' => 'application/json',
        ]);
    }
}

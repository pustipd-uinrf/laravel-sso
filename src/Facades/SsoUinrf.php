<?php

namespace Pustipd\SsoUinrf\Facades;

use Closure;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Facade;
use Pustipd\SsoUinrf\Data\SsoUser;
use Pustipd\SsoUinrf\SsoManager;

/**
 * @method static SsoManager authenticateUsing(Closure $callback)
 * @method static string issuer()
 * @method static string guardName()
 * @method static RedirectResponse buildAuthorizationRedirect(Request $request)
 * @method static SsoUser exchangeCodeForSsoUser(Request $request)
 * @method static Authenticatable|null resolveUser(SsoUser $ssoUser, Request $request)
 * @method static RedirectResponse loginAuthenticatedUser(Request $request, Authenticatable $user, SsoUser $ssoUser)
 * @method static bool refreshSessionIfNeeded(Request $request)
 * @method static RedirectResponse logout(Request $request)
 * @method static array<string, mixed> sessionData(?Request $request = null)
 * @method static bool isMfaEnabled(?Request $request = null)
 * @method static array<string, mixed> introspectToken(string $token)
 * @method static array<string, mixed> clientCredentialsToken(string $scope = '')
 * @method static list<array{username: string, nama: string, email: ?string}> searchUsers(string $query, int $limit = 20)
 * @method static array<string, mixed>|null findUser(string $username)
 * @method static bool userExists(string $username)
 * @method static bool checkAccess(string $username)
 * @method static list<string> getUserProdi(string $username)
 * @method static bool grantAccess(string $username, string|int|array<int, string|int> $level, string|int|array<int, string|int>|null $prodiId = '')
 * @method static bool deleteAccess(string $username)
 *
 * @see \Pustipd\SsoUinrf\SsoManager
 */
class SsoUinrf extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return SsoManager::class;
    }
}

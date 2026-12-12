<?php

namespace Pustipd\SsoUinrf\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Pustipd\SsoUinrf\SsoManager;
use Symfony\Component\HttpFoundation\Response;

class RefreshSsoSession
{
    public function __construct(protected SsoManager $sso) {}

    public function handle(Request $request, Closure $next): Response
    {
        $guard = $this->sso->guardName();
        $loginRoute = (string) config('sso-uinrf.login_route', 'login');
        $redirectName = (string) config('sso-uinrf.routes.redirect_name', 'sso.redirect');
        $callbackName = (string) config('sso-uinrf.routes.callback_name', 'sso.callback');
        $logoutName = (string) config('sso-uinrf.routes.logout_name', 'logout');

        if (
            ! $request->hasSession() ||
            ! Auth::guard($guard)->check() ||
            ! $request->session()->has(SsoManager::SESSION_KEY) ||
            $request->routeIs($loginRoute, $logoutName, $redirectName, $callbackName)
        ) {
            return $next($request);
        }

        if (! $this->sso->refreshSessionIfNeeded($request)) {
            Auth::guard($guard)->logout();
            $request->session()->invalidate();
            $request->session()->regenerateToken();

            $message = 'Sesi SSO Anda telah berakhir atau akun telah login di perangkat lain. Silakan login kembali.';

            if ($request->expectsJson()) {
                return response()->json(['message' => $message], 401);
            }

            if ($loginRoute !== '' && Route::has($loginRoute)) {
                return redirect()->route($loginRoute)->with('error', $message);
            }

            return redirect('/')->with('error', $message);
        }

        return $next($request);
    }
}

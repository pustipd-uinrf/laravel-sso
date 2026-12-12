<?php

namespace Pustipd\SsoUinrf\Http\Controllers;

use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Route;
use Pustipd\SsoUinrf\Exceptions\SsoAuthenticationException;
use Pustipd\SsoUinrf\SsoManager;

class SsoOidcController extends Controller
{
    public function __construct(protected SsoManager $sso) {}

    public function redirect(Request $request): RedirectResponse
    {
        try {
            return $this->sso->buildAuthorizationRedirect($request);
        } catch (SsoAuthenticationException $e) {
            return $this->redirectToLoginWithError($e->getMessage());
        }
    }

    public function callback(Request $request): RedirectResponse
    {
        try {
            $ssoUser = $this->sso->exchangeCodeForSsoUser($request);
            $user = $this->sso->resolveUser($ssoUser, $request);

            if (! $user) {
                return $this->redirectToLoginWithError(
                    'Akun Anda (' . $ssoUser->username . ') belum terdaftar atau belum memiliki hak akses pada aplikasi ini.'
                );
            }

            return $this->sso->loginAuthenticatedUser($request, $user, $ssoUser);
        } catch (SsoAuthenticationException $e) {
            return $this->redirectToLoginWithError($e->getMessage());
        }
    }

    public function logout(Request $request): RedirectResponse
    {
        return $this->sso->logout($request);
    }

    protected function redirectToLoginWithError(string $message): RedirectResponse
    {
        $loginRoute = (string) config('sso-uinrf.login_route', 'login');

        if ($loginRoute !== '' && Route::has($loginRoute)) {
            return redirect()->route($loginRoute)->with('error', $message);
        }

        return redirect('/')->with('error', $message);
    }
}

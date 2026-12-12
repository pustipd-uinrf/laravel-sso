<?php

use Illuminate\Support\Facades\Route;
use Pustipd\SsoUinrf\Http\Controllers\SsoOidcController;

Route::middleware('web')->group(function () {
    Route::get(
        (string) config('sso-uinrf.routes.redirect_path', 'oauth/redirect'),
        [SsoOidcController::class, 'redirect']
    )->name((string) config('sso-uinrf.routes.redirect_name', 'sso.redirect'));

    Route::get(
        (string) config('sso-uinrf.routes.callback_path', 'oauth/callback'),
        [SsoOidcController::class, 'callback']
    )->name((string) config('sso-uinrf.routes.callback_name', 'sso.callback'));

    if ((bool) config('sso-uinrf.routes.register_logout', true)) {
        $guard = (string) config('sso-uinrf.guard', 'web');

        Route::post(
            (string) config('sso-uinrf.routes.logout_path', 'logout'),
            [SsoOidcController::class, 'logout']
        )
            ->middleware('auth:' . $guard)
            ->name((string) config('sso-uinrf.routes.logout_name', 'logout'));
    }
});

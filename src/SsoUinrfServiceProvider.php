<?php

namespace Pustipd\SsoUinrf;

use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use Pustipd\SsoUinrf\Http\Middleware\EnsureSsoMfaEnabled;
use Pustipd\SsoUinrf\Http\Middleware\RefreshSsoSession;

class SsoUinrfServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/sso-uinrf.php', 'sso-uinrf');

        $this->app->singleton(SsoManager::class, fn () => new SsoManager());
        $this->app->alias(SsoManager::class, 'sso-uinrf');
    }

    public function boot(Router $router): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/sso-uinrf.php' => config_path('sso-uinrf.php'),
            ], 'sso-uinrf-config');
        }

        $router->aliasMiddleware('sso.refresh', RefreshSsoSession::class);
        $router->aliasMiddleware('sso.mfa', EnsureSsoMfaEnabled::class);

        if ((bool) config('sso-uinrf.auto_append_web_middleware', true)) {
            $router->pushMiddlewareToGroup('web', RefreshSsoSession::class);
        }

        if ((bool) config('sso-uinrf.routes.enabled', true)) {
            $this->loadRoutesFrom(__DIR__ . '/../routes/web.php');
        }
    }
}

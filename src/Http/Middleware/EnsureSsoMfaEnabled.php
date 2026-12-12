<?php

namespace Pustipd\SsoUinrf\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Pustipd\SsoUinrf\SsoManager;
use Symfony\Component\HttpFoundation\Response;

class EnsureSsoMfaEnabled
{
    public function __construct(protected SsoManager $sso) {}

    /**
     * Redirect users without active SSO MFA (TOTP) to the SSO MFA enrollment page.
     */
    public function handle(Request $request, Closure $next): Response
    {
        if (! $this->sso->isMfaEnabled($request)) {
            $mfaUrl = (string) config('sso-uinrf.mfa_url', $this->sso->issuer() . '/mfa');

            if ($request->expectsJson()) {
                return response()->json([
                    'message' => 'Fitur ini mewajibkan aktivasi Multi-Factor Authentication (MFA) pada portal SSO.',
                    'mfa_url' => $mfaUrl,
                ], 403);
            }

            return redirect()->away($mfaUrl);
        }

        return $next($request);
    }
}

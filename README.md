# `pustipd/laravel-sso` — SDK Laravel SSO V2 UIN Raden Fatah Palembang

Library resmi Laravel (`10.x`, `11.x`, `12.x`, `13.x`) untuk integrasi **Single Sign-On (SSO V2) UIN Raden Fatah Palembang** (`https://sso.radenfatah.ac.id`) berbasis standar **OAuth 2.0 + OpenID Connect (OIDC) + PKCE (`S256`)**, lengkap dengan **JWKS Verification**, **Refresh Token Rotation**, **RP-Initiated Global Logout**, **MFA Guard**, serta **App-to-App REST API Client**.

---

## Fitur Utama

- **OIDC + PKCE (`S256`) Otomatis**: Mendaftarkan route `GET /oauth/redirect`, `GET /oauth/callback`, dan `POST /logout` secara otomatis.
- **Verifikasi JWKS & OIDC Discovery**: Memverifikasi `id_token` (`RS256`) via `/.well-known/jwks.json` (auto-cache & auto-retry saat rotasi kunci RSA, serta mendukung reverse proxy lewat OIDC Discovery).
- **Refresh Token Rotation (`sso.refresh`)**: Memperbarui `access_token` secara transparan dan otomatis me-logout sesi aplikasi lokal jika user terkena *Force Logout* atau login di perangkat lain (*Single Active Session*).
- **Middleware Wajib MFA (`sso.mfa`)**: Mengarahkan user yang belum mengaktifkan TOTP MFA ke `https://sso.radenfatah.ac.id/mfa`.
- **Custom User & Role Resolver**: Fleksibel untuk berbagai skema tabel `users` dan `roles` di tiap aplikasi kampus melalui `SsoUinrf::authenticateUsing(...)`.
- **Facade App-to-App REST API (`SsoUinrf`)**: Pencarian user kampus (`searchUsers`, `findUser`), manajemen hak akses dashboard SSO (`grantAccess`, `deleteAccess`, `checkAccess`, `getUserProdi`), serta token Machine-to-Machine (`clientCredentialsToken`).

---

## 1. Instalasi

### Opsi A — Via Packagist (Jika sudah dipublikasikan)
```bash
composer require pustipd/laravel-sso
```

### Opsi B — Via Repository Git Internal / GitHub Organisasi
Tambahkan ke `composer.json` aplikasi:
```json
"repositories": [
    {
        "type": "vcs",
        "url": "https://github.com/pustipd-uinrf/laravel-sso.git"
    }
]
```
Lalu jalankan:
```bash
composer require pustipd/laravel-sso:^1.0
```

### Opsi C — Via Folder Lokal (`packages/pustipd/laravel-sso`)
```json
"repositories": [
    {
        "type": "path",
        "url": "packages/pustipd/laravel-sso",
        "options": {
            "symlink": true
        }
    }
]
```
Lalu jalankan:
```bash
composer require pustipd/laravel-sso:^1.0
```

### Publish File Konfigurasi (Opsional)
```bash
php artisan vendor:publish --tag=sso-uinrf-config
```

---

## 2. Konfigurasi `.env`

Daftarkan OAuth Client aplikasi Anda di portal Super Admin SSO (`/oauth-clients`), lalu tambahkan ke `.env`:

```env
SSO_ISSUER=https://sso.radenfatah.ac.id
SSO_CLIENT_ID=NAMA_CLIENT_OAUTH
SSO_CLIENT_SECRET=SECRET_CLIENT_OAUTH
SSO_REDIRECT_URI="${APP_URL}/oauth/callback"
SSO_POST_LOGOUT_REDIRECT_URI="${APP_URL}/"
SSO_SCOPES="openid profile email offline_access kampus app_access"

# Untuk fitur App-to-App API (search user, grantaccess, deleteaccess)
SSO_APP_ID=KODE_APLIKASI
SSO_APP_SECRET=SECRET_TABEL_APLIKASI
```

> **Tips Pengaturan di Portal Admin SSO:**
> - Set **Redirect URI**: `https://nama-app.radenfatah.ac.id/oauth/callback`
> - Set **Post Logout Redirect URI**: `https://nama-app.radenfatah.ac.id/`
> - Set **URL di Master Aplikasi (`aplikasi.Url`)**: `nama-app.radenfatah.ac.id/oauth/redirect` agar klik dari Dashboard SSO langsung *auto-login* masuk ke aplikasi.
> - Aktifkan **`is_first_party = true`** dan hubungkan **`app_id`** ke kode aplikasi Anda.

---

## 3. Penggunaan di Halaman Login & Logout

Arahkan tombol login SSO Anda ke route `sso.redirect`:
```blade
@if (session('error'))
    <div class="alert alert-danger">{{ session('error') }}</div>
@endif

<a href="{{ route('sso.redirect') }}" class="btn btn-primary">
    Sign In dengan SSO UIN Raden Fatah
</a>
```

Untuk tombol Logout, gunakan form `POST` ke route `logout` (otomatis menjalankan *RP-Initiated Global Logout* ke pusat SSO):
```blade
<form method="POST" action="{{ route('logout') }}">
    @csrf
    <button type="submit">Sign Out</button>
</form>
```

---

## 4. Kustomisasi Sinkronisasi User & Role (`AppServiceProvider`)

Secara default, package akan melakukan `updateOrCreate` pada `App\Models\User` berdasarkan `username`. Jika aplikasi Anda memiliki logika role khusus (misalnya pivot `user_roles`, *Spatie Permission*, atau pengecekan `prodi_id`), daftarkan resolver di `App\Providers\AppServiceProvider::boot()`:

```php
use App\Models\User;
use Pustipd\SsoUinrf\Data\SsoUser;
use Pustipd\SsoUinrf\Exceptions\SsoAuthenticationException;
use Pustipd\SsoUinrf\Facades\SsoUinrf;

public function boot(): void
{
    SsoUinrf::authenticateUsing(function (SsoUser $ssoUser): ?User {
        // $ssoUser->username     -> NIM / NIP / Login
        // $ssoUser->name         -> Nama lengkap
        // $ssoUser->email        -> Email kampus (nullable)
        // $ssoUser->levels()     -> Array int role level dari SSO, misal [1, 3]
        // $ssoUser->prodiCodes() -> Array kode prodi, misal ['46201']
        // $ssoUser->isMfaEnabled -> Status TOTP MFA (bool)

        $roleIds = $ssoUser->levels();
        $user = User::where('username', $ssoUser->username)->first();

        if (! $user && empty($roleIds)) {
            // Return null atau lempar SsoAuthenticationException dengan pesan kustom
            throw new SsoAuthenticationException(
                "Akun {$ssoUser->username} belum memiliki hak akses pada aplikasi ini."
            );
        }

        // Buat / update user & sinkronkan role lokal...
        return $user;
    });
}
```

---

## 5. Middleware Tambahan (`sso.mfa`)

Middleware `sso.refresh` otomatis aktif di grup `web`. Untuk mewajibkan MFA pada route sensitif (misal input nilai / pencairan keuangan):

```php
Route::middleware(['auth', 'sso.mfa'])->group(function () {
    Route::post('/nilai/finalisasi', [NilaiController::class, 'finalisasi']);
});
```

---

## 6. Facade App-to-App REST API (`SsoUinrf`)

```php
use Pustipd\SsoUinrf\Facades\SsoUinrf;

// 1. Cari user kampus (minimal 3 karakter: NIM, NIP, atau Nama)
$users = SsoUinrf::searchUsers('bunyamin', limit: 20);

// 2. Ambil profil dasar berdasarkan username (NIM/NIP)
$profil = SsoUinrf::findUser('199103252020121012');

// 3. Sinkronkan pemberian role ke Dashboard SSO
SsoUinrf::grantAccess(
    username: '199103252020121012',
    level: [1, 3],          // atau string '1,3'
    prodiId: ['46201']      // atau string '46201'
);

// 4. Cabut akses aplikasi dari Dashboard SSO saat user dihapus
SsoUinrf::deleteAccess('199103252020121012');

// 5. Cek akses & daftar prodi user di SSO
$punyaAkses = SsoUinrf::checkAccess('199103252020121012');
$daftarProdi = SsoUinrf::getUserProdi('199103252020121012');
```

---

## 7. Cara Mempublikasikan Package Ini ke GitHub / Packagist

Folder `packages/pustipd/laravel-sso` sudah mandiri penuh:
1. Buat repository Git baru (misal `https://github.com/pustipd-uinrf/laravel-sso`).
2. Masuk ke folder `packages/pustipd/laravel-sso`, lalu jalankan:
   ```bash
   git init
   git add .
   git commit -m "Initial release pustipd/laravel-sso v1.0.0"
   git tag v1.0.0
   git branch -M main
   git remote add origin https://github.com/pustipd-uinrf/laravel-sso.git
   git push -u origin main --tags
   ```
3. *(Opsional)* Login ke [packagist.org](https://packagist.org) → klik **Submit** → masukkan URL repository GitHub tersebut agar seluruh aplikasi kampus cukup menjalankan `composer require pustipd/laravel-sso`.

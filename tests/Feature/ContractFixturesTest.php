<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Notifications\AnonymousNotifiable;
use Illuminate\Support\Facades\Schema;
use RoundlyConsulting\Auth\AuthenticationManager;
use RoundlyConsulting\Auth\DataTransferObjects\ActorData;
use RoundlyConsulting\Auth\DataTransferObjects\ChallengeRequirement;
use RoundlyConsulting\Auth\DataTransferObjects\LoginResult;
use RoundlyConsulting\Auth\DataTransferObjects\NotificationData;
use RoundlyConsulting\Auth\DataTransferObjects\PendingChallenge;
use RoundlyConsulting\Auth\DataTransferObjects\RecoveryCodesData;
use RoundlyConsulting\Auth\DataTransferObjects\SessionData;
use RoundlyConsulting\Auth\DataTransferObjects\TokenPair;
use RoundlyConsulting\Auth\DataTransferObjects\TwoFactorSetupData;
use RoundlyConsulting\Auth\DataTransferObjects\TwoFactorStatusData;
use RoundlyConsulting\Auth\Enums\ChallengeStep;
use RoundlyConsulting\Auth\Enums\FactorMethod;
use RoundlyConsulting\Auth\Enums\LoginMethod;
use RoundlyConsulting\Auth\Enums\NotificationType;
use RoundlyConsulting\Auth\Enums\ReauthenticationMethod;
use RoundlyConsulting\Auth\Enums\ThrottleKind;
use RoundlyConsulting\Auth\Enums\TwoFactorMode;
use RoundlyConsulting\Auth\Enums\UrlKind;
use RoundlyConsulting\Auth\Exceptions;
use RoundlyConsulting\Auth\Exceptions\AuthException;
use RoundlyConsulting\Auth\Guards\GuardRegistry;
use RoundlyConsulting\Auth\Http\Resources\ChallengeResource;
use RoundlyConsulting\Auth\Http\Resources\RecoveryCodesResource;
use RoundlyConsulting\Auth\Http\Resources\SessionResource;
use RoundlyConsulting\Auth\Http\Resources\TokenPairResource;
use RoundlyConsulting\Auth\Http\Resources\TwoFactorSetupResource;
use RoundlyConsulting\Auth\Http\Resources\TwoFactorStatusResource;
use RoundlyConsulting\Auth\Http\Responses\LoginResponse;
use RoundlyConsulting\Auth\Http\RouteDefinition;
use RoundlyConsulting\Auth\Http\RouteRegistrar;
use RoundlyConsulting\Auth\Notifications\AuthenticationNotification;
use RoundlyConsulting\Auth\Support\AcceptLanguage;
use RoundlyConsulting\Auth\Support\AuthenticationColumns;
use RoundlyConsulting\Auth\Support\SecretHasher;
use RoundlyConsulting\Auth\Support\ThrottleKey;
use RoundlyConsulting\Auth\Support\UrlTemplate;
use Symfony\Component\HttpFoundation\Response;

/*
 * The contract fixtures the Rust twin (auth-for-rust-laravel) copies byte-identical: the
 * schema, the keyed secrets and throttle keys, every error response, the response bodies,
 * the frontend URLs, locale negotiation, every notification mail and the route table. Run
 * with AUTHENTICATION_WRITE_CONTRACT=1 to rewrite them; otherwise each is recomputed and
 * must match. Only SQLite produces them.
 */

function authContract(string $name, string $actual): void
{
    $path = __DIR__.'/../Fixtures/contract/'.$name;

    if (getenv('AUTHENTICATION_WRITE_CONTRACT') === '1') {
        @mkdir(dirname($path), 0777, true);
        file_put_contents($path, $actual);
    }

    expect($actual)->toBe((string) file_get_contents($path), "contract fixture [{$name}]");
}

/** @param array<mixed> $value */
function authContractJson(array $value): string
{
    return json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
}

/** @return array<string, mixed> */
function authContractTable(string $table): array
{
    $columns = array_map(static fn (array $column): array => [
        'name' => $column['name'],
        'type' => strtolower((string) $column['type']),
        'nullable' => (bool) $column['nullable'],
        'default' => $column['default'],
        'auto_increment' => (bool) $column['auto_increment'],
    ], Schema::getColumns($table));

    $indexes = array_map(static fn (array $index): array => [
        'name' => $index['name'],
        'columns' => $index['columns'],
        'unique' => (bool) $index['unique'],
        'primary' => (bool) $index['primary'],
    ], Schema::getIndexes($table));
    usort($indexes, static fn (array $a, array $b): int => strcmp($a['name'], $b['name']));

    return ['columns' => $columns, 'indexes' => $indexes, 'foreign_keys' => []];
}

/** @return array<string, mixed> */
function authContractResponse(Response $response): array
{
    $headers = [];
    foreach (['Cache-Control', 'Pragma', 'Retry-After'] as $name) {
        if ($response->headers->has($name)) {
            $headers[$name] = $response->headers->get($name);
        }
    }

    return [
        'status' => $response->getStatusCode(),
        'headers' => $headers,
        'body' => (string) $response->getContent(),
    ];
}

beforeEach(function (): void {
    if (Schema::getConnection()->getDriverName() !== 'sqlite') {
        $this->markTestSkipped('The contract fixtures come from SQLite.');
    }

    CarbonImmutable::setTestNow(CarbonImmutable::parse('2026-12-05T10:00:00Z'));
});

it('matches the schema contract fixture', function (): void {
    Schema::create('contract_users', function (Blueprint $table): void {
        $table->id();
        $table->timestamps();
    });
    Schema::table('contract_users', function (Blueprint $table): void {
        AuthenticationColumns::add($table);
    });

    $tables = [];
    foreach (['auth_login_challenges', 'auth_one_time_tokens', 'auth_invitations', 'auth_login_activities', 'contract_users'] as $table) {
        $tables[$table] = authContractTable($table);
    }

    authContract('schema.sqlite.json', authContractJson($tables));
});

it('matches the secrets contract fixture', function (): void {
    $guard = app(GuardRegistry::class)->get('users');
    $cases = [];

    foreach (['configured' => 'contract-hash-key', 'derived' => null] as $mode => $key) {
        config(['authentication.hash_key' => $key]);
        $hasher = new SecretHasher;
        $keys = new ThrottleKey($hasher);

        $throttle = [];
        foreach (ThrottleKind::cases() as $kind) {
            $throttle[$kind->value] = $keys->for($guard, $kind, '  José@Example.COM ', '203.0.113.7');
        }

        $cases[$mode] = [
            'link' => $hasher->link('users', 'magic_link', 'tok-123'),
            'code' => $hasher->code('users', 'email_otp', 'ada@example.com', '123456'),
            'fingerprint' => $hasher->fingerprint('users', 'challenge', 'Mozilla/5.0', null, 'device-1'),
            'fingerprint_empty' => $hasher->fingerprint('users', 'ua'),
            'identifier' => $hasher->identifier('users', 'ada@example.com'),
            'throttle' => $throttle,
            'throttle_no_identifier' => $keys->for($guard, ThrottleKind::Login, null, null),
            'account_exists' => $keys->accountExists($guard, 'ada@example.com'),
        ];
    }

    authContract('secrets.json', authContractJson([
        'app_key' => config('app.key'),
        'hash_key' => 'contract-hash-key',
        'cases' => $cases,
    ]));
});

it('matches the errors contract fixture', function (): void {
    $request = Request::create('/');
    $make = static fn (): array => [
        'account_disabled' => new Exceptions\AccountDisabled,
        'account_locked' => Exceptions\AccountLocked::retryAfter(120),
        'misconfigured' => Exceptions\AuthenticationMisconfigured::because('authentication.guards.users.model is missing.'),
        'password_check_unavailable' => new Exceptions\BreachCheckUnavailable,
        'factor_failed' => Exceptions\ChallengeFactorFailed::withAttemptsLeft(3),
        'challenge_invalid' => new Exceptions\ChallengeInvalid,
        'email_not_verified' => new Exceptions\EmailNotVerified,
        'enrolment_required' => new Exceptions\EnrolmentRequired,
        'factor_not_allowed' => new Exceptions\FactorNotAllowed,
        'guard_not_configured' => Exceptions\GuardNotConfigured::named('admins'),
        'invalid_code' => new Exceptions\InvalidCode,
        'invalid_code_attempts' => Exceptions\InvalidCode::withAttemptsLeft(2),
        'invalid_credentials' => new Exceptions\InvalidCredentials,
        'invalid_invitation' => new Exceptions\InvalidInvitation,
        'invalid_token' => new Exceptions\InvalidOneTimeToken,
        'refresh_invalid' => new Exceptions\InvalidRefreshToken,
        'invitation_address_taken' => new Exceptions\InvitationAddressTaken,
        'invitation_accepted' => new Exceptions\InvitationAlreadyAccepted,
        'invitation_email_mismatch' => new Exceptions\InvitationEmailMismatch,
        'invitation_expired' => new Exceptions\InvitationExpired,
        'invitation_not_found' => new Exceptions\InvitationNotFound,
        'invitation_required' => new Exceptions\InvitationRequired,
        'invitation_revoked' => new Exceptions\InvitationRevoked,
        'invitation_send_limit' => new Exceptions\InvitationSendLimitReached,
        'last_credential' => new Exceptions\LastCredential,
        'login_denied' => new Exceptions\LoginDenied,
        'method_disabled' => new Exceptions\LoginMethodDisabled,
        'passkey_not_found' => new Exceptions\PasskeyNotFound,
        'passkey_registration_failed' => new Exceptions\PasskeyRegistrationFailed,
        'reauthentication_required' => Exceptions\ReauthenticationRequired::using([ReauthenticationMethod::Password, ReauthenticationMethod::Totp]),
        'refresh_superseded' => new Exceptions\RefreshSuperseded,
        'registration_closed' => new Exceptions\RegistrationClosed,
        'session_not_found' => new Exceptions\SessionNotFound,
        'too_many_attempts' => Exceptions\TooManyAttempts::retryAfter(42),
        'two_factor_already_enabled' => new Exceptions\TwoFactorAlreadyEnabled,
        'two_factor_not_enabled' => new Exceptions\TwoFactorNotEnabled,
        'two_factor_required' => new Exceptions\TwoFactorRequired,
    ];

    $fixture = [];
    foreach (['en', 'sk'] as $locale) {
        app()->setLocale($locale);
        foreach ([false, true] as $debug) {
            config(['app.debug' => $debug]);
            foreach ($make() as $name => $exception) {
                /** @var AuthException $exception */
                $key = $debug ? "{$name}@debug" : $name;
                if ($debug && ! $exception instanceof Exceptions\AuthenticationMisconfigured) {
                    continue;
                }
                $fixture[$locale][$key] = [
                    'code' => $exception->errorCode(),
                    'reported' => $exception->report() === false,
                    ...authContractResponse($exception->render($request)),
                ];
            }
        }
    }
    app()->setLocale('en');

    authContract('errors.json', authContractJson($fixture));
});

it('matches the responses contract fixture', function (): void {
    $request = Request::create('/');
    $now = CarbonImmutable::now();
    $pair = new TokenPair(
        accessToken: 'access.jwt.token',
        accessExpiresAt: $now->addSeconds(900),
        refreshToken: 'refresh-plain',
        refreshExpiresAt: $now->addDays(30),
        sessionId: '0193a4b2-7c1d-7e3f-9a8b-1c2d3e4f5a6b',
        accessTokenId: 'jti-1',
    );
    $challenge = new PendingChallenge(
        token: 'challenge-token',
        expiresAt: $now->addSeconds(300),
        method: LoginMethod::Password,
        completed: [ChallengeStep::SecondFactor],
        remaining: [
            new ChallengeRequirement(ChallengeStep::Passkey, [FactorMethod::Passkey]),
            new ChallengeRequirement(ChallengeStep::EnrolTwoFactor, [FactorMethod::TotpEnrolment]),
        ],
        attemptsLeft: 5,
    );
    $session = new SessionData(
        id: '0193a4b2-7c1d-7e3f-9a8b-1c2d3e4f5a6b',
        deviceName: 'Ada’s phone',
        ipAddress: '203.0.113.7',
        userAgent: 'Mozilla/5.0',
        browser: 'Firefox',
        os: 'Android',
        deviceType: 'mobile',
        country: 'Slovakia',
        city: null,
        authMethods: ['pwd', 'otp', 'mfa'],
        startedAt: $now->subDay(),
        lastUsedAt: $now,
        expiresAt: $now->addDays(29),
        current: true,
    );

    $body = static fn (Response $response): array => authContractResponse($response);

    authContract('responses.json', authContractJson([
        'tokens' => $body(LoginResponse::tokens($pair, $request)),
        'tokens_expired' => (new TokenPairResource(new TokenPair('a', $now->subSecond(), 'r', $now, 's', 'j')))->toArray($request),
        'challenge' => $body(LoginResponse::make(LoginResult::challenged($challenge), $request)),
        'status_sent' => $body(LoginResponse::status('sent')),
        'status_ok' => $body(LoginResponse::status('ok', 200)),
        'with_tokens' => $body(LoginResponse::withTokens(['status' => 'ok'], $pair, $request)),
        'with_tokens_null' => $body(LoginResponse::withTokens(['status' => 'ok'], null, $request)),
        'session' => (new SessionResource($session))->toArray($request),
        'two_factor_setup' => (new TwoFactorSetupResource(new TwoFactorSetupData('JBSWY3DPEHPK3PXP', 'otpauth://totp/App:ada%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=App', null, ['AAAAA-BBBBB'], 'App')))->toArray($request),
        'two_factor_status' => (new TwoFactorStatusResource(new TwoFactorStatusData(true, false, 8, TwoFactorMode::Optional)))->toArray($request),
        'recovery_codes' => $body((new RecoveryCodesResource(new RecoveryCodesData(['AAAAA-BBBBB'], $pair)))->toResponse($request)),
        'recovery_codes_no_tokens' => $body((new RecoveryCodesResource(new RecoveryCodesData(['AAAAA-BBBBB'])))->toResponse($request)),
        'challenge_resource' => (new ChallengeResource($challenge))->toArray($request),
    ]));
});

it('matches the urls contract fixture', function (): void {
    $cases = [];
    foreach ([['https://users.app.test', 'users'], [null, 'clients']] as [$frontend, $guardName]) {
        $guard = app(GuardRegistry::class)->get($guardName);
        foreach (UrlKind::cases() as $kind) {
            $cases["{$guardName}.{$kind->value}"] = UrlTemplate::render($guard, $kind, 'a+b/c=d ü', 'José+tag@example.com');
        }
    }
    $this->configureGuard('users', ['notifications.urls.magic_link' => '{app}/x/{guard}?e={email}&t={token}&f={frontend}']);
    $cases['custom'] = UrlTemplate::render(app(GuardRegistry::class)->get('users'), UrlKind::MagicLink, 'tok', null);

    authContract('urls.json', authContractJson($cases));
});

it('matches the locales contract fixture', function (): void {
    $headers = [
        'sk-SK,sk;q=0.9,en;q=0.8',
        'de;q=0.5, en-GB;q=0.9, *;q=0.1',
        'en;q=0, sk',
        '*',
        'xx_YY, sk_sk',
        'fr;q=abc, sk;q=0.4',
        'en-US;q=1.0;foo=bar, 12;q=1',
        '',
        str_repeat('en,', 30).'sk',
    ];
    $parsed = [];
    foreach ($headers as $header) {
        $parsed[] = ['header' => $header, 'tags' => AcceptLanguage::parse($header)];
    }
    $matched = [];
    foreach (['sk', 'SK', 'sk-SK', 'sk_SK', 'en-GB', 'de', 'e', 'en-', 'toolongtag-x', '*'] as $tag) {
        $matched[] = ['tag' => $tag, 'supported' => ['en', 'sk'], 'match' => AcceptLanguage::match($tag, ['en', 'sk'])];
    }
    $matched[] = ['tag' => 'pt-br', 'supported' => ['pt_BR', 'pt'], 'match' => AcceptLanguage::match('pt-br', ['pt_BR', 'pt'])];
    $matched[] = ['tag' => 'pt-PT', 'supported' => ['pt_BR', 'pt'], 'match' => AcceptLanguage::match('pt-PT', ['pt_BR', 'pt'])];

    authContract('locales.json', authContractJson(['parse' => $parsed, 'match' => $matched]));
});

it('matches the mail contract fixture', function (): void {
    config(['app.name' => 'Contract App']);
    $guard = app(GuardRegistry::class)->get('users');
    $now = CarbonImmutable::now();
    $notifiable = (new AnonymousNotifiable)->route('mail', 'ada@example.com');
    $variants = [
        'plain' => new NotificationData('users'),
        'link' => new NotificationData('users', url: 'https://users.app.test/auth#token=abc', expiresAt: $now->addMinutes(15)),
        'code' => new NotificationData('users', code: '123456', expiresAt: $now->addSeconds(61)),
        'one_minute' => new NotificationData('users', url: 'https://users.app.test/x', code: '654321', expiresAt: $now->addSeconds(20)),
        'actor' => new NotificationData('users', actor: new ActorData('admin', 7)),
        'replacements' => new NotificationData('users', replacements: ['reason' => 'refresh_token_reuse', 'device' => 'Firefox on Android', 'ip' => '203.0.113.7', 'location' => 'Bratislava', 'time' => '2026-12-05 10:00', 'name' => 'Phone', 'email' => 'new@example.com', 'inviter' => 'Ada', 'app' => 'ignored']),
    ];

    $fixture = [];
    foreach (['en', 'sk'] as $locale) {
        app()->setLocale($locale);
        foreach (NotificationType::cases() as $type) {
            $class = $guard->notificationClass($type);
            expect($class)->not->toBeNull();
            foreach ($variants as $variant => $data) {
                /** @var AuthenticationNotification $notification */
                $notification = new $class($data);
                $mail = $notification->toMail($notifiable)->toArray();
                $fixture[$locale][$type->value][$variant] = [
                    'subject' => $mail['subject'],
                    'intro' => $mail['introLines'],
                    'action' => $mail['actionText'] === null ? null : ['text' => $mail['actionText'], 'url' => $mail['actionUrl']],
                    'outro' => $mail['outroLines'],
                ];
            }
        }
    }
    app()->setLocale('en');

    authContract('mail.json', authContractJson($fixture));
});

it('matches the routes contract fixture', function (): void {
    $this->configureGuard('users', [
        'two_factor.mode' => 'optional',
        'passkeys.mode' => 'optional',
        'verification.mode' => 'optional',
        'activity.enabled' => true,
    ]);
    $guard = app(GuardRegistry::class)->get('users');
    $registrar = new RouteRegistrar(app('router'), $guard, app(AuthenticationManager::class));
    $routes = array_map(static fn (RouteDefinition $route): array => [
        'group' => $route->group,
        'method' => $route->method,
        'uri' => $route->uri,
        'name' => $route->name,
        'authenticated' => $route->authenticated,
    ], $registrar->definitions());
    // Never registered: the registrar only lists what it would register.
    (new ReflectionProperty($registrar, 'registered'))->setValue($registrar, true);

    authContract('routes.json', authContractJson([
        'prefix' => $guard->routePrefix(),
        'name' => $guard->routeName(),
        'routes' => $routes,
    ]));
});

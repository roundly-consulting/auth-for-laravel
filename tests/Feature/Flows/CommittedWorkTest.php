<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use RoundlyConsulting\Auth\DataTransferObjects\PasswordCredentials;
use RoundlyConsulting\Auth\Events\AccountRegistered;
use RoundlyConsulting\Auth\Events\LoginSucceeded;
use RoundlyConsulting\Auth\Events\PasswordReset;
use RoundlyConsulting\Auth\Events\TokensRefreshed;
use RoundlyConsulting\Auth\Facades\Authentication;
use RoundlyConsulting\Auth\Notifications\ResetPasswordNotification;
use RoundlyConsulting\Auth\Tests\Fixtures\Models\User;

/**
 * Once the write that matters is committed (a session, a rotated or spent token, a new
 * account), a failing host listener is reported, never answered: the caller's retry could
 * not succeed any more.
 */
function failingListener(string $event): void
{
    Event::listen($event, static function (): never {
        throw new RuntimeException('listener failed');
    });
}

it('answers a login with its tokens when a LoginSucceeded listener fails', function (): void {
    failingListener(LoginSucceeded::class);
    $user = User::factory()->create();

    $result = Authentication::guard('users')->attempt(new PasswordCredentials($user->email, 'correct-horse-battery'), sessionContext());

    expect($result->isAuthenticated())->toBeTrue()
        ->and(Authentication::guard('users')->sessions($user))->toHaveCount(1);
});

it('answers a refresh with the new pair when a TokensRefreshed listener fails', function (): void {
    $user = User::factory()->create();
    $pair = issuePair($user);
    failingListener(TokensRefreshed::class);

    $this->postJson('/users/auth/refresh', ['refresh_token' => $pair->refreshToken])
        ->assertOk()
        ->assertJsonStructure(['access_token', 'refresh_token']);
});

it('answers a reset when a PasswordReset listener fails', function (): void {
    Notification::fake();
    $user = User::factory()->create();
    $this->postJson('/users/auth/password/forgot', ['email' => $user->email])->assertStatus(202);
    $token = tokenFromUrl(sentNotification($user, ResetPasswordNotification::class)->data->url);
    failingListener(PasswordReset::class);

    $this->postJson('/users/auth/password/reset', ['token' => $token, 'password' => 'a-new-long-passphrase'])
        ->assertSuccessful();
});

it('answers a registration when an AccountRegistered listener fails', function (): void {
    Notification::fake();
    $this->configureGuard('users', ['registration.mode' => 'open']);
    failingListener(AccountRegistered::class);

    $this->postJson('/users/auth/register', ['email' => 'new@example.com', 'password' => 'a-long-enough-passphrase'])
        ->assertSuccessful();

    expect(User::query()->where('email', 'new@example.com')->exists())->toBeTrue();
});

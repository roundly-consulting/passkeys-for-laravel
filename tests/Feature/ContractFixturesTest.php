<?php

declare(strict_types=1);

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use RoundlyConsulting\Crypto\Codec\Base64Url;
use RoundlyConsulting\Crypto\Signature\Ec\Der;
use RoundlyConsulting\Crypto\Signature\Key\EcKey;
use RoundlyConsulting\Crypto\Testing\TestCertificates;
use RoundlyConsulting\Crypto\Testing\TestLeafOptions;
use RoundlyConsulting\Passkeys\Actions\VerifyAuthenticationAction;
use RoundlyConsulting\Passkeys\Actions\VerifyRegistrationAction;
use RoundlyConsulting\Passkeys\Attestation\AttestationAnchors;
use RoundlyConsulting\Passkeys\Attestation\AttestationVerifier;
use RoundlyConsulting\Passkeys\Attestation\AttestationVerifierRegistry;
use RoundlyConsulting\Passkeys\Contracts\ChallengeRepository;
use RoundlyConsulting\Passkeys\DataTransferObjects\AuthenticationExpectation;
use RoundlyConsulting\Passkeys\DataTransferObjects\AuthenticationResponseData;
use RoundlyConsulting\Passkeys\DataTransferObjects\ChallengeData;
use RoundlyConsulting\Passkeys\DataTransferObjects\CreationOptionsData;
use RoundlyConsulting\Passkeys\DataTransferObjects\CredentialDescriptor;
use RoundlyConsulting\Passkeys\DataTransferObjects\PasskeyConfig;
use RoundlyConsulting\Passkeys\DataTransferObjects\RegistrationResponseData;
use RoundlyConsulting\Passkeys\DataTransferObjects\RequestOptionsData;
use RoundlyConsulting\Passkeys\Enums\AttestationConveyance;
use RoundlyConsulting\Passkeys\Enums\AuthenticatorAttachment;
use RoundlyConsulting\Passkeys\Enums\CeremonyType;
use RoundlyConsulting\Passkeys\Enums\ResidentKey;
use RoundlyConsulting\Passkeys\Enums\UserVerification;
use RoundlyConsulting\Passkeys\Events\PasskeyAuthenticated;
use RoundlyConsulting\Passkeys\Events\PasskeyRegistered;
use RoundlyConsulting\Passkeys\Events\PasskeySignCountRegressed;
use RoundlyConsulting\Passkeys\Exceptions\PasskeyException;
use RoundlyConsulting\Passkeys\Http\Resources\PasskeyResource;
use RoundlyConsulting\Passkeys\Models\Passkey;
use RoundlyConsulting\Passkeys\Support\Aaguid;
use RoundlyConsulting\Passkeys\Testing\CborEncoder;
use RoundlyConsulting\Passkeys\Tests\Support\AppleVectors;
use RoundlyConsulting\Passkeys\Tests\Support\Client;
use RoundlyConsulting\Passkeys\Tests\Support\PackedVectors;
use RoundlyConsulting\Passkeys\Tests\Support\Pki;
use RoundlyConsulting\Passkeys\Tests\Support\User;
use RoundlyConsulting\Passkeys\Tests\Support\WebAuthnVectors;

/*
 * The contract fixtures the Rust twin (passkeys-for-rust-laravel) copies byte-identical:
 *
 *  - schema.sqlite.json — the passkeys table after both migrations;
 *  - options.json — the creation/request options JSON of fixed inputs;
 *  - resource.json — PasskeyResource of a fixed row and Aaguid::format;
 *  - registration.json / authentication.json — real and tampered ceremony payloads with
 *    PHP's verdict on each (the stored columns, or the error and its message).
 *
 * The ceremony payloads carry randomized signatures and freshly minted certificates, so
 * they are only GENERATED with PASSKEYS_WRITE_CONTRACT=1. Every other run replays each
 * recorded case through the real actions, at the recorded instant, and must reproduce the
 * recorded verdict exactly — so the fixture pins PHP's behaviour, not just its bytes.
 */

const PASSKEYS_CONTRACT_ORIGIN = 'https://example.com';

function passkeysContractPath(string $name): string
{
    return __DIR__.'/../Fixtures/contract/'.$name;
}

function passkeysContractWriting(): bool
{
    return getenv('PASSKEYS_WRITE_CONTRACT') === '1';
}

function passkeysContract(string $name, string $actual): void
{
    $path = passkeysContractPath($name);

    if (passkeysContractWriting()) {
        @mkdir(dirname($path), 0777, true);
        file_put_contents($path, $actual);
    }

    expect($actual)->toBe((string) file_get_contents($path), "contract fixture [{$name}]");
}

/** @param array<mixed> $value */
function passkeysContractJson(array $value): string
{
    return json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n";
}

/** @return array<string, mixed> */
function passkeysContractRead(string $name): array
{
    /** @var array<string, mixed> $decoded */
    $decoded = json_decode((string) file_get_contents(passkeysContractPath($name)), true, 512, JSON_THROW_ON_ERROR);

    return $decoded;
}

// ── Case runner ──────────────────────────────────────────────────────────────

/**
 * Apply a case's policy on top of the suite's base config. Anchors arrive as PEM text and
 * are written to files, because the host config names files.
 *
 * @param  array<string, mixed>  $config
 */
function passkeysContractConfigure(array $config): void
{
    $base = [
        'passkeys.rp.id' => 'example.com',
        'passkeys.origins' => [PASSKEYS_CONTRACT_ORIGIN],
        'passkeys.allow_cross_origin' => $config['allow_cross_origin'] ?? false,
        'passkeys.algorithms' => $config['algorithms'] ?? [-7, -257],
        'passkeys.attestation' => $config['attestation'] ?? 'none',
        'passkeys.attestation_trust' => $config['attestation_trust'] ?? 'ignore',
        'passkeys.reject_unknown_fmt' => $config['reject_unknown_fmt'] ?? false,
        'passkeys.attestation_clock_skew' => $config['attestation_clock_skew'] ?? 60,
        'passkeys.aaguids.allowed' => $config['aaguids_allowed'] ?? [],
        'passkeys.sign_count_policy' => $config['sign_count_policy'] ?? 'flag',
    ];

    $paths = [];

    foreach ($config['anchors'] ?? [] as $format => $pems) {
        foreach ($pems as $pem) {
            $path = (string) tempnam(sys_get_temp_dir(), 'passkeys-contract-').'.pem';
            file_put_contents($path, $pem);
            $paths[$format][] = $path;
        }
    }

    $base['passkeys.attestation_anchors'] = ['defaults' => $config['default_anchors'] ?? true, 'paths' => $paths];

    foreach ($base as $key => $value) {
        config()->set($key, $value);
    }

    foreach ([PasskeyConfig::class, AttestationVerifier::class, AttestationAnchors::class, AttestationVerifierRegistry::class] as $binding) {
        app()->forgetInstance($binding);
    }
}

function passkeysContractReset(): void
{
    DB::table('passkeys')->delete();
    DB::table('users')->delete();
    DB::table('clients')->delete();
    Cache::flush();
    CarbonImmutable::setTestNow();
}

/**
 * The events a ceremony fired, in order, with their payloads.
 *
 * @return list<array<string, mixed>>
 */
function passkeysContractEvents(): array
{
    $events = [];

    foreach (Event::dispatched(PasskeyRegistered::class) as $_) {
        $events[] = ['event' => 'PasskeyRegistered'];
    }

    foreach (Event::dispatched(PasskeySignCountRegressed::class) as [$event]) {
        $events[] = ['event' => 'PasskeySignCountRegressed', 'stored' => $event->stored, 'received' => $event->received];
    }

    foreach (Event::dispatched(PasskeyAuthenticated::class) as $_) {
        $events[] = ['event' => 'PasskeyAuthenticated'];
    }

    return $events;
}

/** @return array<string, mixed> */
function passkeysContractFailure(PasskeyException $e): array
{
    return ['ok' => false, 'error' => class_basename($e), 'message' => $e->getMessage()];
}

/**
 * Run one recorded registration case through the real action.
 *
 * @param  array<string, mixed>  $case
 * @return array<string, mixed>
 */
function passkeysContractRegister(array $case): array
{
    passkeysContractReset();
    passkeysContractConfigure($case['config']);
    CarbonImmutable::setTestNow(CarbonImmutable::parse($case['now']));
    Event::fake([PasskeyRegistered::class]);

    try {
        $user = User::query()->create(['name' => 'Ada', 'email' => 'ada@example.com', 'passkey_user_handle' => $case['user_handle']]);

        foreach ($case['existing'] as $existing) {
            $row = Passkey::factory()->forAuthenticatable($user)->withCredentialId($existing['credential_id'])->create();

            if ($existing['trashed']) {
                $row->delete();
            }
        }

        if ($case['challenge'] !== null) {
            app(ChallengeRepository::class)->put((string) $case['ceremony_id'], ChallengeData::fromArray($case['challenge']), 300);
        }

        try {
            $passkey = app(VerifyRegistrationAction::class)->execute(
                $user,
                RegistrationResponseData::fromArray($case['response']),
                $case['passkey_name'],
            );
        } catch (PasskeyException $e) {
            return passkeysContractFailure($e) + ['events' => passkeysContractEvents()];
        }

        $passkey->refresh();

        return [
            'ok' => true,
            'passkey' => [
                'credential_id' => $passkey->credential_id,
                'credential_id_hash' => $passkey->credential_id_hash,
                'public_key' => $passkey->public_key,
                'user_handle' => $passkey->user_handle,
                'transports' => $passkey->transports,
                'aaguid' => $passkey->aaguid,
                'sign_count' => $passkey->sign_count,
                'name' => $passkey->name,
                'attestation_format' => $passkey->attestation_format,
                'attestation_type' => $passkey->attestation_type,
                'backup_eligible' => $passkey->backup_eligible,
                'backup_state' => $passkey->backup_state,
                'last_used_at' => $passkey->last_used_at?->toIso8601ZuluString(),
            ],
            'events' => passkeysContractEvents(),
        ];
    } finally {
        passkeysContractReset();
    }
}

/**
 * Run one recorded authentication case through the real action.
 *
 * @param  array<string, mixed>  $case
 * @return array<string, mixed>
 */
function passkeysContractAuthenticate(array $case): array
{
    passkeysContractReset();
    passkeysContractConfigure($case['config']);
    CarbonImmutable::setTestNow(CarbonImmutable::parse($case['now']));

    try {
        $owners = [];

        foreach ($case['owners'] as $owner) {
            $owners[] = match ($owner['type']) {
                'user' => User::query()->create(['name' => 'Ada', 'email' => 'ada@example.com', 'passkey_user_handle' => $owner['handle']]),
                'client' => Client::query()->create(['name' => 'Acme', 'email' => 'acme@example.com', 'passkey_user_handle' => $owner['handle']]),
                default => null,
            };
        }

        $passkeys = [];

        foreach ($case['stored'] as $stored) {
            $owner = $owners[$stored['owner']];
            $spec = $case['owners'][$stored['owner']];

            $passkeys[] = Passkey::query()->create([
                'authenticatable_type' => $owner?->getMorphClass() ?? $spec['type'],
                'authenticatable_id' => $owner?->getKey() ?? 999_999,
                'credential_id' => $stored['credential_id'],
                'credential_id_hash' => Passkey::hashCredentialId($stored['credential_id']),
                'public_key' => $stored['public_key'],
                'user_handle' => $stored['user_handle'],
                'transports' => ['internal'],
                'aaguid' => null,
                'sign_count' => $stored['sign_count'],
                'attestation_format' => 'none',
                'backup_eligible' => $stored['backup_eligible'],
                'backup_state' => $stored['backup_state'],
                'last_used_at' => null,
            ]);

            if ($stored['trashed']) {
                end($passkeys)->delete();
            }
        }

        // Owners the case wants gone are deleted after their passkeys exist.
        foreach ($case['owners'] as $index => $owner) {
            if (($owner['deleted'] ?? false) === true) {
                $owners[$index]?->delete();
            }
        }

        if ($case['challenge'] !== null) {
            app(ChallengeRepository::class)->put((string) $case['ceremony_id'], ChallengeData::fromArray($case['challenge']), 300);
        }

        $expect = match (true) {
            $case['expectation'] === null => null,
            isset($case['expectation']['owner_type']) => AuthenticationExpectation::ownerType($case['expectation']['owner_type']),
            default => AuthenticationExpectation::owner($owners[$case['expectation']['owner']]),
        };

        Event::fake([PasskeyAuthenticated::class, PasskeySignCountRegressed::class]);

        try {
            $passkey = app(VerifyAuthenticationAction::class)->execute(AuthenticationResponseData::fromArray($case['response']), $expect);
            $verdict = ['ok' => true, 'passkey' => array_search($passkey->getKey(), array_map(static fn (Passkey $row): int => $row->id, $passkeys), true)];
        } catch (PasskeyException $e) {
            $verdict = passkeysContractFailure($e);
        }

        $verdict['events'] = passkeysContractEvents();
        $verdict['challenge_left'] = $case['ceremony_id'] !== null && Cache::has('passkeys:challenge:'.$case['ceremony_id']);
        $verdict['stored'] = array_map(static function (Passkey $row): array {
            $row = Passkey::query()->withTrashed()->findOrFail($row->id);

            return [
                'sign_count' => $row->sign_count,
                'backup_state' => $row->backup_state,
                'last_used_at' => $row->last_used_at?->toIso8601ZuluString(),
            ];
        }, $passkeys);

        return $verdict;
    } finally {
        passkeysContractReset();
    }
}

// ── Case generation (PASSKEYS_WRITE_CONTRACT=1 only) ─────────────────────────

function passkeysContractNow(): string
{
    return CarbonImmutable::now()->startOfSecond()->toIso8601ZuluString();
}

function passkeysContractHandle(): string
{
    return Base64Url::encode(random_bytes(32));
}

/**
 * @param  array<string, mixed>  $overrides
 * @return array<string, mixed>
 */
function passkeysContractChallenge(string $type, ?string $userHandle, array $overrides = []): array
{
    return array_merge([
        'challenge' => Base64Url::encode(random_bytes(32)),
        'user_verification' => 'required',
        'algorithms' => [-7, -257],
        'type' => $type,
        'user_handle' => $userHandle,
        'allowed_credential_hashes' => [],
    ], $overrides);
}

/**
 * A registration case. `$options` feeds WebAuthnVectors::registrationResponse;
 * `$mutate` may rewrite the browser payload after it is built.
 *
 * @param  array<string, mixed>  $options
 * @param  array<string, mixed>  $config
 * @param  array<string, mixed>  $challenge  overrides of the stored challenge (null = none stored)
 * @param  list<array{credential_id: string, trashed: bool}>  $existing
 * @return array<string, mixed>
 */
function passkeysContractRegistrationCase(
    string $name,
    WebAuthnVectors $vectors,
    array $options = [],
    array $config = [],
    ?array $challenge = [],
    ?Closure $mutate = null,
    array $existing = [],
    ?string $passkeyName = null,
    ?string $now = null,
): array {
    $handle = passkeysContractHandle();
    $ceremonyId = 'ceremony-'.substr(md5($name), 0, 12);
    $stored = $challenge === null ? null : passkeysContractChallenge('registration', $handle, $challenge);

    $payload = $vectors->registrationResponse(array_merge([
        'challenge' => $stored['challenge'] ?? Base64Url::encode(random_bytes(32)),
        'ceremonyId' => $ceremonyId,
    ], $options));

    if ($mutate !== null) {
        $payload = $mutate($payload);
    }

    return [
        'name' => $name,
        'now' => $now ?? passkeysContractNow(),
        'config' => $config,
        'user_handle' => $handle,
        'existing' => array_map(static fn (array $row): array => $row, $existing),
        'ceremony_id' => $ceremonyId,
        'challenge' => $stored,
        'passkey_name' => $passkeyName,
        'response' => $payload,
    ];
}

/**
 * @return list<array<string, mixed>>
 */
function passkeysContractRegistrationCases(): array
{
    $cases = [];
    $aaguid = str_repeat("\x11", 16);
    $direct = static fn (string $trust, array $more = []): array => array_merge(['attestation' => 'direct', 'attestation_trust' => $trust], $more);
    $replaceAttestationObject = static fn (string $bytes): Closure => static function (array $payload) use ($bytes): array {
        $payload['response']['attestationObject'] = Base64Url::encode($bytes);

        return $payload;
    };

    // ── Algorithms and flags ─────────────────────────────────────────────────
    $cases[] = passkeysContractRegistrationCase('es256 none', WebAuthnVectors::es256(), passkeyName: 'Laptop');
    $cases[] = passkeysContractRegistrationCase('rs256 none', WebAuthnVectors::rs256());
    $cases[] = passkeysContractRegistrationCase('eddsa offered', WebAuthnVectors::eddsa(), config: ['algorithms' => [-7, -257, -8]]);
    $cases[] = passkeysContractRegistrationCase('eddsa not offered', WebAuthnVectors::eddsa());
    $cases[] = passkeysContractRegistrationCase('rs256 not offered', WebAuthnVectors::rs256(), config: ['algorithms' => [-7]]);
    $cases[] = passkeysContractRegistrationCase('uv preferred, presence only', WebAuthnVectors::es256(), ['flags' => 0x41], challenge: ['user_verification' => 'preferred']);
    $cases[] = passkeysContractRegistrationCase('uv required, presence only', WebAuthnVectors::es256(), ['flags' => 0x41]);
    $cases[] = passkeysContractRegistrationCase('no user presence', WebAuthnVectors::es256(), ['flags' => 0x44], challenge: ['user_verification' => 'discouraged']);
    $cases[] = passkeysContractRegistrationCase('backup state without eligibility', WebAuthnVectors::es256(), ['flags' => 0x55]);
    $cases[] = passkeysContractRegistrationCase('backed up', WebAuthnVectors::es256(), ['flags' => 0x5D]);
    $cases[] = passkeysContractRegistrationCase('eligible not backed up', WebAuthnVectors::es256(), ['flags' => 0x4D]);
    $cases[] = passkeysContractRegistrationCase('no attested data', WebAuthnVectors::es256(), ['flags' => 0x05]);
    $cases[] = passkeysContractRegistrationCase('zero aaguid', WebAuthnVectors::es256(), ['aaguid' => str_repeat("\x00", 16)]);
    $cases[] = passkeysContractRegistrationCase('credential id 1023 bytes', WebAuthnVectors::es256()->withCredentialId(random_bytes(1023)));
    $cases[] = passkeysContractRegistrationCase('credential id 1024 bytes', WebAuthnVectors::es256()->withCredentialId(random_bytes(1024)));

    // ── Client data, challenge, origin, rp ───────────────────────────────────
    $cases[] = passkeysContractRegistrationCase('wrong client data type', WebAuthnVectors::es256(), ['type' => 'webauthn.get']);
    $cases[] = passkeysContractRegistrationCase('challenge mismatch', WebAuthnVectors::es256(), ['challenge' => Base64Url::encode(random_bytes(32))]);
    $cases[] = passkeysContractRegistrationCase('no stored challenge', WebAuthnVectors::es256(), challenge: null);
    $cases[] = passkeysContractRegistrationCase('no ceremony id', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        unset($payload['ceremonyId']);

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('authentication challenge', WebAuthnVectors::es256(), challenge: ['type' => 'authentication']);
    $cases[] = passkeysContractRegistrationCase('challenge for another user', WebAuthnVectors::es256(), challenge: ['user_handle' => passkeysContractHandle()]);
    $cases[] = passkeysContractRegistrationCase('challenge without user binding', WebAuthnVectors::es256(), challenge: ['user_handle' => null]);
    $cases[] = passkeysContractRegistrationCase('origin mismatch', WebAuthnVectors::es256(), ['origin' => 'https://evil.example']);
    $cases[] = passkeysContractRegistrationCase('cross origin refused', WebAuthnVectors::es256(), ['crossOrigin' => true]);
    $cases[] = passkeysContractRegistrationCase('cross origin allowed', WebAuthnVectors::es256(), ['crossOrigin' => true], config: ['allow_cross_origin' => true]);
    $cases[] = passkeysContractRegistrationCase('rp id mismatch', WebAuthnVectors::es256(), ['rpId' => 'evil.example']);

    // ── Payload shape ────────────────────────────────────────────────────────
    $cases[] = passkeysContractRegistrationCase('response missing', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        unset($payload['response']);

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('raw id from id only', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        unset($payload['rawId']);

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('client data not base64url', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        $payload['response']['clientDataJSON'] .= '+';

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('client data padded', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        $payload['response']['clientDataJSON'] .= '=';

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('client data not json', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        $payload['response']['clientDataJSON'] = Base64Url::encode('not json');

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('client data without origin', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        $client = json_decode(Base64Url::decode($payload['response']['clientDataJSON']), true);
        unset($client['origin']);
        $payload['response']['clientDataJSON'] = Base64Url::encode((string) json_encode($client));

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('transports filtered', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        $payload['response']['transports'] = ['usb', 7, 'nfc', null];

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('attestation object trailing byte', WebAuthnVectors::es256(), mutate: static function (array $payload): array {
        $payload['response']['attestationObject'] = Base64Url::encode(Base64Url::decode($payload['response']['attestationObject'])."\x00");

        return $payload;
    });
    $cases[] = passkeysContractRegistrationCase('attestation object not a map', WebAuthnVectors::es256(), mutate: $replaceAttestationObject(CborEncoder::arr([CborEncoder::tstr('none')])));
    $cases[] = passkeysContractRegistrationCase('attestation object duplicate key', WebAuthnVectors::es256(), mutate: $replaceAttestationObject(CborEncoder::map([
        [CborEncoder::tstr('fmt'), CborEncoder::tstr('none')],
        [CborEncoder::tstr('fmt'), CborEncoder::tstr('none')],
    ])));
    $cases[] = passkeysContractRegistrationCase('attestation object without authData', WebAuthnVectors::es256(), mutate: $replaceAttestationObject(CborEncoder::map([
        [CborEncoder::tstr('fmt'), CborEncoder::tstr('none')],
        [CborEncoder::tstr('attStmt'), CborEncoder::map([])],
    ])));
    $cases[] = passkeysContractRegistrationCase('authenticator data too short', WebAuthnVectors::es256(), mutate: $replaceAttestationObject(CborEncoder::map([
        [CborEncoder::tstr('fmt'), CborEncoder::tstr('none')],
        [CborEncoder::tstr('attStmt'), CborEncoder::map([])],
        [CborEncoder::tstr('authData'), CborEncoder::bstr(str_repeat("\x01", 20))],
    ])));
    $cases[] = passkeysContractRegistrationCase('fmt with a space', WebAuthnVectors::es256(), ['fmt' => 'pa cked']);
    $cases[] = passkeysContractRegistrationCase('fmt with a quote', WebAuthnVectors::es256(), ['fmt' => 'pa"cked']);
    $cases[] = passkeysContractRegistrationCase('fmt 33 characters', WebAuthnVectors::es256(), ['fmt' => str_repeat('a', 33)]);
    $cases[] = passkeysContractRegistrationCase('fmt 32 characters', WebAuthnVectors::es256(), ['fmt' => str_repeat('a', 32)]);
    $cases[] = passkeysContractRegistrationCase('null attStmt', WebAuthnVectors::es256(), ['attStmt' => "\xF6"], config: ['reject_unknown_fmt' => true]);

    // ── Duplicates ───────────────────────────────────────────────────────────
    $duplicate = WebAuthnVectors::es256();
    $cases[] = passkeysContractRegistrationCase('credential already registered', $duplicate, existing: [['credential_id' => Base64Url::encode($duplicate->credentialId()), 'trashed' => false]]);
    $revoked = WebAuthnVectors::es256();
    $cases[] = passkeysContractRegistrationCase('credential already registered and revoked', $revoked, existing: [['credential_id' => Base64Url::encode($revoked->credentialId()), 'trashed' => true]]);

    // ── Attestation: ignore ──────────────────────────────────────────────────
    $bogus = CborEncoder::map([
        [CborEncoder::tstr('alg'), CborEncoder::nint(-7)],
        [CborEncoder::tstr('sig'), CborEncoder::bstr(str_repeat("\x00", 8))],
        [CborEncoder::tstr('x5c'), CborEncoder::arr([CborEncoder::bstr('not-a-certificate')])],
    ]);
    $cases[] = passkeysContractRegistrationCase('ignore records a bogus packed statement', WebAuthnVectors::es256(), ['fmt' => 'packed', 'attStmt' => $bogus, 'aaguid' => $aaguid]);
    $cases[] = passkeysContractRegistrationCase('ignore records an unknown format', WebAuthnVectors::es256(), ['fmt' => 'tpm', 'attStmt' => $bogus]);
    $cases[] = passkeysContractRegistrationCase('reject unknown format', WebAuthnVectors::es256(), ['fmt' => 'tpm', 'attStmt' => $bogus], config: ['reject_unknown_fmt' => true]);
    $cases[] = passkeysContractRegistrationCase('reject unknown fmt refuses a bogus packed statement', WebAuthnVectors::es256(), ['fmt' => 'packed', 'attStmt' => $bogus], config: ['reject_unknown_fmt' => true]);
    $cases[] = passkeysContractRegistrationCase('reject unknown fmt refuses a non-empty none statement', WebAuthnVectors::es256(), ['attStmt' => CborEncoder::map([[CborEncoder::tstr('x'), CborEncoder::uint(1)]])], config: ['reject_unknown_fmt' => true]);
    $selfVectors = WebAuthnVectors::es256();
    $cases[] = passkeysContractRegistrationCase('reject unknown fmt accepts self attestation', $selfVectors, ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::selfAttested($selfVectors)], config: ['reject_unknown_fmt' => true]);

    // ── Attestation: packed self ─────────────────────────────────────────────
    foreach (['es256' => WebAuthnVectors::es256(), 'rs256' => WebAuthnVectors::rs256(), 'eddsa' => WebAuthnVectors::eddsa()] as $label => $vectors) {
        $cases[] = passkeysContractRegistrationCase("self accepts {$label} self attestation", $vectors, ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::selfAttested($vectors)], config: $direct('self', ['algorithms' => [-7, -257, -8]]));
    }
    $cases[] = passkeysContractRegistrationCase('self refuses none', WebAuthnVectors::es256(), config: $direct('self'));
    $tampered = WebAuthnVectors::es256();
    $cases[] = passkeysContractRegistrationCase('self refuses a tampered self signature', $tampered, ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::selfAttested($tampered, tamperSignature: true)], config: $direct('self'));
    $mismatch = WebAuthnVectors::es256();
    $cases[] = passkeysContractRegistrationCase('self refuses a claimed algorithm the key is not', $mismatch, ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::selfAttested($mismatch, algorithm: -257)], config: $direct('self'));
    $cases[] = passkeysContractRegistrationCase('self refuses a self signature by another key', WebAuthnVectors::es256(), ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::selfAttested(WebAuthnVectors::es256())], config: $direct('self'));
    $cases[] = passkeysContractRegistrationCase('basic refuses self attestation', $selfVectors, ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::selfAttested($selfVectors)], config: $direct('basic'));

    // ── Attestation: packed statement shape ──────────────────────────────────
    $shapes = [
        'packed ecdaa' => [[CborEncoder::tstr('alg'), CborEncoder::nint(-7)], [CborEncoder::tstr('sig'), CborEncoder::bstr('x')], [CborEncoder::tstr('ecdaaKeyId'), CborEncoder::bstr('k')]],
        'packed alg not an integer' => [[CborEncoder::tstr('alg'), CborEncoder::tstr('ES256')], [CborEncoder::tstr('sig'), CborEncoder::bstr('x')]],
        'packed sig missing' => [[CborEncoder::tstr('alg'), CborEncoder::nint(-7)]],
        'packed sig empty' => [[CborEncoder::tstr('alg'), CborEncoder::nint(-7)], [CborEncoder::tstr('sig'), CborEncoder::bstr('')]],
        'packed x5c not a list' => [[CborEncoder::tstr('alg'), CborEncoder::nint(-7)], [CborEncoder::tstr('sig'), CborEncoder::bstr('x')], [CborEncoder::tstr('x5c'), CborEncoder::uint(1)]],
        'packed x5c empty' => [[CborEncoder::tstr('alg'), CborEncoder::nint(-7)], [CborEncoder::tstr('sig'), CborEncoder::bstr('x')], [CborEncoder::tstr('x5c'), CborEncoder::arr([])]],
        'packed x5c entry not bytes' => [[CborEncoder::tstr('alg'), CborEncoder::nint(-7)], [CborEncoder::tstr('sig'), CborEncoder::bstr('x')], [CborEncoder::tstr('x5c'), CborEncoder::arr([CborEncoder::uint(1)])]],
        'packed x5c entry unreadable' => [[CborEncoder::tstr('alg'), CborEncoder::nint(-7)], [CborEncoder::tstr('sig'), CborEncoder::bstr('x')], [CborEncoder::tstr('x5c'), CborEncoder::arr([CborEncoder::bstr('not-a-certificate')])]],
    ];
    foreach ($shapes as $label => $pairs) {
        $cases[] = passkeysContractRegistrationCase($label, WebAuthnVectors::es256(), ['fmt' => 'packed', 'attStmt' => CborEncoder::map($pairs)], config: $direct('self'));
    }

    // ── Attestation: packed x5c ──────────────────────────────────────────────
    $chain = PackedVectors::chain(aaguid: $aaguid);
    $rootPem = $chain->root()->pem();
    $packed = static fn (array $more = []): array => array_merge(['fmt' => 'packed', 'aaguid' => $aaguid, 'attStmtFactory' => PackedVectors::chained($chain)], $more);
    $cases[] = passkeysContractRegistrationCase('self accepts an un-anchored sound chain', WebAuthnVectors::es256(), $packed(), config: $direct('self', ['default_anchors' => false]));
    $cases[] = passkeysContractRegistrationCase('basic accepts a chain anchored by equality', WebAuthnVectors::es256(), $packed(), config: $direct('basic', ['default_anchors' => false, 'anchors' => ['packed' => [$rootPem]]]));
    $withoutRoot = array_slice(PackedVectors::x5c($chain), 0, -1);
    $cases[] = passkeysContractRegistrationCase('basic accepts a chain anchored by completion', WebAuthnVectors::es256(), $packed(['attStmtFactory' => PackedVectors::chained($chain, x5c: $withoutRoot)]), config: $direct('basic', ['default_anchors' => false, 'anchors' => ['packed' => [$rootPem]]]));
    $cases[] = passkeysContractRegistrationCase('basic refuses without anchors', WebAuthnVectors::es256(), $packed(['attStmtFactory' => PackedVectors::chained($chain, x5c: $withoutRoot)]), config: $direct('basic', ['default_anchors' => false]));
    $other = PackedVectors::chain();
    $cases[] = passkeysContractRegistrationCase('basic refuses an un-anchored root', WebAuthnVectors::es256(), $packed(), config: $direct('basic', ['default_anchors' => false, 'anchors' => ['packed' => [$other->root()->pem(), $other->root()->pem()."\n".PackedVectors::chain()->root()->pem()]]]));
    $cases[] = passkeysContractRegistrationCase('basic refuses a root anchored for another format', WebAuthnVectors::es256(), $packed(), config: $direct('basic', ['default_anchors' => false, 'anchors' => ['apple' => [$rootPem]]]));
    $rsaChain = PackedVectors::chain(leafKeyType: 'RSA');
    $cases[] = passkeysContractRegistrationCase('basic accepts an rsa batch certificate', WebAuthnVectors::es256(), ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::chained($rsaChain)], config: $direct('basic', ['default_anchors' => false, 'anchors' => ['packed' => [$rsaChain->root()->pem()]]]));
    $cases[] = passkeysContractRegistrationCase('packed refuses a tampered chained signature', WebAuthnVectors::es256(), $packed(['attStmtFactory' => PackedVectors::chained($chain, tamperSignature: true)]), config: $direct('self'));
    $cases[] = passkeysContractRegistrationCase('packed refuses a claimed algorithm the leaf is not', WebAuthnVectors::es256(), $packed(['attStmtFactory' => PackedVectors::chained($chain, algorithm: -257)]), config: $direct('self'));
    $cases[] = passkeysContractRegistrationCase('packed refuses an aaguid the certificate does not bind', WebAuthnVectors::es256(), $packed(['aaguid' => str_repeat("\x22", 16)]), config: $direct('self'));
    $critical = PackedVectors::chain(aaguid: $aaguid, criticalAaguid: true);
    $cases[] = passkeysContractRegistrationCase('packed refuses a critical aaguid extension', WebAuthnVectors::es256(), ['fmt' => 'packed', 'aaguid' => $aaguid, 'attStmtFactory' => PackedVectors::chained($critical)], config: $direct('self'));
    $noAaguid = PackedVectors::chain();
    $cases[] = passkeysContractRegistrationCase('packed accepts a leaf without the aaguid extension', WebAuthnVectors::es256(), ['fmt' => 'packed', 'aaguid' => $aaguid, 'attStmtFactory' => PackedVectors::chained($noAaguid)], config: $direct('self'));
    $wrongOu = PackedVectors::chain(organizationalUnit: 'Somebody Else');
    $cases[] = passkeysContractRegistrationCase('packed refuses a leaf with another OU', WebAuthnVectors::es256(), ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::chained($wrongOu)], config: $direct('self'));
    $noOu = PackedVectors::chain(organizationalUnit: null);
    $cases[] = passkeysContractRegistrationCase('packed refuses a leaf without an OU', WebAuthnVectors::es256(), ['fmt' => 'packed', 'attStmtFactory' => PackedVectors::chained($noOu)], config: $direct('self'));
    $unlinked = [PackedVectors::x5c($chain)[0], PackedVectors::x5c($other)[1]];
    $cases[] = passkeysContractRegistrationCase('self refuses an unlinked chain', WebAuthnVectors::es256(), $packed(['attStmtFactory' => PackedVectors::chained($chain, x5c: $unlinked)]), config: $direct('self'));
    $tooLong = array_fill(0, 11, PackedVectors::x5c($chain)[0]);
    $cases[] = passkeysContractRegistrationCase('packed refuses an x5c longer than a chain', WebAuthnVectors::es256(), $packed(['attStmtFactory' => PackedVectors::chained($chain, x5c: $tooLong)]), config: $direct('self'));
    $base64 = PackedVectors::base64X5c($chain);
    $cases[] = passkeysContractRegistrationCase('packed refuses base64 x5c entries', WebAuthnVectors::es256(), $packed(['attStmtFactory' => PackedVectors::chained($chain, x5c: $base64)]), config: $direct('self'));

    // ── Validity dates ───────────────────────────────────────────────────────
    $leaf = $chain->leaf();
    $cases[] = passkeysContractRegistrationCase('basic refuses an expired leaf', WebAuthnVectors::es256(), $packed(), config: $direct('basic', ['default_anchors' => false, 'anchors' => ['packed' => [$rootPem]]]), now: $leaf->notAfter()->addDay()->toIso8601ZuluString());
    $cases[] = passkeysContractRegistrationCase('self refuses an expired leaf', WebAuthnVectors::es256(), $packed(), config: $direct('self'), now: $leaf->notAfter()->addSeconds(61)->toIso8601ZuluString());
    $cases[] = passkeysContractRegistrationCase('skew forgives an expired leaf', WebAuthnVectors::es256(), $packed(), config: $direct('self'), now: $leaf->notAfter()->addSeconds(60)->toIso8601ZuluString());
    $cases[] = passkeysContractRegistrationCase('wide skew forgives an expired leaf', WebAuthnVectors::es256(), $packed(), config: $direct('self', ['attestation_clock_skew' => 3600]), now: $leaf->notAfter()->addMinutes(30)->toIso8601ZuluString());
    $cases[] = passkeysContractRegistrationCase('zero skew refuses a just-expired leaf', WebAuthnVectors::es256(), $packed(), config: $direct('self', ['attestation_clock_skew' => 0]), now: $leaf->notAfter()->addSecond()->toIso8601ZuluString());
    $cases[] = passkeysContractRegistrationCase('self refuses a leaf not yet valid', WebAuthnVectors::es256(), $packed(), config: $direct('self'), now: $leaf->notBefore()->subDay()->toIso8601ZuluString());

    // ── CA constraints ───────────────────────────────────────────────────────
    $pkiCase = static function (string $label, Pki $leaf, array $issuers, ?Pki $anchor, string $trust = 'basic') use ($direct): array {
        $x5c = [$leaf->der(), ...array_map(static fn (Pki $issuer): string => $issuer->der(), $issuers)];

        return passkeysContractRegistrationCase($label, WebAuthnVectors::es256(), [
            'fmt' => 'packed',
            'attStmtFactory' => static fn (string $authData, string $clientDataHash): string => PackedVectors::statement(-7, $leaf->sign($authData.$clientDataHash), $x5c),
        ], config: $direct($trust, ['default_anchors' => false, 'anchors' => $anchor === null ? [] : ['packed' => [$anchor->certificate()->pem()]]]));
    };
    $root = Pki::root();
    $device = $root->issue('device-42.org.example', Pki::END_ENTITY);
    $cases[] = $pkiCase('basic refuses a leaf under an end entity', $device->issueAttestationLeaf(), [$device], $root);
    $cases[] = $pkiCase('self refuses a leaf under an end entity', $device->issueAttestationLeaf(), [$device], null, 'self');
    foreach (['CA without keyCertSign' => Pki::CA_WITHOUT_CERT_SIGN, 'keyCertSign without basicConstraints' => Pki::CERT_SIGN_WITHOUT_BASIC_CONSTRAINTS, 'CA without keyUsage' => Pki::CA_WITHOUT_KEY_USAGE] as $label => $extensions) {
        $issuer = $root->issue('Batch Issuer', $extensions);
        $cases[] = $pkiCase("basic with an issuer: {$label}", $issuer->issueAttestationLeaf(), [$issuer], $root);
    }
    $cases[] = $pkiCase('basic refuses an end-entity anchor that signs the chain', $device->issueAttestationLeaf(), [], $device);
    $zero = Pki::root(Pki::CA_PATH_LENGTH_ZERO, 'PathLen0 Root');
    $middle = $zero->issue('Middle CA', Pki::CA);
    $cases[] = $pkiCase('basic refuses a chain past pathLen 0', $middle->issueAttestationLeaf(), [$middle], $zero);
    $cases[] = $pkiCase('basic accepts a leaf directly under pathLen 0', $zero->issueAttestationLeaf(), [], $zero);

    // ── Attestation: apple ───────────────────────────────────────────────────
    $appleCase = static function (string $label, array $config, ?Closure $tamper = null, bool $withNonce = true, bool $foreignKey = false, ?Closure $statement = null): array {
        $key = EcKey::generate();
        $vectors = WebAuthnVectors::es256FromKey($key->key);
        $chainKey = $foreignKey ? EcKey::generate() : $key;
        $root = (string) tempnam(sys_get_temp_dir(), 'passkeys-contract-apple-');

        $case = passkeysContractRegistrationCase($label, $vectors, [
            'fmt' => 'apple',
            'aaguid' => str_repeat("\x00", 16),
            'attStmtFactory' => $statement ?? AppleVectors::statement(credentialKey: $chainKey, withNonce: $withNonce, tamper: $tamper, writeRootTo: $root),
        ], config: $config);

        if (($config['anchors']['apple'] ?? null) === ['{root}']) {
            $case['config']['anchors']['apple'] = [(string) file_get_contents($root)];
        }

        @unlink($root);

        return $case;
    };
    $cases[] = $appleCase('basic accepts apple anchored by completion', $direct('basic', ['default_anchors' => false, 'anchors' => ['apple' => ['{root}']]]));
    $cases[] = $appleCase('self accepts an un-anchored apple statement', $direct('self', ['default_anchors' => false]));
    $cases[] = $appleCase('basic refuses an apple chain the shipped root does not anchor', $direct('basic'));
    $cases[] = $appleCase('apple refuses a nonce of another ceremony', $direct('self'), tamper: static fn (string $authData, string $clientDataHash): string => $authData.str_repeat("\x00", 32));
    $cases[] = $appleCase('apple refuses a missing nonce extension', $direct('self'), withNonce: false);
    $cases[] = $appleCase('apple refuses a certificate over another key', $direct('self'), foreignKey: true);
    $cases[] = $appleCase('apple refuses a statement without x5c', $direct('self'), statement: static fn (): string => CborEncoder::map([]));
    $cases[] = $appleCase('apple refuses a malformed nonce extension', $direct('self'), statement: static function (string $authData, string $clientDataHash): string {
        $malformed = TestCertificates::chain(
            length: 2,
            commonName: 'Apple WebAuthn Test Credential',
            leafOptions: new TestLeafOptions(rawExtensions: [AppleVectors::NONCE_OID => "\x30\x03\x04\x01\x00"]),
        );

        return AppleVectors::attStmt(AppleVectors::x5c($malformed));
    });
    $cases[] = $appleCase('ignore records a broken apple statement', [], statement: static fn (): string => CborEncoder::map([[CborEncoder::tstr('x5c'), CborEncoder::uint(1)]]));

    // ── AAGUID allow-list ────────────────────────────────────────────────────
    $cases[] = passkeysContractRegistrationCase('allow-list accepts a listed aaguid', WebAuthnVectors::es256(), ['aaguid' => $aaguid], config: ['aaguids_allowed' => ['11111111-1111-1111-1111-111111111111']]);
    $cases[] = passkeysContractRegistrationCase('allow-list refuses another aaguid', WebAuthnVectors::es256(), ['aaguid' => str_repeat("\x22", 16)], config: ['aaguids_allowed' => ['11111111-1111-1111-1111-111111111111']]);
    $cases[] = passkeysContractRegistrationCase('allow-list refuses no aaguid', WebAuthnVectors::es256(), ['aaguid' => str_repeat("\x00", 16)], config: ['aaguids_allowed' => ['11111111-1111-1111-1111-111111111111']]);
    $cases[] = passkeysContractRegistrationCase('allow-list holds under basic too', WebAuthnVectors::es256(), $packed(), config: $direct('basic', ['default_anchors' => false, 'anchors' => ['packed' => [$rootPem]], 'aaguids_allowed' => ['22222222-2222-2222-2222-222222222222']]));

    return $cases;
}

/**
 * An authentication case. The stored credential, owners and challenge are recorded with
 * it; `$options` feeds WebAuthnVectors::assertionResponse.
 *
 * @param  list<array<string, mixed>>  $owners
 * @param  list<array<string, mixed>>  $stored
 * @param  array<string, mixed>|null  $challenge
 * @param  array<string, mixed>  $options
 * @param  array<string, mixed>|null  $expectation
 * @param  array<string, mixed>  $config
 * @return array<string, mixed>
 */
function passkeysContractAuthenticationCase(
    string $name,
    WebAuthnVectors $vectors,
    array $owners,
    array $stored,
    ?array $challenge,
    array $options = [],
    ?array $expectation = null,
    array $config = [],
    ?Closure $mutate = null,
): array {
    $ceremonyId = 'ceremony-'.substr(md5($name), 0, 12);

    $payload = $vectors->assertionResponse(array_merge([
        'challenge' => $challenge['challenge'] ?? Base64Url::encode(random_bytes(32)),
        'ceremonyId' => $ceremonyId,
    ], $options));

    if ($mutate !== null) {
        $payload = $mutate($payload);
    }

    return [
        'name' => $name,
        'now' => passkeysContractNow(),
        'config' => $config,
        'owners' => $owners,
        'stored' => $stored,
        'ceremony_id' => $challenge === null ? null : $ceremonyId,
        'challenge' => $challenge,
        'expectation' => $expectation,
        'response' => $payload,
    ];
}

/**
 * @return list<array<string, mixed>>
 */
function passkeysContractAuthenticationCases(): array
{
    $cases = [];

    // Each case gets its own credential and handles, so no two cases share bytes.
    $setup = static function (?WebAuthnVectors $vectors = null, array $stored = [], array $owner = []): array {
        $vectors ??= WebAuthnVectors::es256();
        $handle = passkeysContractHandle();

        return [
            $vectors,
            $handle,
            [array_merge(['type' => 'user', 'handle' => $handle], $owner)],
            [array_merge([
                'owner' => 0,
                'credential_id' => Base64Url::encode($vectors->credentialId()),
                'public_key' => $vectors->storedPublicKey(),
                'user_handle' => $handle,
                'sign_count' => 5,
                'backup_eligible' => false,
                'backup_state' => false,
                'trashed' => false,
            ], $stored)],
        ];
    };
    $discoverable = static fn (array $overrides = []): array => passkeysContractChallenge('authentication', null, $overrides);
    $bound = static fn (string $handle, string $credentialId, array $overrides = []): array => passkeysContractChallenge('authentication', $handle, array_merge([
        'allowed_credential_hashes' => [Passkey::hashCredentialId($credentialId)],
    ], $overrides));

    // ── Accepted ─────────────────────────────────────────────────────────────
    foreach (['es256' => WebAuthnVectors::es256(), 'rs256' => WebAuthnVectors::rs256(), 'eddsa' => WebAuthnVectors::eddsa()] as $label => $vectors) {
        [$vectors, $handle, $owners, $stored] = $setup($vectors);
        $cases[] = passkeysContractAuthenticationCase("discoverable {$label}", $vectors, $owners, $stored, $discoverable(), ['signCount' => 6, 'userHandle' => Base64Url::decode($handle)]);
    }
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('bound to its user, no user handle', $vectors, $owners, $stored, $bound($handle, $stored[0]['credential_id']), ['signCount' => 9, 'userHandle' => null]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('expectation of the owner', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 6], ['owner' => 0]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('expectation of the owner type', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 6], ['owner_type' => 'user']);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('uv preferred, presence only', $vectors, $owners, $stored, $discoverable(['user_verification' => 'preferred']), ['userHandle' => Base64Url::decode($handle), 'flags' => 0x01, 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup(stored: ['backup_eligible' => true]);
    $cases[] = passkeysContractAuthenticationCase('backup state recorded', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'flags' => 0x1D, 'signCount' => 6]);

    // ── Sign counter ─────────────────────────────────────────────────────────
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('counter regression flagged', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 3]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('counter repeat flagged', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 5]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('counter regression rejected', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 3], config: ['sign_count_policy' => 'reject']);
    [$vectors, $handle, $owners, $stored] = $setup(stored: ['sign_count' => 0]);
    $cases[] = passkeysContractAuthenticationCase('counterless authenticator', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 0], config: ['sign_count_policy' => 'reject']);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('counter drops to zero', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 0]);

    // ── Locating the credential ──────────────────────────────────────────────
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('unknown credential', WebAuthnVectors::es256(), $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('user handle of another account', $vectors, $owners, $stored, $discoverable(), ['userHandle' => random_bytes(32)]);
    [$vectors, $handle, $owners, $stored] = $setup(stored: ['trashed' => true]);
    $cases[] = passkeysContractAuthenticationCase('revoked credential', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)]);
    [$vectors, $handle, $owners, $stored] = $setup(owner: ['deleted' => true]);
    $cases[] = passkeysContractAuthenticationCase('owner deleted', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)]);
    [$vectors, $handle, $owners, $stored] = $setup(owner: ['handle' => passkeysContractHandle()]);
    $cases[] = passkeysContractAuthenticationCase('owner holds another handle', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)]);
    [$vectors, $handle, $owners, $stored] = $setup(owner: ['type' => 'ghost']);
    $cases[] = passkeysContractAuthenticationCase('owner type that resolves to nothing', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)]);
    [$vectors, $handle, $owners, $stored] = $setup(owner: ['type' => 'client']);
    $cases[] = passkeysContractAuthenticationCase('expectation of another owner type', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)], ['owner_type' => 'user']);
    [$vectors, $handle, $owners, $stored] = $setup();
    $owners[] = ['type' => 'user', 'handle' => passkeysContractHandle()];
    $cases[] = passkeysContractAuthenticationCase('expectation of another owner', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)], ['owner' => 1]);

    // ── Client data, challenge, ceremony binding ─────────────────────────────
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('wrong client data type', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'type' => 'webauthn.create']);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('no stored challenge', $vectors, $owners, $stored, null, ['userHandle' => Base64Url::decode($handle)]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('no ceremony id', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)], mutate: static function (array $payload): array {
        unset($payload['ceremonyId']);

        return $payload;
    });
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('registration challenge', $vectors, $owners, $stored, passkeysContractChallenge('registration', null), ['userHandle' => Base64Url::decode($handle)]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('challenge mismatch', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'challenge' => Base64Url::encode(random_bytes(32))]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('discoverable without a user handle', $vectors, $owners, $stored, $discoverable(), ['userHandle' => null]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('bound to another user', $vectors, $owners, $stored, $bound(passkeysContractHandle(), $stored[0]['credential_id']), ['userHandle' => null]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('not in allowCredentials', $vectors, $owners, $stored, $bound($handle, 'other-credential'), ['userHandle' => null]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('origin mismatch', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'origin' => 'https://evil.example']);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('cross origin refused', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'crossOrigin' => true, 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('cross origin allowed', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'crossOrigin' => true, 'signCount' => 6], config: ['allow_cross_origin' => true]);

    // ── Authenticator data and signature ─────────────────────────────────────
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('rp id mismatch', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'rpId' => 'evil.example']);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('no user presence', $vectors, $owners, $stored, $discoverable(['user_verification' => 'discouraged']), ['userHandle' => Base64Url::decode($handle), 'flags' => 0x04]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('uv required, presence only', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'flags' => 0x01]);
    [$vectors, $handle, $owners, $stored] = $setup(stored: ['backup_eligible' => true]);
    $cases[] = passkeysContractAuthenticationCase('backup state without eligibility', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'flags' => 0x15]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('backup eligibility changed', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'flags' => 0x0D, 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('tampered signature', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'tamperSignature' => true, 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('tampered signed data', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'tamperSignedData' => true, 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup(WebAuthnVectors::rs256());
    $cases[] = passkeysContractAuthenticationCase('tampered rs256 signature', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'tamperSignature' => true, 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('raw ecdsa signature', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 6], mutate: static function (array $payload): array {
        $der = Base64Url::decode($payload['response']['signature']);
        $payload['response']['signature'] = Base64Url::encode(Der::toRaw($der, 32));

        return $payload;
    });
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('garbage signature', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 6], mutate: static function (array $payload): array {
        $payload['response']['signature'] = Base64Url::encode('garbage');

        return $payload;
    });
    [$vectors, $handle, $owners, $stored] = $setup(stored: ['public_key' => 'not*base64']);
    $cases[] = passkeysContractAuthenticationCase('stored key not base64', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup(stored: ['public_key' => base64_encode(CborEncoder::arr([]))]);
    $cases[] = passkeysContractAuthenticationCase('stored key not a map', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle), 'signCount' => 6]);
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('authenticator data too short', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)], mutate: static function (array $payload): array {
        $payload['response']['authenticatorData'] = Base64Url::encode(str_repeat("\x01", 20));

        return $payload;
    });
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('signature not base64url', $vectors, $owners, $stored, $discoverable(), ['userHandle' => Base64Url::decode($handle)], mutate: static function (array $payload): array {
        $payload['response']['signature'] .= '/';

        return $payload;
    });
    [$vectors, $handle, $owners, $stored] = $setup();
    $cases[] = passkeysContractAuthenticationCase('empty user handle is none', $vectors, $owners, $stored, $bound($handle, $stored[0]['credential_id']), ['userHandle' => null, 'signCount' => 6], mutate: static function (array $payload): array {
        $payload['response']['userHandle'] = '';

        return $payload;
    });

    return $cases;
}

// ── The tests ────────────────────────────────────────────────────────────────

beforeEach(function (): void {
    $this->morphMap = Relation::morphMap();
    Relation::morphMap(['user' => User::class, 'client' => Client::class]);
});

afterEach(function (): void {
    Relation::morphMap($this->morphMap, false);
    CarbonImmutable::setTestNow();
});

it('matches the schema contract fixture', function (): void {
    // The fixture is the SQLite schema the Rust twin compares against; other engines report it differently.
    if (DB::connection()->getDriverName() !== 'sqlite') {
        $this->markTestSkipped('The schema fixture is the SQLite dump.');
    }

    $indexes = array_map(static fn (array $index): array => [
        'name' => $index['name'],
        'columns' => $index['columns'],
        'unique' => (bool) $index['unique'],
        'primary' => (bool) $index['primary'],
    ], Schema::getIndexes('passkeys'));
    usort($indexes, static fn (array $a, array $b): int => strcmp($a['name'], $b['name']));

    $foreignKeys = array_map(static fn (array $key): array => [
        'columns' => $key['columns'],
        'foreign_table' => $key['foreign_table'],
        'foreign_columns' => $key['foreign_columns'],
        'on_update' => strtolower((string) $key['on_update']),
        'on_delete' => strtolower((string) $key['on_delete']),
    ], Schema::getForeignKeys('passkeys'));

    passkeysContract('schema.sqlite.json', passkeysContractJson([
        'passkeys' => [
            'columns' => array_map(static fn (array $column): array => [
                'name' => $column['name'],
                'type' => strtolower((string) $column['type']),
                'nullable' => (bool) $column['nullable'],
                'default' => $column['default'],
                'auto_increment' => (bool) $column['auto_increment'],
            ], Schema::getColumns('passkeys')),
            'indexes' => $indexes,
            'foreign_keys' => $foreignKeys,
        ],
    ]));
});

it('matches the options contract fixture', function (): void {
    $credential = static fn (int $byte, int $length): string => str_repeat(chr($byte), $length);

    $creation = new CreationOptionsData(
        ceremonyId: 'ceremony-0001',
        rpId: 'example.com',
        rpName: 'Example "Inc" / Ä',
        userHandle: $credential(0x5C, 32),
        userName: 'ada@example.com',
        userDisplayName: 'Ada Lovelace',
        challenge: 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio',
        algorithms: [-7, -257, -8],
        timeoutMs: 60_000,
        attestation: AttestationConveyance::Direct,
        userVerification: UserVerification::Preferred,
        excludeCredentials: [
            new CredentialDescriptor($credential(0xA1, 20), ['internal', 'hybrid']),
            new CredentialDescriptor($credential(0xFF, 3)),
        ],
        residentKey: ResidentKey::Preferred,
        authenticatorAttachment: AuthenticatorAttachment::CrossPlatform,
    );

    $minimal = new CreationOptionsData(
        ceremonyId: 'ceremony-0002',
        rpId: 'example.com',
        rpName: 'Example',
        userHandle: $credential(0x00, 16),
        userName: '42',
        userDisplayName: '42',
        challenge: 'AAAAAAAAAAAAAAAAAAAAAA',
        algorithms: [-7, -257],
        timeoutMs: 1,
        attestation: AttestationConveyance::None,
        userVerification: UserVerification::Required,
    );

    $request = new RequestOptionsData(
        ceremonyId: 'ceremony-0003',
        rpId: 'example.com',
        challenge: 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio',
        timeoutMs: 120_000,
        userVerification: UserVerification::Discouraged,
        allowCredentials: [new CredentialDescriptor($credential(0xA1, 20), ['usb'])],
    );

    $discoverable = new RequestOptionsData(
        ceremonyId: 'ceremony-0004',
        rpId: 'example.com',
        challenge: 'AAAAAAAAAAAAAAAAAAAAAA',
        timeoutMs: 60_000,
        userVerification: UserVerification::Required,
    );

    $challenge = new ChallengeData(
        challenge: 'KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio',
        userVerification: UserVerification::Preferred,
        algorithms: [-7, -257],
        type: CeremonyType::Authentication,
        userHandle: 'XFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFw',
        allowedCredentialHashes: [Passkey::hashCredentialId('obLD1OX2BxgpOktcbX6PkBI0Vng')],
    );

    $decode = static fn (JsonSerializable $options): mixed => json_decode((string) json_encode($options), true, 512, JSON_THROW_ON_ERROR);

    passkeysContract('options.json', passkeysContractJson([
        'creation' => $decode($creation),
        'creation_minimal' => $decode($minimal),
        'request' => $decode($request),
        'request_discoverable' => $decode($discoverable),
        'creation_bytes' => json_encode($creation),
        'request_bytes' => json_encode($request),
        'challenge' => $challenge->toArray(),
        'challenge_from_partial' => ChallengeData::fromArray(['challenge' => 'abc', 'algorithms' => [-7, '-257', null], 'type' => 'nope'])->toArray(),
    ]));
});

it('matches the resource contract fixture', function (): void {
    CarbonImmutable::setTestNow(CarbonImmutable::parse('2026-10-02 08:00:00', 'UTC'));
    $user = User::query()->create(['name' => 'Ada', 'email' => 'ada@example.com']);

    $passkey = Passkey::factory()->forAuthenticatable($user)->withCredentialId('obLD1OX2BxgpOktcbX6PkBI0Vng')->create([
        'name' => 'Laptop',
        'aaguid' => 'adce0002-35bc-c60a-648b-0b25f1f05503',
        'attestation_type' => 'basic',
        'transports' => ['usb', 'nfc'],
        'backup_eligible' => true,
        'backup_state' => false,
        'last_used_at' => CarbonImmutable::parse('2026-10-03 09:30:15', 'UTC'),
    ]);
    $fresh = Passkey::factory()->forAuthenticatable($user)->neverUsed()->create(['aaguid' => null, 'transports' => []]);

    $render = static fn (Passkey $passkey): mixed => json_decode((new PasskeyResource($passkey->refresh()))->toJson(), true, 512, JSON_THROW_ON_ERROR);

    $first = $render($passkey);
    $second = $render($fresh);
    $first['id'] = 1;
    $second['id'] = 2;

    passkeysContract('resource.json', passkeysContractJson([
        'passkeys' => [$first, $second],
        'aaguid' => [
            'zero' => Aaguid::format(str_repeat("\x00", 16)),
            'short' => Aaguid::format('abc'),
            'bytes' => Aaguid::format(hex2bin('adce000235bcc60a648b0b25f1f05503') ?: ''),
        ],
        'credential_id_hash' => Passkey::hashCredentialId('obLD1OX2BxgpOktcbX6PkBI0Vng'),
    ]));
});

it('matches the registration contract fixture', function (): void {
    $cases = passkeysContractWriting()
        ? passkeysContractRegistrationCases()
        : passkeysContractRead('registration.json')['cases'];

    $recorded = array_map(static fn (array $case): array => array_merge(
        array_diff_key($case, ['verdict' => true]),
        ['verdict' => passkeysContractRegister($case)],
    ), $cases);

    passkeysContract('registration.json', passkeysContractJson(['cases' => $recorded]));
});

it('matches the authentication contract fixture', function (): void {
    $cases = passkeysContractWriting()
        ? passkeysContractAuthenticationCases()
        : passkeysContractRead('authentication.json')['cases'];

    $recorded = array_map(static fn (array $case): array => array_merge(
        array_diff_key($case, ['verdict' => true]),
        ['verdict' => passkeysContractAuthenticate($case)],
    ), $cases);

    passkeysContract('authentication.json', passkeysContractJson(['cases' => $recorded]));
});

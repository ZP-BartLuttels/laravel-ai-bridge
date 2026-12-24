<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\Request as PsrRequest;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use React\Socket\ConnectionInterface;
use Tetrix\AiBridge\Auth\TokenManager;
use Tetrix\AiBridge\CliAuth\CliAuthAttempts;
use Tetrix\AiBridge\Events\MachineCliAuthAttempted;
use Tetrix\AiBridge\Events\MachineCliAuthFinished;
use Tetrix\AiBridge\Facades\AiBridge;
use Tetrix\AiBridge\Models\Connection;
use Tetrix\AiBridge\Protocol\MessageTypes;
use Tetrix\AiBridge\Server\BridgeWebSocketServer;
use Tetrix\AiBridge\Tools\ToolRegistry;
use Tetrix\AiBridge\WebSocket\BridgeConnectionManager;
use Tetrix\AiBridge\WebSocket\MessageHandler;

uses(RefreshDatabase::class);

const CLI_AUTH_LINK = 'https://example.test/oauth/authorize?code=true&state=s3cr3t-state';
const CLI_AUTH_CODE = 'made-up-code#with-state';

/** A serve process with a bridge that announced cli_auth (key-on) and one that did not (key-off). */
function cliAuthRig(): object
{
    $rig = new stdClass();
    $rig->now = 1_800_000_000;
    app()->instance(CliAuthAttempts::class, new CliAuthAttempts(fn () => $rig->now));
    $rig->manager = new BridgeConnectionManager();
    $rig->handler = new MessageHandler($rig->manager, app(TokenManager::class), new ToolRegistry());
    $rig->server = new BridgeWebSocketServer($rig->manager, $rig->handler, app(TokenManager::class));

    $rig->sent = [];
    $rig->canSend = true;
    $rig->manager->setSendCallback(function (mixed $conn, array $payload) use ($rig): bool {
        if (! $rig->canSend) {
            return false;
        }
        $rig->sent[] = $payload;

        return true;
    });

    foreach (['on' => ['cli_auth' => ['revision' => 1]], 'off' => [], 'year' => ['cli_auth' => ['revision' => 2]], 'login' => ['cli_auth' => ['revision' => 2, 'methods' => ['login']]], 'zero' => ['cli_auth' => ['revision' => 0]]] as $name => $fields) {
        $rig->manager->addConnection("key-{$name}", "conn-{$name}", "socket-{$name}");
        $rig->handler->handleMessage("conn-{$name}", null, json_encode(['type' => 'hello', 'version' => '0.1', 'providers' => []] + $fields));
    }
    $rig->sent = [];
    $rig->from = fn (string $connectionId, array $frame) => $rig->handler->handleMessage($connectionId, null, json_encode($frame));

    $rig->logs = [];
    Log::listen(function (MessageLogged $e) use ($rig) {
        $rig->logs[] = $e->message.' '.json_encode($e->context);
    });

    return $rig;
}

/** @return array{status: int, body: array<string, mixed>} */
function cliAuthCall(object $rig, string $method, string $path, array $body = [], string $as = 'key-on'): array
{
    $out = new stdClass();
    $tcp = Mockery::mock(ConnectionInterface::class);
    $tcp->shouldReceive('write')->andReturnUsing(function (string $raw) use ($out) {
        [$head, $json] = explode("\r\n\r\n", $raw, 2);
        preg_match('#^HTTP/1\.1 (\d+)#', $head, $m);
        $out->response = ['status' => (int) $m[1], 'body' => json_decode($json, true)];

        return true;
    });
    $tcp->shouldReceive('end');

    $token = app(TokenManager::class)->generate($as, ['scope' => TokenManager::INTERNAL_RELAY_SCOPE], 60);
    $request = new PsrRequest($method, $path, ['Authorization' => "Bearer {$token}"], $method === 'GET' ? null : json_encode($body));
    (new ReflectionMethod(BridgeWebSocketServer::class, 'handleHttpRequest'))->invoke($rig->server, $tcp, $request);

    return $out->response;
}

/** The connection row behind a key of the rig, and every MachineCliAuthFinished from here on. */
function cliAuthFinished(string $key): object
{
    $seen = new stdClass();
    $seen->id = (int) Connection::create(['type' => Connection::TYPE_BRIDGE, 'connection_key' => $key, 'name' => 'laptop'])->id;
    $seen->events = [];
    Event::listen(MachineCliAuthFinished::class, function (MachineCliAuthFinished $e) use ($seen) {
        $seen->events[] = [$e->connectionId, $e->provider, $e->attempt, $e->operation, $e->method, $e->outcome, $e->reason];
    });

    return $seen;
}

describe('the hello', function () {
    it('turns cli_auth revision 1 into the cli_auth capability, and nothing else does', function () {
        expect(MessageHandler::bridgeInfoFromHello(['cli_auth' => ['revision' => 1]])['capabilities'])->toContain('cli_auth')
            ->and(MessageHandler::bridgeInfoFromHello(['cli_auth' => true])['capabilities'])->not->toContain('cli_auth')
            ->and(MessageHandler::bridgeInfoFromHello(['cli_auth' => ['revision' => 0]])['capabilities'])->not->toContain('cli_auth')
            ->and(MessageHandler::bridgeInfoFromHello([])['cli_auth'])->toBeNull();
    });

    it('lists the frames by origin', function () {
        expect(MessageTypes::bridgeOrigin())->toContain(MessageTypes::CLI_AUTH_REQUIRED, MessageTypes::CLI_AUTH_RESULT)
            ->and(MessageTypes::serverOrigin())->toContain(MessageTypes::CLI_AUTH_START, MessageTypes::CLI_AUTH_CODE, MessageTypes::CLI_AUTH_CANCEL)
            ->and(MessageTypes::all())->toContain(MessageTypes::CLI_AUTH_START, MessageTypes::CLI_AUTH_RESULT);
    });
});

describe('the serve process', function () {
    it('starts, shows the link, passes the code on unchanged and reports done; never logs the link or the code', function () {
        $rig = cliAuthRig();

        $start = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude']);
        $attempt = $start['body']['attempt'];
        expect($start['status'])->toBe(200)->and($start['body']['state'])->toBe('waiting_link')
            ->and($rig->sent)->toBe([['type' => 'cli_auth_start', 'provider' => 'claude', 'attempt' => $attempt]]);

        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'provider' => 'claude', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK, 'expires_at' => '2027-01-15T08:10:00Z']);
        $state = cliAuthCall($rig, 'GET', '/api/cli-auth/state');
        expect($state['body'])->toMatchArray(['state' => 'waiting_code', 'authorization_url' => CLI_AUTH_LINK, 'expires_at' => '2027-01-15T08:10:00Z']);

        $code = cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => ' '.CLI_AUTH_CODE.' ']);
        expect($code['body'])->toMatchArray(['state' => 'checking', 'authorization_url' => null])
            ->and(end($rig->sent))->toBe(['type' => 'cli_auth_code', 'provider' => 'claude', 'attempt' => $attempt, 'code' => CLI_AUTH_CODE]);

        ($rig->from)('conn-on', ['type' => 'cli_auth_result', 'provider' => 'claude', 'attempt' => $attempt, 'ok' => true]);
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'done', 'reason' => null])
            ->and(implode("\n", $rig->logs))->not->toContain('s3cr3t-state')->not->toContain('made-up-code');
    });

    it('reports the bridge\'s wrong_code and lets a new attempt start', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);
        cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => CLI_AUTH_CODE]);
        ($rig->from)('conn-on', ['type' => 'cli_auth_result', 'attempt' => $attempt, 'ok' => false, 'reason' => 'wrong_code']);

        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'failed', 'reason' => 'wrong_code'])
            ->and(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['status'])->toBe(200);
    });

    it('allows one attempt at a time', function () {
        $rig = cliAuthRig();
        cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude']);

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude']))->toMatchArray(['status' => 409, 'body' => ['ok' => false, 'code' => 'already_running', 'error' => 'A sign-in is already running on this machine.']])
            ->and($rig->sent)->toHaveCount(1);
    });

    it('cancels: sends cli_auth_cancel and answers cancelled at once', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/cancel', ['attempt' => $attempt])['body'])->toMatchArray(['state' => 'failed', 'reason' => 'cancelled'])
            ->and(end($rig->sent))->toBe(['type' => 'cli_auth_cancel', 'provider' => 'claude', 'attempt' => $attempt]);
    });

    it('sends nothing to a bridge without cli_auth, and refuses another CLI', function () {
        $rig = cliAuthRig();

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'], 'key-off'))->toMatchArray(['status' => 409, 'body' => ['ok' => false, 'code' => 'cli_auth_unsupported', 'error' => 'This bridge does not announce cli_auth; it needs updating.']])
            ->and(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'codex'])['body']['code'])->toBe('not_supported')
            ->and(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'], 'key-gone')['body']['code'])->toBe('not_connected')
            ->and($rig->sent)->toBe([]);
    });

    it('refuses a code for another attempt, a multi-line code, and a code before the link', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => CLI_AUTH_CODE])['body']['code'])->toBe('expired');
        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);
        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => 'cla-other', 'code' => CLI_AUTH_CODE])['body']['code'])->toBe('expired')
            ->and(cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => "a\nb"])['body']['code'])->toBe('wrong_code')
            ->and($rig->sent)->toHaveCount(1);
    });

    it('ignores frames for another attempt, and refuses a link that is not https', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        ($rig->from)('conn-on', ['type' => 'cli_auth_result', 'attempt' => 'cla-other', 'ok' => true]);
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body']['state'])->toBe('waiting_link');

        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => 'javascript:alert(1)']);
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'failed', 'reason' => 'failed']);
    });

    it('fails an attempt whose link never came, and one whose machine went away', function () {
        $rig = cliAuthRig();
        cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude']);
        $rig->now += CliAuthAttempts::LINK_TIMEOUT + 1;
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'failed', 'reason' => 'failed']);

        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);
        $rig->manager->removeConnection('key-on');
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'failed', 'reason' => 'offline', 'authorization_url' => null]);
    });

    it('answers state none when nothing ran', function () {
        expect(cliAuthCall(cliAuthRig(), 'GET', '/api/cli-auth/state')['body'])->toBe(['ok' => true, 'state' => 'none']);
    });
});

describe('AiBridge::cliAuth()', function () {
    beforeEach(function () {
        $this->connection = Connection::create(['type' => Connection::TYPE_BRIDGE, 'connection_key' => 'key-on', 'name' => 'laptop']);
    });

    it('is supported only while the bridge is connected and announced cli_auth', function (array $status, bool $supported) {
        Http::fake(['*/api/status' => Http::response($status)]);

        expect(AiBridge::cliAuth()->supported($this->connection))->toBe($supported);
    })->with([
        'connected, announced' => [['connected' => true, 'providers' => [], 'bridge' => ['capabilities' => ['cli_auth']]], true],
        'connected, older bridge' => [['connected' => true, 'providers' => [], 'bridge' => ['capabilities' => []]], false],
        'off' => [['connected' => false], false],
    ]);

    it('relays as the connection, fires MachineCliAuthAttempted and logs a line, never the code', function () {
        Http::fake([
            '*/api/cli-auth/start' => Http::response(['ok' => true, 'attempt' => 'cla-1', 'state' => 'waiting_link']),
            '*/api/cli-auth/code' => Http::response(['ok' => false, 'code' => 'expired', 'error' => 'Not waiting for '.CLI_AUTH_CODE], 409),
            '*/api/cli-auth/state' => Http::response(['ok' => true, 'state' => 'waiting_code', 'authorization_url' => CLI_AUTH_LINK]),
            '*/api/cli-auth/cancel' => Http::response(['ok' => true, 'state' => 'failed', 'reason' => 'cancelled']),
        ]);
        $events = [];
        Event::listen(MachineCliAuthAttempted::class, function (MachineCliAuthAttempted $e) use (&$events) {
            $events[] = [$e->operation, $e->provider, $e->attempt, $e->outcome, $e->connectionId];
        });
        $logs = [];
        Log::listen(function (MessageLogged $e) use (&$logs) {
            $logs[] = $e->message.' '.json_encode($e->context);
        });

        expect(AiBridge::cliAuth()->start($this->connection)['attempt'])->toBe('cla-1')
            ->and(AiBridge::cliAuth()->state($this->connection)['authorization_url'])->toBe(CLI_AUTH_LINK)
            ->and(AiBridge::cliAuth()->code($this->connection, 'cla-1', CLI_AUTH_CODE)['error'])->toBe('Not waiting for [code]')
            ->and(AiBridge::cliAuth()->cancel($this->connection, 'cla-1')['reason'])->toBe('cancelled');

        $id = (int) $this->connection->id;
        expect($events)->toBe([
            ['start', 'claude', 'cla-1', 'ok', $id],
            ['code', 'claude', 'cla-1', 'expired', $id],
            ['cancel', 'claude', 'cla-1', 'ok', $id],
        ])->and(implode("\n", $logs))->not->toContain('made-up-code')->not->toContain('s3cr3t-state');

        Http::assertSent(fn (HttpRequest $r) => str_ends_with($r->url(), '/api/cli-auth/code')
            && $r->data() === ['attempt' => 'cla-1', 'code' => CLI_AUTH_CODE]
            && app(TokenManager::class)->validate(substr($r->header('Authorization')[0], 7), TokenManager::INTERNAL_RELAY_SCOPE)->sub === 'key-on');
        Http::assertSent(fn (HttpRequest $r) => str_ends_with($r->url(), '/api/cli-auth/state') && $r->method() === 'GET');
    });

    it('names the attempt of a start and a sign-out that could not be sent, in the answer and in the event', function () {
        Http::fake([
            '*/api/cli-auth/start' => Http::response(['ok' => false, 'code' => 'send_failed', 'error' => 'Could not write.', 'attempt' => 'cla-1'], 502),
            '*/api/cli-auth/sign-out' => Http::response(['ok' => false, 'code' => 'send_failed', 'error' => 'Could not write.', 'attempt' => 'cla-2'], 502),
        ]);
        $events = [];
        Event::listen(MachineCliAuthAttempted::class, function (MachineCliAuthAttempted $e) use (&$events) {
            $events[] = [$e->operation, $e->attempt, $e->outcome];
        });

        expect(AiBridge::cliAuth()->start($this->connection))->toBe(['ok' => false, 'code' => 'send_failed', 'error' => 'Could not write.', 'attempt' => 'cla-1'])
            ->and(AiBridge::cliAuth()->signOut($this->connection)['attempt'])->toBe('cla-2')
            ->and($events)->toBe([['start', 'cla-1', 'send_failed'], ['sign_out', 'cla-2', 'send_failed']]);
    });

    it('answers unreachable when the serve process cannot be reached', function () {
        Http::fake(['*/api/cli-auth/start' => fn () => throw new \Illuminate\Http\Client\ConnectionException('down')]);

        expect(AiBridge::cliAuth()->start($this->connection))->toMatchArray(['ok' => false, 'code' => 'unreachable']);
    });
});

describe('the sign-in for a year and signing out (revision 2)', function () {
    it('turns revision 2 into the cli_auth_token capability, revision 1 not', function () {
        expect(MessageHandler::bridgeInfoFromHello(['cli_auth' => ['revision' => 2]])['capabilities'])->toContain('cli_auth')->toContain('cli_auth_token')
            ->and(MessageHandler::bridgeInfoFromHello(['cli_auth' => ['revision' => 1]])['capabilities'])->not->toContain('cli_auth_token');
    });

    it('starts a sign-in for a year with method token on a revision 2 bridge', function () {
        $rig = cliAuthRig();

        $start = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude', 'method' => 'token'], 'key-year');
        expect($start['status'])->toBe(200)->and($start['body']['method'])->toBe('token')->and($start['body']['operation'])->toBe('sign_in')
            ->and($rig->sent)->toBe([['type' => 'cli_auth_start', 'provider' => 'claude', 'attempt' => $start['body']['attempt'], 'method' => 'token']]);
    });

    it('refuses the sign-in for a year on a revision 1 bridge, which would run the normal one', function () {
        $rig = cliAuthRig();

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude', 'method' => 'token'], 'key-on'))
            ->toMatchArray(['status' => 409, 'body' => ['ok' => false, 'code' => 'update_needed', 'error' => 'This bridge cannot sign in for a year; it needs updating.']])
            ->and($rig->sent)->toBe([]);
    });

    it('refuses a method it does not know', function () {
        $rig = cliAuthRig();

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude', 'method' => 'password'], 'key-year')['body']['code'])->toBe('not_supported')
            ->and($rig->sent)->toBe([]);
    });

    it('signs out: sends cli_auth_sign_out, waits, and reports done from the result', function () {
        $rig = cliAuthRig();

        $out = cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year');
        $attempt = $out['body']['attempt'];
        expect($out['status'])->toBe(200)->and($out['body']['state'])->toBe('checking')->and($out['body']['operation'])->toBe('sign_out')
            ->and($rig->sent)->toBe([['type' => 'cli_auth_sign_out', 'provider' => 'claude', 'attempt' => $attempt]]);

        ($rig->from)('conn-year', ['type' => 'cli_auth_result', 'provider' => 'claude', 'attempt' => $attempt, 'ok' => true]);
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state', [], 'key-year')['body'])->toMatchArray(['state' => 'done', 'operation' => 'sign_out']);
    });

    it('refuses a sign-out on a revision 1 bridge, while a code is checked and while signing out', function () {
        $rig = cliAuthRig();

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-on')['body']['code'])->toBe('update_needed');

        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude', 'method' => 'token'], 'key-year')['body']['attempt'];
        ($rig->from)('conn-year', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);
        cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => CLI_AUTH_CODE], 'key-year');
        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year'))->status->toBe(409)->body->code->toBe('already_running')
            ->and(cliAuthCall($rig, 'GET', '/api/cli-auth/state', [], 'key-year')['body'])->toMatchArray(['attempt' => $attempt, 'state' => 'checking']);

        ($rig->from)('conn-year', ['type' => 'cli_auth_result', 'attempt' => $attempt, 'ok' => true]);
        cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year');
        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year')['body']['code'])->toBe('already_running');
    });

    it('signs out over a sign-in that still waits, which ends cancelled', function (bool $withLink) {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('key-year');
        $signIn = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude', 'method' => 'token'], 'key-year')['body']['attempt'];
        if ($withLink) {
            ($rig->from)('conn-year', ['type' => 'cli_auth_required', 'attempt' => $signIn, 'authorization_url' => CLI_AUTH_LINK]);
        }

        $out = cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year');
        expect($out['status'])->toBe(200)->and($out['body'])->toMatchArray(['state' => 'checking', 'operation' => 'sign_out'])
            ->and($out['body']['attempt'])->not->toBe($signIn)
            ->and(end($rig->sent))->toBe(['type' => 'cli_auth_sign_out', 'provider' => 'claude', 'attempt' => $out['body']['attempt']])
            ->and($seen->events)->toBe([[$seen->id, 'claude', $signIn, 'sign_in', 'token', 'failed', 'cancelled']]);

        ($rig->from)('conn-year', ['type' => 'cli_auth_result', 'attempt' => $signIn, 'ok' => false, 'reason' => 'cancelled']);
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state', [], 'key-year')['body'])->toMatchArray(['state' => 'checking', 'operation' => 'sign_out'])
            ->and($seen->events)->toHaveCount(1);
    })->with(['before the link' => [false], 'with the link out' => [true]]);

    it('leaves a waiting sign-in as it is when the machine is on a short drop and the sign-out cannot go out', function () {
        $rig = cliAuthRig();
        $rig->manager->addConnection('key-drop', 'conn-drop', 'socket-drop');
        $rig->handler->handleMessage('conn-drop', null, json_encode(['type' => 'hello', 'version' => '0.1', 'providers' => [], 'cli_auth' => ['revision' => 2], 'capabilities' => ['reliable_delivery' => true]]));
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'], 'key-drop')['body']['attempt'];
        $rig->manager->removeConnection('key-drop', 'websocket_closed');

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-drop'))->status->toBe(502)->body->code->toBe('send_failed')
            ->and(cliAuthCall($rig, 'GET', '/api/cli-auth/state', [], 'key-drop')['body'])->toMatchArray(['attempt' => $attempt, 'state' => 'waiting_link']);
    });

    it('answers a start and a sign-out it could not send with their attempt, the one of MachineCliAuthFinished', function (string $path, string $operation) {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('key-year');
        $rig->canSend = false;

        $out = cliAuthCall($rig, 'POST', $path, ['provider' => 'claude'], 'key-year');
        expect($out)->status->toBe(502)->body->code->toBe('send_failed')
            ->and($out['body']['attempt'] ?? null)->toBeString()
            ->and($seen->events)->toHaveCount(1)
            ->and($seen->events[0][2])->toBe($out['body']['attempt'])
            ->and($seen->events[0][3])->toBe($operation);
    })->with([['/api/cli-auth/start', 'sign_in'], ['/api/cli-auth/sign-out', 'sign_out']]);

    it('gives a sign-out no method', function () {
        $rig = cliAuthRig();

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year')['body'])->toMatchArray(['method' => null, 'operation' => 'sign_out'])
            ->and(cliAuthCall($rig, 'GET', '/api/cli-auth/state', [], 'key-year')['body']['method'])->toBeNull();
    });

    it('offers the year only where the machine can run it, and the sign-out from revision 2', function (array $cliAuth, bool $token, bool $signOut) {
        $capabilities = MessageHandler::bridgeInfoFromHello(['cli_auth' => $cliAuth])['capabilities'];

        expect(in_array('cli_auth', $capabilities, true))->toBeTrue()
            ->and(in_array('cli_auth_token', $capabilities, true))->toBe($token)
            ->and(in_array('cli_auth_sign_out', $capabilities, true))->toBe($signOut);
    })->with([
        'revision 1' => [['revision' => 1], false, false],
        'revision 1 that lists token' => [['revision' => 1, 'methods' => ['login', 'token']], false, false],
        'revision 2 without methods' => [['revision' => 2], true, true],
        'revision 2 with both' => [['revision' => 2, 'methods' => ['login', 'token']], true, true],
        'revision 2, login only' => [['revision' => 2, 'methods' => ['login']], false, true],
        'revision 2, methods not a list' => [['revision' => 2, 'methods' => 'token'], false, true],
    ]);

    it('sends nothing for a year to a machine that cannot run it, and still signs it out', function () {
        $rig = cliAuthRig();

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude', 'method' => 'token'], 'key-login'))->status->toBe(409)->body->code->toBe('not_supported')
            ->and($rig->sent)->toBe([])
            ->and(cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-login')['status'])->toBe(200);
    });
});

describe('an attempt that ends late or oddly', function () {
    it('gives the bridge its time to answer a code that came in the last minute, and then fails', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);
        $rig->now += CliAuthAttempts::ATTEMPT_TIMEOUT - 5;
        cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => CLI_AUTH_CODE]);

        $rig->now += 100;
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body']['state'])->toBe('checking');
        $rig->now += CliAuthAttempts::CHECK_TIMEOUT;
        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'failed', 'reason' => 'failed']);
    });

    it('does not call a sign-out cancelled: the machine finishes it', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year')['body']['attempt'];

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/cancel', ['attempt' => $attempt], 'key-year')['body'])->toMatchArray(['state' => 'checking', 'operation' => 'sign_out'])
            ->and($rig->sent)->toHaveCount(1);
    });

    it('passes on why the machine could not finish', function (string $reason) {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        ($rig->from)('conn-on', ['type' => 'cli_auth_result', 'attempt' => $attempt, 'ok' => false, 'reason' => $reason]);

        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'failed', 'reason' => $reason]);
    })->with(['environment_key', 'save_failed']);

    it('does not say cancelled when the cancel could not be sent, and can cancel again', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];

        $rig->canSend = false;
        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/cancel', ['attempt' => $attempt]))->status->toBe(502)->body->code->toBe('send_failed')
            ->and(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['attempt' => $attempt, 'state' => 'waiting_link']);

        $rig->canSend = true;
        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/cancel', ['attempt' => $attempt])['body'])->toMatchArray(['state' => 'failed', 'reason' => 'cancelled']);
    });

    it('sends no cancel to a bridge that came back without cli_auth', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        $rig->manager->addConnection('key-on', 'conn-older', 'socket-older');
        ($rig->from)('conn-older', ['type' => 'hello', 'version' => '0.1', 'providers' => []]);
        $rig->sent = [];

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/cancel', ['attempt' => $attempt])['body']['code'])->toBe('send_failed')
            ->and($rig->sent)->toBe([]);
    });

    it('starts nothing on a bridge that announced no usable revision', function () {
        $rig = cliAuthRig();

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'], 'key-zero')['body']['code'])->toBe('cli_auth_unsupported')
            ->and($rig->sent)->toBe([]);
    });

    it('holds the time limits against a frame that comes in before anybody looked', function () {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        $rig->now += CliAuthAttempts::LINK_TIMEOUT + 1;
        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);

        expect(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body'])->toMatchArray(['state' => 'failed', 'reason' => 'failed']);
    });

    it('never sends a code with a control character, which a terminal would act on', function (string $code) {
        $rig = cliAuthRig();
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/code', ['attempt' => $attempt, 'code' => $code])['body']['code'])->toBe('wrong_code')
            ->and($rig->sent)->toHaveCount(1);
    })->with(["abc\x03def", "\x1b[2Jabc"]);
});

describe('MachineCliAuthFinished', function () {
    it('fires once with the machine\'s result, also when nobody reads the state', function (array $result, string $outcome, ?string $reason) {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('key-year');
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude', 'method' => 'token'], 'key-year')['body']['attempt'];
        ($rig->from)('conn-year', ['type' => 'cli_auth_result', 'attempt' => $attempt] + $result);
        ($rig->from)('conn-year', ['type' => 'cli_auth_result', 'attempt' => $attempt] + $result);
        cliAuthCall($rig, 'GET', '/api/cli-auth/state', [], 'key-year');
        $rig->server->tickCliAuth();

        expect($seen->events)->toBe([[$seen->id, 'claude', $attempt, 'sign_in', 'token', $outcome, $reason]]);
    })->with([
        'done' => [['ok' => true], 'done', null],
        'save_failed' => [['ok' => false, 'reason' => 'save_failed'], 'failed', 'save_failed'],
        'a reason it does not know' => [['ok' => false, 'reason' => 'brand_new'], 'failed', 'failed'],
    ]);

    it('names a sign-out as such, without a method', function () {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('key-year');
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/sign-out', ['provider' => 'claude'], 'key-year')['body']['attempt'];
        ($rig->from)('conn-year', ['type' => 'cli_auth_result', 'attempt' => $attempt, 'ok' => true]);

        expect($seen->events)->toBe([[$seen->id, 'claude', $attempt, 'sign_out', null, 'done', null]]);
    });

    it('fires for a cancel', function () {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('key-on');
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        cliAuthCall($rig, 'POST', '/api/cli-auth/cancel', ['attempt' => $attempt]);
        cliAuthCall($rig, 'POST', '/api/cli-auth/cancel', ['attempt' => $attempt]);

        expect($seen->events)->toBe([[$seen->id, 'claude', $attempt, 'sign_in', 'login', 'failed', 'cancelled']]);
    });

    it('fires from the timer when a time limit passes', function (bool $withLink, int $seconds, string $reason) {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('key-on');
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['body']['attempt'];
        if ($withLink) {
            ($rig->from)('conn-on', ['type' => 'cli_auth_required', 'attempt' => $attempt, 'authorization_url' => CLI_AUTH_LINK]);
        }
        $rig->now += $seconds;
        $rig->server->tickCliAuth();
        expect($seen->events)->toBe([]);

        $rig->now++;
        $rig->server->tickCliAuth();
        $rig->server->tickCliAuth();
        expect($seen->events)->toBe([[$seen->id, 'claude', $attempt, 'sign_in', 'login', 'failed', $reason]]);
    })->with([
        'no link' => [false, CliAuthAttempts::LINK_TIMEOUT, 'failed'],
        'no code' => [true, CliAuthAttempts::ATTEMPT_TIMEOUT + 15, 'expired'],
    ]);

    it('fires from the timer when the machine is gone, also when its key is a number', function () {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('4711');
        $rig->manager->addConnection('4711', 'conn-number', 'socket-number');
        ($rig->from)('conn-number', ['type' => 'hello', 'version' => '0.1', 'providers' => [], 'cli_auth' => ['revision' => 1]]);
        $attempt = cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'], '4711')['body']['attempt'];
        Connection::query()->delete();
        $rig->manager->removeConnection('4711');
        $rig->server->tickCliAuth();

        expect($seen->events)->toBe([[$seen->id, 'claude', $attempt, 'sign_in', 'login', 'failed', 'offline']]);
    });

    it('fires for a start that could not be sent', function () {
        $rig = cliAuthRig();
        $seen = cliAuthFinished('key-on');
        $rig->canSend = false;

        expect(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['status'])->toBe(502)
            ->and($seen->events)->toHaveCount(1)->and($seen->events[0][6])->toBe('offline');
    });

    it('keeps serving when a listener and the log handler throw', function () {
        $rig = cliAuthRig();
        $calls = 0;
        Connection::create(['type' => Connection::TYPE_BRIDGE, 'connection_key' => 'key-on', 'name' => 'laptop']);
        Connection::create(['type' => Connection::TYPE_BRIDGE, 'connection_key' => 'key-year', 'name' => 'desktop']);
        Event::listen(MachineCliAuthFinished::class, function () use (&$calls) {
            $calls++;
            throw new RuntimeException('listener broke');
        });
        Log::listen(fn () => throw new RuntimeException('log broke'));
        cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude']);
        cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'], 'key-year');
        $rig->now += CliAuthAttempts::LINK_TIMEOUT + 1;
        $rig->server->tickCliAuth();
        $rig->server->tickCliAuth();

        expect($calls)->toBe(2)
            ->and(cliAuthCall($rig, 'GET', '/api/cli-auth/state')['body']['state'])->toBe('failed')
            ->and(cliAuthCall($rig, 'POST', '/api/cli-auth/start', ['provider' => 'claude'])['status'])->toBe(200);
    });
});

describe('AiBridge::cliAuth(), revision 2', function () {
    beforeEach(function () {
        $this->connection = Connection::create(['type' => Connection::TYPE_BRIDGE, 'connection_key' => 'key-on', 'name' => 'laptop']);
    });

    it('supports a method only when the bridge announced it', function (array $capabilities, string $method, bool $supported) {
        Http::fake(['*/api/status' => Http::response(['connected' => true, 'providers' => [], 'bridge' => ['capabilities' => $capabilities]])]);

        expect(AiBridge::cliAuth()->supportsMethod($this->connection, $method))->toBe($supported);
    })->with([
        'login on revision 1' => [['cli_auth'], 'login', true],
        'token on revision 1' => [['cli_auth'], 'token', false],
        'token on revision 2' => [['cli_auth', 'cli_auth_token'], 'token', true],
    ]);

    it('supports a sign-out only when a connected bridge announced it', function (array $status, bool $supported) {
        Http::fake(['*/api/status' => Http::response($status)]);

        expect(AiBridge::cliAuth()->supportsSignOut($this->connection))->toBe($supported);
    })->with([
        'announced' => [['connected' => true, 'providers' => [], 'bridge' => ['capabilities' => ['cli_auth', 'cli_auth_sign_out']]], true],
        'revision 1' => [['connected' => true, 'providers' => [], 'bridge' => ['capabilities' => ['cli_auth']]], false],
        'off' => [['connected' => false], false],
    ]);

    it('relays the method and the sign-out, with the method in the event and the log line', function () {
        Http::fake([
            '*/api/cli-auth/start' => Http::response(['ok' => true, 'attempt' => 'cla-1', 'state' => 'waiting_link', 'method' => 'token']),
            '*/api/cli-auth/sign-out' => Http::response(['ok' => true, 'attempt' => 'cla-2', 'state' => 'checking', 'operation' => 'sign_out']),
        ]);
        $events = [];
        Event::listen(MachineCliAuthAttempted::class, function (MachineCliAuthAttempted $e) use (&$events) {
            $events[] = [$e->operation, $e->method, $e->outcome];
        });
        $logs = [];
        Log::listen(function (MessageLogged $e) use (&$logs) {
            $logs[] = $e->context['method'] ?? null;
        });

        AiBridge::cliAuth()->start($this->connection, 'claude', 'token');
        AiBridge::cliAuth()->signOut($this->connection);

        expect($events)->toBe([['start', 'token', 'ok'], ['sign_out', null, 'ok']])
            ->and($logs)->toContain('token');
        Http::assertSent(fn (HttpRequest $r) => str_ends_with($r->url(), '/api/cli-auth/start') && $r->data() === ['provider' => 'claude', 'method' => 'token']);
        Http::assertSent(fn (HttpRequest $r) => str_ends_with($r->url(), '/api/cli-auth/sign-out') && $r->data() === ['provider' => 'claude']);
    });
});

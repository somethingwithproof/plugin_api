<?php
/*
 * SPDX-FileCopyrightText: 2026 Thomas Vincent <thomasvincent@gmail.com>
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * This file is part of plugin_api, a plugin for Cacti.
 * https://github.com/somethingwithproof/plugin_api
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the Free
 * Software Foundation; either version 2 of the License, or (at your option)
 * any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
 * more details.
 */

declare(strict_types=1);

namespace Somethingwithproof\Api\Tests\Security;

use PHPUnit\Framework\TestCase;
use Somethingwithproof\Api\Aip\ErrorStatus;
use Somethingwithproof\Api\Auth\TokenService;
use Somethingwithproof\Api\Extension\ResourceRegistry;
use Somethingwithproof\Api\Http\Request;
use Somethingwithproof\Api\Http\Router;
use Somethingwithproof\Api\Repository\InMemoryApiRepository;
use Somethingwithproof\Api\Settings;

/**
 * Adversarial security test suite covering SQL injection in AIP-160/132,
 * mass assignment bypassing update_mask, optimistic concurrency conflicts,
 * idempotency tampering, privilege escalation, IDOR across Cacti realms and
 * object ACLs, session CSRF enforcement, oversized payloads, and rate limits.
 */
final class AdversarialSecurityTest extends TestCase {
	/**
	 * Verify SQL injection attempts in AIP-160 filter and AIP-132 order_by fail closed.
	 *
	 * @return void
	 */
	public function testSqlInjectionInFilterAndOrderByBlocked(): void {
		$repo   = InMemoryApiRepository::withDefaultFixtures();
		$admin  = (new TokenService($repo))->create(1, 'sec', ['read', 'write', 'admin'], null, [], 1700000000);
		$auth   = ['Authorization' => 'Bearer ' . $admin['token']];
		$router = new Router($repo, new Settings(), new ResourceRegistry(), 'secret-key-0123456789abcdef01234567');

		$payloads = [
			'hostname = "10.0.0.1"; DROP TABLE host; --',
			'snmp_community = "public"',
			'snmp_password : "secret"',
			'1 = 1 OR description = "x"',
			str_repeat('(', 25) . 'id = 1' . str_repeat(')', 25),
		];

		foreach ($payloads as $filter) {
			$resp = $router->handle(new Request('GET', '/v1/devices', ['filter' => $filter], $auth), 1700000010);
			$this->assertSame(400, $resp->statusCode, 'Filter payload must fail closed: ' . $filter);
			$this->assertSame(ErrorStatus::INVALID_ARGUMENT, $resp->body['error']['status'] ?? null);
		}

		$orderResp = $router->handle(new Request('GET', '/v1/devices', ['order_by' => 'id; DROP TABLE host'], $auth), 1700000011);
		$this->assertSame(400, $orderResp->statusCode);
	}

	/**
	 * Verify mass-assignment fields outside update_mask are ignored and immutable fields are rejected.
	 *
	 * @return void
	 */
	public function testMassAssignmentBypassingUpdateMaskBlocked(): void {
		$repo   = InMemoryApiRepository::withDefaultFixtures();
		$admin  = (new TokenService($repo))->create(1, 'sec', ['read', 'write', 'admin'], null, [], 1700000000);
		$auth   = ['Authorization' => 'Bearer ' . $admin['token'], 'Content-Type' => 'application/json'];
		$router = new Router($repo, new Settings(), new ResourceRegistry(), 'secret-key-0123456789abcdef01234567');

		// Immutable field in update_mask fails with 400 INVALID_ARGUMENT + BadRequest fieldViolations.
		$immResp = $router->handle(new Request(
			'PATCH',
			'/v1/devices/1',
			['update_mask' => 'id,status'],
			$auth,
			json_encode(['id' => 999, 'status' => 99], JSON_THROW_ON_ERROR)
		), 1700000010);
		$this->assertSame(400, $immResp->statusCode);
		$this->assertSame(ErrorStatus::INVALID_ARGUMENT, $immResp->body['error']['status'] ?? null);

		// Extra fields not listed in update_mask must be silently dropped (not mutated).
		$patchResp = $router->handle(new Request(
			'PATCH',
			'/v1/devices/1',
			['update_mask' => 'location'],
			$auth,
			json_encode(['location' => 'Rack B2', 'hostname' => 'evil.attacker.net', 'poller_id' => 99], JSON_THROW_ON_ERROR)
		), 1700000011);
		$this->assertSame(200, $patchResp->statusCode);
		$this->assertSame('Rack B2', $patchResp->body['location']);
		$this->assertSame('10.0.0.1', $patchResp->body['hostname']);
		$this->assertSame(1, $patchResp->body['poller_id']);
	}

	/**
	 * Verify stale ETag returns 409 ABORTED and prevents lost updates on PATCH and DELETE.
	 *
	 * @return void
	 */
	public function testStaleEtagReturns409Aborted(): void {
		$repo   = InMemoryApiRepository::withDefaultFixtures();
		$admin  = (new TokenService($repo))->create(1, 'sec', ['read', 'write', 'admin'], null, [], 1700000000);
		$auth   = ['Authorization' => 'Bearer ' . $admin['token'], 'Content-Type' => 'application/json'];
		$router = new Router($repo, new Settings(), new ResourceRegistry(), 'secret-key-0123456789abcdef01234567');

		$patch = $router->handle(new Request(
			'PATCH',
			'/v1/devices/1',
			['update_mask' => 'location'],
			$auth + ['If-Match' => '"stale000000000000"'],
			json_encode(['location' => 'Rack Z'], JSON_THROW_ON_ERROR)
		), 1700000010);
		$this->assertSame(409, $patch->statusCode);
		$this->assertSame(ErrorStatus::ABORTED, $patch->body['error']['status'] ?? null);

		$del = $router->handle(new Request('DELETE', '/v1/devices/1', [], $auth + ['If-Match' => '"stale000000000000"']), 1700000011);
		$this->assertSame(409, $del->statusCode);
		$this->assertNotNull($repo->getDevice(1));
	}

	/**
	 * Verify RBAC realm enforcement, Cacti per-object ACL isolation, and token scope escalation prevention.
	 *
	 * @return void
	 */
	public function testRbacObjectAclIdorAndPrivilegeEscalationBlocked(): void {
		$repo                   = InMemoryApiRepository::withDefaultFixtures();
		$repo->deniedDevices[2] = [1];
		$repo->deniedGraphs[2]  = [10];
		$repo->deniedTrees[2]   = [1];

		$tokens = new TokenService($repo);
		$admin  = $tokens->create(1, 'admin-secret', ['read', 'write', 'admin'], null, [], 1700000000);
		$viewer = $tokens->create(2, 'viewer-read', ['read'], null, [], 1700000000);
		$vWrite = $tokens->create(2, 'viewer-write', ['read', 'write'], null, [], 1700000000);
		$router = new Router($repo, new Settings(), new ResourceRegistry(), 'secret-key-0123456789abcdef01234567');

		// User 2 lacks sites.php realm -> 403 PERMISSION_DENIED.
		$sitesResp = $router->handle(new Request('GET', '/v1/sites', [], ['Authorization' => 'Bearer ' . $viewer['token']]), 1700000010);
		$this->assertSame(403, $sitesResp->statusCode);

		// User 2 has host.php realm, but object ACL denies device 1 -> hidden in list, 403 on direct get.
		$devList = $router->handle(new Request('GET', '/v1/devices', [], ['Authorization' => 'Bearer ' . $viewer['token']]), 1700000011);
		$this->assertSame(200, $devList->statusCode);
		$this->assertSame(0, $devList->body['totalSize']);

		$devGet = $router->handle(new Request('GET', '/v1/devices/1', [], ['Authorization' => 'Bearer ' . $viewer['token']]), 1700000012);
		$this->assertSame(403, $devGet->statusCode);

		// User 2 cannot access denied graph or tree directly.
		$this->assertSame(403, $router->handle(new Request('GET', '/v1/graphs/10', [], ['Authorization' => 'Bearer ' . $viewer['token']]), 1700000013)->statusCode);
		$this->assertSame(403, $router->handle(new Request('GET', '/v1/trees/1', [], ['Authorization' => 'Bearer ' . $viewer['token']]), 1700000014)->statusCode);

		// User 2 with data_sources.php realm cannot read data sources belonging to a denied device (IDOR blocked).
		$repo->userRealms[2][] = 'data_sources.php';
		$dsList                = $router->handle(new Request('GET', '/v1/dataSources', [], ['Authorization' => 'Bearer ' . $viewer['token']]), 1700000014);
		$this->assertSame(200, $dsList->statusCode);
		$this->assertSame(0, $dsList->body['totalSize']);
		$this->assertSame(403, $router->handle(new Request('GET', '/v1/dataSources/20', [], ['Authorization' => 'Bearer ' . $viewer['token']]), 1700000014)->statusCode);

		// User 2 cannot view or revoke User 1's token (IDOR blocked).
		$adminTokenId = (string) $admin['resource']['id'];
		$this->assertSame(403, $router->handle(new Request('GET', '/v1/tokens/' . $adminTokenId, [], ['Authorization' => 'Bearer ' . $vWrite['token']]), 1700000015)->statusCode);
		$this->assertSame(403, $router->handle(new Request('POST', '/v1/tokens/' . $adminTokenId . ':revoke', [], ['Authorization' => 'Bearer ' . $vWrite['token']]), 1700000016)->statusCode);

		// User 2 with write scope cannot mint an admin-scoped token (privilege escalation blocked).
		$esc = $router->handle(new Request(
			'POST',
			'/v1/tokens',
			[],
			['Authorization' => 'Bearer ' . $vWrite['token'], 'Content-Type' => 'application/json'],
			json_encode(['display_name' => 'Escalate', 'scopes' => ['admin']], JSON_THROW_ON_ERROR)
		), 1700000017);
		$this->assertSame(403, $esc->statusCode);

		// Read-only token cannot perform write mutations.
		$roWrite = $router->handle(new Request(
			'POST',
			'/v1/devices',
			[],
			['Authorization' => 'Bearer ' . $viewer['token'], 'Content-Type' => 'application/json'],
			json_encode(['description' => 'Unauthorized', 'hostname' => '10.9.9.9'], JSON_THROW_ON_ERROR)
		), 1700000018);
		$this->assertSame(403, $roWrite->statusCode);
	}

	/**
	 * Verify CSRF protection on session-authenticated writes, oversized body rejection,
	 * strict Content-Type enforcement, and IP brute-force rate limiting.
	 *
	 * @return void
	 */
	public function testSessionCsrfBodyLimitsContentTypeAndBruteForceRateLimit(): void {
		$repo     = InMemoryApiRepository::withDefaultFixtures();
		$settings = new Settings(rateLimitPerMin: 2, maxBodyBytes: 128);
		$router   = new Router(
			$repo,
			$settings,
			new ResourceRegistry(),
			'secret-key-0123456789abcdef01234567',
			'0.1.0',
			static fn (string $token): bool => hash_equals('valid-csrf-token', $token)
		);

		// Session-authenticated write without CSRF token fails with 403.
		$noCsrf = $router->handle(new Request(
			method: 'POST',
			path: '/v1/sites',
			headers: ['Content-Type' => 'application/json'],
			rawBody: json_encode(['display_name' => 'CSRF Site'], JSON_THROW_ON_ERROR),
			sessionUserId: 1
		), 1700000010);
		$this->assertSame(403, $noCsrf->statusCode);

		// Session-authenticated write with wrong Content-Type fails with 400.
		$badCt = $router->handle(new Request(
			method: 'POST',
			path: '/v1/sites',
			headers: ['Content-Type' => 'text/plain', 'X-CSRF-Token' => 'valid-csrf-token'],
			rawBody: '{"display_name":"Text"}',
			sessionUserId: 1
		), 1700000011);
		$this->assertSame(400, $badCt->statusCode);

		// Oversized body (> 128 bytes) fails with 400.
		$tooBig = $router->handle(new Request(
			method: 'POST',
			path: '/v1/sites',
			headers: ['Content-Type' => 'application/json', 'X-CSRF-Token' => 'valid-csrf-token'],
			rawBody: json_encode(['display_name' => str_repeat('A', 200)], JSON_THROW_ON_ERROR),
			sessionUserId: 1
		), 1700000012);
		$this->assertSame(400, $tooBig->statusCode);

		// Repeated invalid bearer tokens from the same IP trigger 429 RESOURCE_EXHAUSTED.
		$badTok = 'cacti_pat_deadbeef_' . str_repeat('0', 48);
		$this->assertSame(401, $router->handle(new Request('GET', '/v1/sites', [], ['Authorization' => 'Bearer ' . $badTok], '', '203.0.113.10'), 1700000020)->statusCode);
		$this->assertSame(401, $router->handle(new Request('GET', '/v1/sites', [], ['Authorization' => 'Bearer ' . $badTok], '', '203.0.113.10'), 1700000021)->statusCode);
		$rlResp = $router->handle(new Request('GET', '/v1/sites', [], ['Authorization' => 'Bearer ' . $badTok], '', '203.0.113.10'), 1700000022);
		$this->assertSame(429, $rlResp->statusCode);
		$this->assertArrayHasKey('Retry-After', $rlResp->resolvedHeaders());
	}

	/**
	 * Verify keyed token creation never persists plaintext secrets in idempotency storage,
	 * idempotency replay re-checks caller authorization, and query-param changes conflict.
	 *
	 * @return void
	 */
	public function testIdempotencySecretRedactionReplayAuthAndQueryBinding(): void {
		$repo      = InMemoryApiRepository::withDefaultFixtures();
		$tokens    = new TokenService($repo);
		$writeTok  = $tokens->create(1, 'writer', ['read', 'write', 'admin'], null, [], 1700000000);
		$readTok   = $tokens->create(1, 'reader', ['read'], null, [], 1700000000);
		$router    = new Router($repo, new Settings(), new ResourceRegistry(), 'secret-key-0123456789abcdef01234567');
		$writeAuth = ['Authorization' => 'Bearer ' . $writeTok['token'], 'Content-Type' => 'application/json'];
		$readAuth  = ['Authorization' => 'Bearer ' . $readTok['token'], 'Content-Type' => 'application/json'];

		// Keyed POST /v1/tokens returns plainTextToken once, never stores it in idempotency table.
		$tokReqId   = '880e8400-e29b-41d4-a716-446655440001';
		$tokPayload = json_encode(['display_name' => 'IdemToken', 'scopes' => ['read']], JSON_THROW_ON_ERROR);
		$t1         = $router->handle(new Request('POST', '/v1/tokens', ['request_id' => $tokReqId], $writeAuth, $tokPayload), 1700000010);
		$this->assertSame(201, $t1->statusCode);
		$plain = (string) ($t1->body['plainTextToken'] ?? '');
		$this->assertStringStartsWith('cacti_pat_', $plain);

		$cachedRec = $repo->getIdempotencyRecord('1:' . $tokReqId, 1700000011);
		$this->assertNotNull($cachedRec);
		$this->assertStringNotContainsString($plain, $cachedRec['response_json']);
		$this->assertStringNotContainsString('plainTextToken', $cachedRec['response_json']);

		// Replay returns 201 without creating a duplicate token and without exposing plaintext secret.
		$tokenCountBefore = count($repo->tokens);
		$t2               = $router->handle(new Request('POST', '/v1/tokens', ['request_id' => $tokReqId], $writeAuth, $tokPayload), 1700000012);
		$this->assertSame(201, $t2->statusCode);
		$this->assertSame('true', $t2->headers['X-Idempotent-Replay'] ?? null);
		$this->assertArrayNotHasKey('plainTextToken', $t2->body ?? []);
		$this->assertSame($tokenCountBefore, count($repo->tokens));

		// Read-only token for the same user cannot replay a cached write response.
		$siteReqId   = '880e8400-e29b-41d4-a716-446655440002';
		$sitePayload = json_encode(['display_name' => 'Protected Site'], JSON_THROW_ON_ERROR);
		$s1          = $router->handle(new Request('POST', '/v1/sites', ['request_id' => $siteReqId], $writeAuth, $sitePayload), 1700000020);
		$this->assertSame(201, $s1->statusCode);

		$sReplayRo = $router->handle(new Request('POST', '/v1/sites', ['request_id' => $siteReqId], $readAuth, $sitePayload), 1700000021);
		$this->assertSame(403, $sReplayRo->statusCode);
		$this->assertSame(ErrorStatus::PERMISSION_DENIED, $sReplayRo->body['error']['status'] ?? null);

		// Changing update_mask query param with the same request_id and body fails closed with 409 ABORTED.
		$patchReqId   = '880e8400-e29b-41d4-a716-446655440003';
		$patchPayload = json_encode(['city' => 'Austin', 'country' => 'US'], JSON_THROW_ON_ERROR);
		$p1           = $router->handle(new Request('PATCH', '/v1/sites/1', ['request_id' => $patchReqId, 'update_mask' => 'city'], $writeAuth, $patchPayload), 1700000030);
		$this->assertSame(200, $p1->statusCode);

		$p2 = $router->handle(new Request('PATCH', '/v1/sites/1', ['request_id' => $patchReqId, 'update_mask' => 'country'], $writeAuth, $patchPayload), 1700000031);
		$this->assertSame(409, $p2->statusCode);
		$this->assertSame(ErrorStatus::ABORTED, $p2->body['error']['status'] ?? null);

		// Malformed CIDR suffix must never degrade to /0 wildcard match.
		$this->assertFalse(TokenService::ipMatchesAnyCidr('192.168.1.1', ['10.0.0.1/abc']));
	}

	/**
	 * Verify If-Match idempotency fingerprinting, bodyless 204 replay, deep/unserializable
	 * extension replay safety, token scope-grant replay checks, post-DELETE ownership replay
	 * checks, and fail-closed replay when an extension is disabled.
	 *
	 * @return void
	 */
	public function testIdempotencyIfMatch204OwnershipScopesAndDisabledExtensionReplay(): void {
		$repo       = InMemoryApiRepository::withDefaultFixtures();
		$repo->userRealms[1][] = 'ext_view.php';
		$repo->userRealms[1][] = 'ext_write.php';
		$tokens     = new TokenService($repo);
		$adminTok   = $tokens->create(1, 'admin', ['read', 'write', 'admin'], null, [], 1700000000);
		$writeOnly  = $tokens->create(1, 'write-only', ['read', 'write'], null, [], 1700000000);
		$user2Tok   = $tokens->create(2, 'user2-owned', ['read'], null, [], 1700000000);
		$adminAuth  = ['Authorization' => 'Bearer ' . $adminTok['token'], 'Content-Type' => 'application/json'];
		$writeAuth  = ['Authorization' => 'Bearer ' . $writeOnly['token'], 'Content-Type' => 'application/json'];

		$extCalls = 0;
		$registry = new ResourceRegistry();
		$registry->dispatchHooks([
			[
				'name'     => 'extmod',
				'file'     => 'setup.php',
				'function' => static function () use (&$extCalls): array {
					return [[
						'plugin'      => 'extmod',
						'collection'  => 'extmodItems',
						'singleton'   => 'extmodItem',
						'realm_read'  => 'ext_view.php',
						'realm_write' => 'ext_write.php',
						'handlers'    => [
							'list'   => static fn (): array => [],
							'create' => static function (array $body) use (&$extCalls): array {
								$extCalls++;

								if (($body['mode'] ?? '') === 'deep') {
									$node = ['leaf' => 'ok'];

									for ($i = 0; $i < 66; $i++) {
										$node = ['lvl' => $node];
									}

									return $node;
								}

								if (($body['mode'] ?? '') === 'badfloat') {
									return ['value' => INF];
								}

								return ['id' => 'ext-1', 'name' => 'extmodItems/ext-1'];
							},
						],
					]];
				},
			],
		]);

		$router = new Router($repo, new Settings(), $registry, 'secret-key-0123456789abcdef01234567');

		// 1. If-Match is bound into fingerprint: identical retry replays 200; changed If-Match conflicts 409.
		$siteGet  = $router->handle(new Request('GET', '/v1/sites/1', [], $adminAuth), 1700000010);
		$siteEtag = (string) ($siteGet->headers['ETag'] ?? '');
		$imReqId  = '990e8400-e29b-41d4-a716-446655440001';
		$imBody   = json_encode(['city' => 'Denver'], JSON_THROW_ON_ERROR);

		$im1 = $router->handle(new Request('PATCH', '/v1/sites/1', ['request_id' => $imReqId, 'update_mask' => 'city'], $adminAuth + ['If-Match' => $siteEtag], $imBody), 1700000011);
		$this->assertSame(200, $im1->statusCode);

		$im2 = $router->handle(new Request('PATCH', '/v1/sites/1', ['request_id' => $imReqId, 'update_mask' => 'city'], $adminAuth + ['If-Match' => $siteEtag], $imBody), 1700000012);
		$this->assertSame(200, $im2->statusCode);
		$this->assertSame('true', $im2->headers['X-Idempotent-Replay'] ?? null);

		$imBad = $router->handle(new Request('PATCH', '/v1/sites/1', ['request_id' => $imReqId, 'update_mask' => 'city'], $adminAuth + ['If-Match' => '"different"'], $imBody), 1700000013);
		$this->assertSame(409, $imBad->statusCode);

		// 2. Keyed 204 DELETE replays with null body, empty renderBody, and no Content-Type header.
		$sNew    = $router->handle(new Request('POST', '/v1/sites', [], $adminAuth, json_encode(['display_name' => 'TempDel'], JSON_THROW_ON_ERROR)), 1700000014);
		$delId   = (int) ($sNew->body['id'] ?? 0);
		$delKey  = '990e8400-e29b-41d4-a716-446655440002';
		$del1    = $router->handle(new Request('DELETE', '/v1/sites/' . $delId, ['request_id' => $delKey], $adminAuth), 1700000015);
		$this->assertSame(204, $del1->statusCode);
		$del2    = $router->handle(new Request('DELETE', '/v1/sites/' . $delId, ['request_id' => $delKey], $adminAuth), 1700000016);
		$this->assertSame(204, $del2->statusCode);
		$this->assertNull($del2->body);
		$this->assertSame('', $del2->renderBody());
		$this->assertSame('true', $del2->headers['X-Idempotent-Replay'] ?? null);
		$this->assertArrayNotHasKey('Content-Type', $del2->resolvedHeaders());

		// 3. Token create with admin scope cannot be replayed by a write-only token of the same user.
		$adminCreateKey  = '990e8400-e29b-41d4-a716-446655440003';
		$adminCreateBody = json_encode(['display_name' => 'SubAdmin', 'scopes' => ['admin']], JSON_THROW_ON_ERROR);
		$this->assertSame(201, $router->handle(new Request('POST', '/v1/tokens', ['request_id' => $adminCreateKey], $adminAuth, $adminCreateBody), 1700000020)->statusCode);
		$this->assertSame(403, $router->handle(new Request('POST', '/v1/tokens', ['request_id' => $adminCreateKey], $writeAuth, $adminCreateBody), 1700000021)->statusCode);

		// 4. Admin deleting user 2's token cannot replay the DELETE using a non-admin token after losing admin scope.
		$u2TokId    = (string) $user2Tok['resource']['id'];
		$delU2Key   = '990e8400-e29b-41d4-a716-446655440004';
		$this->assertSame(204, $router->handle(new Request('DELETE', '/v1/tokens/' . $u2TokId, ['request_id' => $delU2Key], $adminAuth), 1700000025)->statusCode);
		$this->assertSame(403, $router->handle(new Request('DELETE', '/v1/tokens/' . $u2TokId, ['request_id' => $delU2Key], $writeAuth), 1700000026)->statusCode);

		// 5. Extension returning 66-level nested JSON commits and replays cleanly without failing depth limits.
		$deepKey  = '990e8400-e29b-41d4-a716-446655440005';
		$deepBody = json_encode(['mode' => 'deep'], JSON_THROW_ON_ERROR);
		$d1       = $router->handle(new Request('POST', '/v1/extmodItems', ['request_id' => $deepKey], $adminAuth, $deepBody), 1700000030);
		$this->assertSame(201, $d1->statusCode);
		$callsAfterDeep = $extCalls;
		$d2       = $router->handle(new Request('POST', '/v1/extmodItems', ['request_id' => $deepKey], $adminAuth, $deepBody), 1700000031);
		$this->assertSame(201, $d2->statusCode);
		$this->assertSame('true', $d2->headers['X-Idempotent-Replay'] ?? null);
		$this->assertSame($callsAfterDeep, $extCalls);

		// 6. Extension returning non-finite float records fallback sentinel so retry never re-executes committed handler.
		$badFloatKey  = '990e8400-e29b-41d4-a716-446655440006';
		$badFloatBody = json_encode(['mode' => 'badfloat'], JSON_THROW_ON_ERROR);
		$bf1          = $router->handle(new Request('POST', '/v1/extmodItems', ['request_id' => $badFloatKey], $adminAuth, $badFloatBody), 1700000032);
		$this->assertSame(500, $bf1->statusCode);
		$callsAfterBad = $extCalls;
		$bf2          = $router->handle(new Request('POST', '/v1/extmodItems', ['request_id' => $badFloatKey], $adminAuth, $badFloatBody), 1700000033);
		$this->assertSame(500, $bf2->statusCode);
		$this->assertSame($callsAfterBad, $extCalls);

		// 7. Replay fails closed (404) after the extension plugin is disabled/unregistered.
		$extKey        = '990e8400-e29b-41d4-a716-446655440007';
		$extBody       = json_encode(['mode' => 'ok'], JSON_THROW_ON_ERROR);
		$this->assertSame(201, $router->handle(new Request('POST', '/v1/extmodItems', ['request_id' => $extKey], $adminAuth, $extBody), 1700000034)->statusCode);
		$disabledExtRouter = new Router($repo, new Settings(), new ResourceRegistry(), 'secret-key-0123456789abcdef01234567');
		$this->assertSame(404, $disabledExtRouter->handle(new Request('POST', '/v1/extmodItems', ['request_id' => $extKey], $adminAuth, $extBody), 1700000035)->statusCode);
	}
}

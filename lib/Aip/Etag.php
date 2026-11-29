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

namespace Somethingwithproof\Api\Aip;

/**
 * Google AIP-154 deterministic ETag generator and optimistic concurrency checker.
 */
final class Etag {
	/**
	 * Maximum number of comma-separated tags evaluated in an If-Match header.
	 */
	private const MAX_IF_MATCH_TAGS = 32;

	/**
	 * Compute a canonical strong ETag for a resource state array.
	 *
	 * Excludes any pre-existing "etag" key before canonical JSON hashing so
	 * repeated computation over the same state produces identical ETags.
	 *
	 * @param array<string, mixed> $resource Resource representation.
	 * @return string Quoted strong ETag value (e.g. "\"a1b2c3...\"").
	 */
	public static function compute(array $resource): string {
		unset($resource['etag']);
		$canonical = self::canonicalize($resource);
		$json      = json_encode($canonical, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

		return '"' . substr(hash('sha256', $json), 0, 32) . '"';
	}

	/**
	 * Strip weak prefix (W/) and surrounding quotes for constant-time comparison.
	 *
	 * @param string $etag Raw ETag header or field value.
	 * @return string
	 */
	public static function normalize(string $etag): string {
		$trimmed = trim($etag);

		if (str_starts_with($trimmed, 'W/')) {
			$trimmed = substr($trimmed, 2);
		}

		return trim($trimmed, '"');
	}

	/**
	 * Return true when a candidate body etag (or entity-tag list) matches the current ETag.
	 *
	 * Supports comma-separated quoted entity-tag lists, single unquoted body ETags,
	 * weak ETags for body comparison, and standalone wildcard "*". Commas inside
	 * quoted entity-tags are treated as part of the opaque tag, not list separators.
	 *
	 * @param string $expected Current canonical ETag for the resource.
	 * @param string $provided Client-provided ETag value.
	 * @return bool
	 */
	public static function matches(string $expected, string $provided): bool {
		$trimmed = trim($provided);

		if ($trimmed === '') {
			return false;
		}

		if ($trimmed === '*') {
			return true;
		}

		$normExpected = self::normalize($expected);

		if ($normExpected === '') {
			return false;
		}

		if (str_starts_with($trimmed, '"') || str_starts_with($trimmed, 'W/"')) {
			foreach (self::parseEntityTags($trimmed) as $tag) {
				$normCandidate = self::normalize($tag);

				if ($normCandidate !== '' && hash_equals($normExpected, $normCandidate)) {
					return true;
				}
			}

			return false;
		}

		$normCandidate = self::normalize($trimmed);

		return $normCandidate !== '' && hash_equals($normExpected, $normCandidate);
	}

	/**
	 * Return true when an HTTP If-Match header satisfies RFC 9110 strong comparison.
	 *
	 * Accepts standalone wildcard "*" or a comma-separated list of complete quoted
	 * entity-tags where at least one strong (non-W/) tag matches the strong expected
	 * ETag. Rejects weak candidates, unquoted values, and commas inside quoted tags
	 * being split into fragments.
	 *
	 * @param string $expected Current canonical strong ETag for the resource.
	 * @param string $ifMatch  Raw HTTP If-Match header value.
	 * @return bool
	 */
	public static function matchesIfMatch(string $expected, string $ifMatch): bool {
		$trimmed = trim($ifMatch);

		if ($trimmed === '') {
			return false;
		}

		if ($trimmed === '*') {
			return true;
		}

		$expectedTag = trim($expected);

		if ($expectedTag === '' || str_starts_with($expectedTag, 'W/')) {
			return false;
		}

		if (!str_starts_with($expectedTag, '"') || !str_ends_with($expectedTag, '"') || strlen($expectedTag) < 2) {
			$expectedTag = '"' . trim($expectedTag, '"') . '"';
		}

		foreach (self::parseEntityTags($trimmed) as $tag) {
			if (str_starts_with($tag, 'W/')) {
				continue;
			}

			if (hash_equals($expectedTag, $tag)) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Assert optimistic concurrency when either If-Match header or body etag is supplied.
	 *
	 * HTTP If-Match headers are evaluated using RFC 9110 strong comparison, while
	 * body etag fields use body ETag matching.
	 *
	 * @param string      $currentEtag  Current computed ETag of the stored resource.
	 * @param string|null $ifMatch      Optional HTTP If-Match header value.
	 * @param string|null $bodyEtag     Optional etag field from the request body.
	 * @param string      $resourceName Canonical resource name for ResourceInfo detail.
	 * @return void
	 * @throws ApiException With 409 ABORTED when the supplied ETag does not match current state.
	 */
	public static function assertMatch(string $currentEtag, ?string $ifMatch, ?string $bodyEtag, string $resourceName): void {
		if ($ifMatch !== null && trim($ifMatch) !== '') {
			if (!self::matchesIfMatch($currentEtag, $ifMatch)) {
				throw ApiException::aborted(
					sprintf('ETag mismatch for resource "%s". Reload the resource and retry.', $resourceName),
					[ErrorStatus::resourceInfoDetail('cacti.net/Resource', $resourceName, 'Optimistic concurrency check failed (ETag mismatch).')]
				);
			}

			return;
		}

		if ($bodyEtag !== null && trim($bodyEtag) !== '') {
			if (!self::matches($currentEtag, $bodyEtag)) {
				throw ApiException::aborted(
					sprintf('ETag mismatch for resource "%s". Reload the resource and retry.', $resourceName),
					[ErrorStatus::resourceInfoDetail('cacti.net/Resource', $resourceName, 'Optimistic concurrency check failed (ETag mismatch).')]
				);
			}
		}
	}

	/**
	 * Parse complete RFC 9110 entity-tags from a comma-separated header value,
	 * splitting only at commas outside quoted opaque-tags and capping complete tags
	 * at MAX_IF_MATCH_TAGS.
	 *
	 * @param string $header Trimmed entity-tag list header value.
	 * @return list<string>
	 */
	private static function parseEntityTags(string $header): array {
		$tags  = [];
		$len   = strlen($header);
		$pos   = 0;
		$count = 0;

		while ($pos < $len && $count < self::MAX_IF_MATCH_TAGS) {
			while ($pos < $len && ($header[$pos] === ' ' || $header[$pos] === "\t" || $header[$pos] === ',')) {
				$pos++;
			}

			if ($pos >= $len) {
				break;
			}

			$start  = $pos;
			$isWeak = substr($header, $pos, 2) === 'W/';

			if ($isWeak) {
				$pos += 2;
			}

			if ($pos >= $len || $header[$pos] !== '"') {
				$nextComma = strpos($header, ',', $pos);

				if ($nextComma === false) {
					break;
				}

				$pos = $nextComma + 1;

				continue;
			}

			$closeQuote = strpos($header, '"', $pos + 1);

			if ($closeQuote === false) {
				break;
			}

			$tagEnd = $closeQuote + 1;
			$pos    = $tagEnd;

			while ($pos < $len && ($header[$pos] === ' ' || $header[$pos] === "\t")) {
				$pos++;
			}

			if ($pos < $len && $header[$pos] !== ',') {
				// Malformed trailing characters after closing quote; discard token up to next comma.
				$nextComma = strpos($header, ',', $pos);

				if ($nextComma === false) {
					break;
				}

				$pos = $nextComma + 1;

				continue;
			}

			$tags[] = substr($header, $start, $tagEnd - $start);
			$count++;

			if ($pos < $len && $header[$pos] === ',') {
				$pos++;
			}
		}

		return $tags;
	}

	/**
	 * Recursively sort associative array keys for deterministic JSON hashing.
	 *
	 * @param mixed $value Arbitrary resource field value.
	 * @return mixed
	 */
	private static function canonicalize(mixed $value): mixed {
		if (!is_array($value)) {
			return $value;
		}

		if (!array_is_list($value)) {
			ksort($value, SORT_STRING);
		}

		foreach ($value as $k => $v) {
			if (is_array($v)) {
				$value[$k] = self::canonicalize($v);
			}
		}

		return $value;
	}
}

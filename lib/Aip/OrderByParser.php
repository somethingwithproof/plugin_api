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
 * Google AIP-132 order_by parser and allowlist validator.
 */
final class OrderByParser {
	/**
	 * Safe SQL column identifier regex.
	 */
	private const SAFE_COLUMN_PATTERN = '/^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$/';

	/**
	 * Maximum accepted order_by string length in bytes.
	 */
	private const MAX_LENGTH = 512;

	/**
	 * Parse an AIP-132 order_by clause into allowlisted field/direction directives.
	 *
	 * @param string                $orderBy   Raw order_by query string (e.g. "hostname asc, id desc").
	 * @param array<string, string> $columnMap Map of allowed API field names to SQL column identifiers.
	 * @return list<array{field: string, column: string, direction: 'ASC'|'DESC'}>
	 * @throws ApiException If any clause is malformed or references a non-allowlisted field.
	 */
	public static function parse(string $orderBy, array $columnMap): array {
		$trimmed = trim($orderBy);

		if ($trimmed === '') {
			return [];
		}

		if (strlen($trimmed) > self::MAX_LENGTH) {
			throw ApiException::invalidArgument(
				'order_by expression exceeds maximum length.',
				[['field' => 'order_by', 'description' => sprintf('order_by must be at most %d bytes.', self::MAX_LENGTH)]]
			);
		}

		$clauses = explode(',', $trimmed, 10);

		if (count($clauses) > 8) {
			throw ApiException::invalidArgument(
				'order_by contains too many sort clauses.',
				[['field' => 'order_by', 'description' => 'At most 8 sort fields are permitted.']]
			);
		}

		$result = [];

		foreach ($clauses as $rawClause) {
			$clause = trim($rawClause);

			if ($clause === '') {
				throw ApiException::invalidArgument(
					'Empty sort clause in order_by.',
					[['field' => 'order_by', 'description' => 'Remove trailing or consecutive commas.']]
				);
			}

			$parts = preg_split('/\s+/', $clause, 3) ?: [];

			if (count($parts) > 2) {
				throw ApiException::invalidArgument(
					sprintf('Malformed order_by clause "%s".', $clause),
					[['field' => 'order_by', 'description' => 'Expected "field" or "field asc|desc".']]
				);
			}

			$field     = $parts[0];
			$dirRaw    = isset($parts[1]) ? strtolower($parts[1]) : 'asc';
			$direction = match ($dirRaw) {
				'asc'   => 'ASC',
				'desc'  => 'DESC',
				default => throw ApiException::invalidArgument(
					sprintf('Invalid sort direction "%s" in order_by.', $parts[1]),
					[['field' => 'order_by', 'description' => 'Direction must be "asc" or "desc".']]
				),
			};

			if (!array_key_exists($field, $columnMap)) {
				throw ApiException::invalidArgument(
					sprintf('Field "%s" is not sortable.', $field),
					[['field' => 'order_by', 'description' => sprintf('Allowed sort fields: %s.', implode(', ', array_keys($columnMap)))]]
				);
			}

			$column = $columnMap[$field];

			if (preg_match(self::SAFE_COLUMN_PATTERN, $column) !== 1) {
				throw ApiException::internal('Invalid internal sort column configuration.');
			}

			$result[] = [
				'field'     => $field,
				'column'    => $column,
				'direction' => $direction,
			];
		}

		return $result;
	}

	/**
	 * Render parsed sort directives into a safe SQL ORDER BY clause fragment.
	 *
	 * @param list<array{field: string, column: string, direction: 'ASC'|'DESC'}> $directives Parsed sort directives.
	 * @param string                                                               $tieBreaker Default SQL column for deterministic ordering.
	 * @return string
	 */
	public static function toSql(array $directives, string $tieBreaker = 'id'): string {
		$parts     = [];
		$hasTieKey = false;

		foreach ($directives as $d) {
			$parts[] = $d['column'] . ' ' . $d['direction'];

			if ($d['column'] === $tieBreaker || str_ends_with($d['column'], '.' . $tieBreaker)) {
				$hasTieKey = true;
			}
		}

		if (!$hasTieKey && preg_match(self::SAFE_COLUMN_PATTERN, $tieBreaker) === 1) {
			$parts[] = $tieBreaker . ' ASC';
		}

		return implode(', ', $parts);
	}

	/**
	 * Sort an in-memory list of resource arrays according to parsed sort directives.
	 *
	 * Selects numeric or lexical comparison once per field across the dataset so
	 * mixed text values maintain a strict weak ordering, and compares integers
	 * without floating-point precision loss.
	 *
	 * @param list<array<string, mixed>>                                           $records    Records to sort.
	 * @param list<array{field: string, column: string, direction: 'ASC'|'DESC'}> $directives Parsed sort directives.
	 * @param string                                                               $tieField   Fallback key for deterministic ordering.
	 * @return list<array<string, mixed>>
	 */
	public static function sortRecords(array $records, array $directives, string $tieField = 'id'): array {
		$numericModes = [];

		foreach ($directives as $d) {
			$field = $d['field'];

			if (!array_key_exists($field, $numericModes)) {
				$numericModes[$field] = self::isNumericField($records, $field);
			}
		}

		if (!array_key_exists($tieField, $numericModes)) {
			$numericModes[$tieField] = self::isNumericField($records, $tieField);
		}

		$tieNumeric = $numericModes[$tieField];

		usort($records, static function (array $a, array $b) use ($directives, $tieField, $numericModes, $tieNumeric): int {
			foreach ($directives as $d) {
				$field = $d['field'];
				$cmp   = self::compareValues($a[$field] ?? null, $b[$field] ?? null, $numericModes[$field]);

				if ($cmp !== 0) {
					return $d['direction'] === 'DESC' ? -$cmp : $cmp;
				}
			}

			return self::compareValues($a[$tieField] ?? null, $b[$tieField] ?? null, $tieNumeric);
		});

		return $records;
	}

	/**
	 * Determine once per field whether every non-null value in the dataset is an int or float.
	 *
	 * @param list<array<string, mixed>> $records Dataset records.
	 * @param string                     $field   Field name to inspect.
	 * @return bool
	 */
	private static function isNumericField(array $records, string $field): bool {
		$sawValue = false;

		foreach ($records as $record) {
			$val = $record[$field] ?? null;

			if ($val === null) {
				continue;
			}

			$sawValue = true;

			if (!is_int($val) && !is_float($val)) {
				return false;
			}
		}

		return $sawValue;
	}

	/**
	 * Compare two scalar or nullable field values consistently using the field's chosen mode.
	 *
	 * @param mixed $a       Left value.
	 * @param mixed $b       Right value.
	 * @param bool  $numeric True when the field is purely numeric (int/float); false for lexical comparison.
	 * @return int
	 */
	private static function compareValues(mixed $a, mixed $b, bool $numeric): int {
		if ($a === $b) {
			return 0;
		}

		if ($a === null) {
			return -1;
		}

		if ($b === null) {
			return 1;
		}

		if ($numeric && (is_int($a) || is_float($a)) && (is_int($b) || is_float($b))) {
			return self::compareNumbers($a, $b);
		}

		$sa = is_scalar($a) ? (string) $a : '';
		$sb = is_scalar($b) ? (string) $b : '';

		return strcmp($sa, $sb);
	}

	/**
	 * Compare two numeric (int or float) values without losing 64-bit integer precision.
	 *
	 * @param int|float $a Left number.
	 * @param int|float $b Right number.
	 * @return int
	 */
	public static function compareNumbers(int|float $a, int|float $b): int {
		if (is_int($a) && is_int($b)) {
			return $a <=> $b;
		}

		if (is_float($a) && is_float($b)) {
			return $a <=> $b;
		}

		if (is_int($a) && is_float($b)) {
			return self::compareIntToFloat($a, $b);
		}

		return -self::compareIntToFloat((int) $b, (float) $a);
	}

	/**
	 * Compare an exact integer against an IEEE-754 float without casting the integer to float.
	 *
	 * @param int   $i Integer operand.
	 * @param float $f Floating-point operand.
	 * @return int
	 */
	private static function compareIntToFloat(int $i, float $f): int {
		if (is_nan($f)) {
			return 0;
		}

		if ($f === INF) {
			return -1;
		}

		if ($f === -INF || $f < (float) PHP_INT_MIN) {
			return 1;
		}

		if ($f > (float) PHP_INT_MAX || (PHP_INT_SIZE >= 8 && $f === (float) PHP_INT_MAX)) {
			return -1;
		}

		$floored = floor($f);
		$intPart = (int) $floored;

		if ($floored !== $f) {
			return $i <= $intPart ? -1 : 1;
		}

		return $i <=> $intPart;
	}
}

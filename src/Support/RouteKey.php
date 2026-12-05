<?php

declare(strict_types=1);

namespace RoundlyConsulting\Auth\Support;

/**
 * A package key from a route segment, only in its canonical spelling: digits with no leading
 * zero, sign or whitespace. "05" and "+5" would otherwise both name row 5.
 *
 * @internal
 */
final class RouteKey
{
    public static function parse(string $segment): ?int
    {
        if (! ctype_digit($segment) || (string) (int) $segment !== $segment) {
            return null;
        }

        return (int) $segment;
    }
}

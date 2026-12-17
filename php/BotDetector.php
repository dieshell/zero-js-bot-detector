<?php
declare(strict_types=1);

namespace Dieshell\ZeroJs;

final class BotDetector
{
    public function __construct(
        private readonly int $threshold = 60
    ) {}

    public function analyze(array $headers, string $protocol = 'HTTP/1.1'): array
    {
        $normalized = [];
        $headerOrder = [];

        foreach ($headers as $key => $value) {
            $lowerKey = strtolower(trim((string) $key));
            $normalized[$lowerKey] = trim((string) $value);
            $headerOrder[] = $lowerKey;
        }

        $score = 0;
        $reasons = [];

        $ua = $normalized['user-agent'] ?? '';
        $acceptEncoding = $normalized['accept-encoding'] ?? '';
        $acceptLanguage = $normalized['accept-language'] ?? '';

        if ($ua === '') {
            $score += 40;
            $reasons[] = 'missing_user_agent';
        } elseif (preg_match('/\b(curl|wget|python-requests|python-httpx|go-http-client|axios|node-fetch|scrapy|libwww-perl)\b/i', $ua) === 1) {
            $score += 65;
            $reasons[] = 'automation_user_agent';
        }

        $isHttp2Plus = str_contains($protocol, 'HTTP/2') || str_contains($protocol, 'HTTP/3');
        if ($acceptEncoding === '' && $isHttp2Plus) {
            $score += 25;
            $reasons[] = 'missing_accept_encoding_h2';
        } elseif ($acceptEncoding !== '' && !preg_match('/\b(gzip|deflate|br|zstd|identity)\b/i', $acceptEncoding)) {
            $score += 20;
            $reasons[] = 'unusual_accept_encoding';
        }

        $hasSecFetch = isset($normalized['sec-fetch-site'])
            || isset($normalized['sec-fetch-mode'])
            || isset($normalized['sec-fetch-dest']);

        if ($hasSecFetch) {
            $site = strtolower($normalized['sec-fetch-site'] ?? '');
            $mode = strtolower($normalized['sec-fetch-mode'] ?? '');
            $dest = strtolower($normalized['sec-fetch-dest'] ?? '');

            if ($site !== '' && !in_array($site, ['same-origin', 'same-site', 'cross-site', 'none'], true)) {
                $score += 25;
                $reasons[] = 'invalid_sec_fetch_site';
            }

            if ($mode === 'navigate' && $dest !== '' && $dest !== 'document' && $dest !== 'iframe' && $dest !== 'frame') {
                $score += 25;
                $reasons[] = 'inconsistent_navigate_dest';
            }

            if ($mode === 'navigate' && $acceptLanguage === '') {
                $score += 15;
                $reasons[] = 'missing_accept_language_on_navigate';
            }
        }

        if (count($headerOrder) >= 4 && end($headerOrder) === 'user-agent' && $hasSecFetch) {
            $score += 15;
            $reasons[] = 'suspicious_header_order';
        }

        $score = min(100, $score);

        return [
            'score' => $score,
            'is_bot' => $score >= $this->threshold,
            'reasons' => $reasons,
        ];
    }

    public static function fromServer(array $server, int $threshold = 60): array
    {
        $headers = [];
        foreach ($server as $key => $value) {
            if (!is_string($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $name = str_replace('_', '-', strtolower(substr($key, 5)));
                $headers[$name] = $value;
            } elseif (in_array($key, ['CONTENT_TYPE', 'CONTENT_LENGTH'], true)) {
                $name = str_replace('_', '-', strtolower($key));
                $headers[$name] = $value;
            }
        }

        $protocol = is_string($server['SERVER_PROTOCOL'] ?? null)
            ? $server['SERVER_PROTOCOL']
            : 'HTTP/1.1';

        return (new self($threshold))->analyze($headers, $protocol);
    }
}

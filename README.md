# zero-js-bot-detector

Passive HTTP header and protocol coherence bot detector with zero client-side JavaScript, part of the Zero-JS ecosystem by **Dieshell Corp. & Co.** (`[https://dieshell.co](https://dieshell.co)`).

## Scoring Model

The detector normalizes incoming header keys (`trim` and lowercase) and values (`trim`) and evaluates them alongside the request protocol (`HTTP/1.1`, `HTTP/2`, `HTTP/3`) to produce a deterministic score from `0` to `100` (capped at `100`).

- **Threshold (`threshold`)**: Defaults to `60`. Requests with `score >= threshold` set `is_bot = true` (`True` in Python) and return `reasons` listing every triggered heuristic.

| Signal | Condition | Points | Reason Identifier |
| :--- | :--- | :---: | :--- |
| Missing `User-Agent` | `User-Agent` is absent or empty | `+40` | `missing_user_agent` |
| Automation `User-Agent` | Matches common automation clients/libraries (`curl`, `wget`, `python-requests`, `python-httpx`, `go-http-client`, `axios`, `node-fetch`, `scrapy`, `libwww-perl`) | `+65` | `automation_user_agent` |
| Missing `Accept-Encoding` on HTTP/2+ | Protocol includes `HTTP/2` or `HTTP/3` and `Accept-Encoding` is empty | `+25` | `missing_accept_encoding_h2` |
| Unusual `Accept-Encoding` | `Accept-Encoding` is non-empty without standard encodings (`gzip`, `deflate`, `br`, `zstd`, `identity`) | `+20` | `unusual_accept_encoding` |
| Invalid `Sec-Fetch-Site` | Any `Sec-Fetch-*` header is present and `Sec-Fetch-Site` is not `same-origin`, `same-site`, `cross-site`, or `none` | `+25` | `invalid_sec_fetch_site` |
| Inconsistent navigation destination | `Sec-Fetch-Mode` is `navigate` and `Sec-Fetch-Dest` is not `document`, `iframe`, or `frame` | `+25` | `inconsistent_navigate_dest` |
| Missing `Accept-Language` on navigation | `Sec-Fetch-Mode` is `navigate` and `Accept-Language` is empty | `+15` | `missing_accept_language_on_navigate` |
| Suspicious header order | At least 4 headers exist, any `Sec-Fetch-*` header is present, and `user-agent` is the last normalized key | `+15` | `suspicious_header_order` |

## Evaluation Precedence and Server Extraction

- **Precedence**: Missing `User-Agent` (`+40`) and automation `User-Agent` match (`+65`) are mutually exclusive branches (`if`/`elseif`). Likewise, `missing_accept_encoding_h2` (`+25`) and `unusual_accept_encoding` (`+20`) are mutually exclusive branches.
- **PHP `BotDetector::fromServer()`**: Extracts string `HTTP_*` entries (stripping `HTTP_`, lowercasing, and replacing `_` with `-`) plus `CONTENT_TYPE` and `CONTENT_LENGTH` when present, reads `SERVER_PROTOCOL` (defaulting to `HTTP/1.1`), and delegates to `analyze()`.

## Legacy Browser Compatibility

- Legacy browsers generally omit `Sec-Fetch-*` headers. Fetch-metadata rules only run when at least one `Sec-Fetch-*` header is present.
- Missing `Accept-Encoding` is not penalized over `HTTP/1.1`.

## Usage

### PHP 8.x (`Dieshell\ZeroJs\BotDetector`)

    <?php
    declare(strict_types=1);

    require_once __DIR__ . '/php/BotDetector.php';

    use Dieshell\ZeroJs\BotDetector;

    $result = BotDetector::fromServer($_SERVER, threshold: 60);

### Python 3 (`PassiveBotDetector`)

    from python.bot_detector import PassiveBotDetector

    detector = PassiveBotDetector(threshold=60)
    result = detector.analyze(
        headers={
            "Host": "dieshell.co",
            "User-Agent": "python-requests/2.32.3",
            "Accept-Encoding": "gzip, deflate",
        },
        protocol="HTTP/2.0",
    )

## Scope and Limitations

This detector is a stateless, heuristic header-coherence filter designed without client-side JavaScript. Clients sending a plausible browser `User-Agent`, standard `Accept-Encoding` and `Accept-Language` values, and no `Sec-Fetch-*` headers over `HTTP/1.1` will score `0`. Combine it with rate limits, logs, or application-level controls when stricter enforcement is needed.

## License

Released under the [MIT License](LICENSE). Developed by **Dieshell Corp. & Co.** (`[https://dieshell.co](https://dieshell.co)`).

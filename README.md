# zero-js-bot-detector

Passive HTTP header and protocol coherence bot detector with zero client-side JavaScript, part of the Zero-JS ecosystem by **Dieshell Corp. & Co.** (`https://dieshell.co`).

## Scoring Model

The detector normalizes incoming header names and values and evaluates them alongside the request protocol (`HTTP/1.1`, `HTTP/2`, `HTTP/3`) to produce a deterministic score from `0` to `100` (capped at `100`):

- **Threshold (`threshold`)**: Defaults to `60`. Requests with `score >= threshold` set `is_bot = true` (`True` in Python) and return `reasons` listing every triggered heuristic.

| Signal | Condition | Points | Reason Identifier |
| :--- | :--- | :---: | :--- |
| Missing `User-Agent` | `User-Agent` is absent or empty | `+40` | `missing_user_agent` |
| Automation `User-Agent` | Matches common automation clients/libraries (`curl`, `wget`, `python-requests`, `python-httpx`, `go-http-client`, `axios`, `node-fetch`, `scrapy`, `libwww-perl`) | `+65` | `automation_user_agent` |
| Missing `Accept-Encoding` on HTTP/2+ | Protocol is `HTTP/2` or `HTTP/3` and `Accept-Encoding` is empty | `+25` | `missing_accept_encoding_h2` |
| Unusual `Accept-Encoding` | `Accept-Encoding` is present without standard encodings (`gzip`, `deflate`, `br`, `zstd`, `identity`) | `+20` | `unusual_accept_encoding` |
| Invalid `Sec-Fetch-Site` | Any `Sec-Fetch-*` header is present and `Sec-Fetch-Site` is not one of `same-origin`, `same-site`, `cross-site`, or `none` | `+25` | `invalid_sec_fetch_site` |
| Inconsistent navigation destination | `Sec-Fetch-Mode` is `navigate` and `Sec-Fetch-Dest` is not `document`, `iframe`, or `frame` | `+25` | `inconsistent_navigate_dest` |
| Missing `Accept-Language` on navigation | `Sec-Fetch-Mode` is `navigate` and `Accept-Language` is missing | `+15` | `missing_accept_language_on_navigate` |
| Suspicious header order | At least 4 headers are present, `Sec-Fetch-*` headers exist, and `User-Agent` appears last | `+15` | `suspicious_header_order` |

## Legacy Browser Compatibility

- Legacy browsers do not send `Sec-Fetch-*` headers. Fetch-metadata coherence checks run only when at least one `Sec-Fetch-*` header is present.
- Missing `Accept-Encoding` is not penalized on `HTTP/1.1` requests.

## Usage

### PHP 8.x (`Dieshell\ZeroJs\BotDetector`)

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

This detector is a lightweight, stateless header-coherence filter designed to run without client-side JavaScript. Clients that present a realistic browser `User-Agent`, standard `Accept-Encoding` and `Accept-Language` headers, and omit `Sec-Fetch-*` over `HTTP/1.1` will score `0` and should be evaluated with additional controls when stronger enforcement is required.

## License

Released under the [MIT License](LICENSE). Developed by **Dieshell Corp. & Co.** (`https://dieshell.co`).

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Mapping


@dataclass(frozen=True)
class DetectionResult:
    score: int
    is_bot: bool
    reasons: tuple[str, ...]


_AUTOMATION_UA_RE = re.compile(
    r"\b(curl|wget|python-requests|python-httpx|go-http-client|axios|node-fetch|scrapy|libwww-perl)\b",
    re.IGNORECASE,
)
_ENCODING_RE = re.compile(r"\b(gzip|deflate|br|zstd|identity)\b", re.IGNORECASE)
_VALID_SEC_FETCH_SITE = {"same-origin", "same-site", "cross-site", "none"}
_VALID_NAVIGATE_DEST = {"document", "iframe", "frame"}


class PassiveBotDetector:
    """Clasificador pasivo de tráfico automatizado basado en coherencia HTTP."""

    def __init__(self, threshold: int = 60) -> None:
        self.threshold = threshold

    def analyze(self, headers: Mapping[str, str], protocol: str = "HTTP/1.1") -> DetectionResult:
        normalized: dict[str, str] = {}
        header_order: list[str] = []

        for key, value in headers.items():
            lower_key = str(key).strip().lower()
            normalized[lower_key] = str(value).strip()
            header_order.append(lower_key)

        score = 0
        reasons: list[str] = []

        ua = normalized.get("user-agent", "")
        accept_encoding = normalized.get("accept-encoding", "")
        accept_language = normalized.get("accept-language", "")

        if not ua:
            score += 40
            reasons.append("missing_user_agent")
        elif _AUTOMATION_UA_RE.search(ua):
            score += 65
            reasons.append("automation_user_agent")

        is_h2_plus = "HTTP/2" in protocol or "HTTP/3" in protocol
        if not accept_encoding and is_h2_plus:
            score += 25
            reasons.append("missing_accept_encoding_h2")
        elif accept_encoding and not _ENCODING_RE.search(accept_encoding):
            score += 20
            reasons.append("unusual_accept_encoding")

        has_sec_fetch = any(
            k in normalized for k in ("sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest")
        )

        if has_sec_fetch:
            site = normalized.get("sec-fetch-site", "").lower()
            mode = normalized.get("sec-fetch-mode", "").lower()
            dest = normalized.get("sec-fetch-dest", "").lower()

            if site and site not in _VALID_SEC_FETCH_SITE:
                score += 25
                reasons.append("invalid_sec_fetch_site")

            if mode == "navigate" and dest and dest not in _VALID_NAVIGATE_DEST:
                score += 25
                reasons.append("inconsistent_navigate_dest")

            if mode == "navigate" and not accept_language:
                score += 15
                reasons.append("missing_accept_language_on_navigate")

        if len(header_order) >= 4 and header_order[-1] == "user-agent" and has_sec_fetch:
            score += 15
            reasons.append("suspicious_header_order")

        final_score = min(100, score)
        return DetectionResult(
            score=final_score,
            is_bot=final_score >= self.threshold,
            reasons=tuple(reasons),
        )


if __name__ == "__main__":
    detector = PassiveBotDetector(threshold=60)

    legacy = detector.analyze(
        {
            "Host": "edigaleano.abogado",
            "User-Agent": "Mozilla/5.0 (Windows NT 6.1; Trident/7.0; rv:11.0) like Gecko",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "es-CO,es;q=0.9",
        },
        protocol="HTTP/1.1",
    )
    print("Legacy:", legacy)

    scraper = detector.analyze(
        {
            "Host": "edigaleano.abogado",
            "Accept-Encoding": "gzip, deflate",
            "User-Agent": "python-requests/2.32.3",
        },
        protocol="HTTP/2.0",
    )
    print("Scraper:", scraper)

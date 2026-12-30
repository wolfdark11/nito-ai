import json
from pathlib import Path

from app.services.browser_explorer import DocumentFetcher, FetchError, FetchResult


class FixtureDocumentFetcher:
    """Offline document fetcher backed by recorded local HTML fixtures.

    CI and tests use this fetcher only; it never opens a network connection.
    """

    def __init__(self, fixture_dir: str | Path) -> None:
        self._fixture_dir = Path(fixture_dir)
        self._manifest = json.loads(
            (self._fixture_dir / "manifest.json").read_text(encoding="utf-8")
        )
        self.calls: list[str] = []

    def __enter__(self) -> "FixtureDocumentFetcher":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def fetch(self, url: str, *, timeout_ms: int = 15000) -> FetchResult:
        self.calls.append(url)
        entry = self._manifest.get(url)
        if entry is None:
            raise FetchError("No recorded fixture for this URL")
        if "redirect_to" in entry:
            return FetchResult(url=entry["redirect_to"], html="", headers={})
        if "error" in entry:
            raise FetchError(str(entry["error"]))
        html = (self._fixture_dir / entry["file"]).read_text(encoding="utf-8")
        return FetchResult(
            url=entry.get("final_url", url),
            html=html,
            headers={str(k).lower(): str(v) for k, v in entry.get("headers", {}).items()},
            request_origin=entry.get("request_origin"),
            tls=entry.get("tls") if isinstance(entry.get("tls"), dict) else None,
        )


def satisfies_protocol(fetcher: FixtureDocumentFetcher) -> DocumentFetcher:
    return fetcher

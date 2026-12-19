from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse

import yaml


@dataclass(frozen=True)
class FeedSettings:
    kev_url: str
    epss_url: str
    nvd_url: str
    kev_ttl: timedelta
    epss_ttl: timedelta
    nvd_ttl: timedelta


def load_feed_config(config_path: str | Path | None = None) -> FeedSettings:
    """Load and validate public feed URLs and refresh intervals."""
    if config_path is None:
        config_path = Path(__file__).resolve().parents[3] / "config" / "feeds.yaml"

    path = Path(config_path)

    if not path.is_file():
        raise FileNotFoundError(f"Feed configuration not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        config = yaml.safe_load(file)

    if not isinstance(config, dict) or not isinstance(config.get("feeds"), dict):
        raise ValueError("Feed configuration must contain a feeds mapping")

    feeds = config["feeds"]
    settings = {}

    for name in ("kev", "epss", "nvd"):
        feed = feeds.get(name)

        if not isinstance(feed, dict):
            raise ValueError(f"Missing or invalid configuration for {name}")

        url = feed.get("url")
        parsed_url = urlparse(url) if isinstance(url, str) else None

        if (
            parsed_url is None
            or parsed_url.scheme not in {"http", "https"}
            or not parsed_url.netloc
        ):
            raise ValueError(f"Invalid URL configured for {name}")

        interval = feed.get("refresh_interval_hours")

        if isinstance(interval, bool) or not isinstance(interval, (int, float)):
            raise ValueError(f"Invalid refresh interval for {name}")

        if interval <= 0:
            raise ValueError(f"Refresh interval for {name} must be positive")

        settings[name] = (url, timedelta(hours=interval))

    return FeedSettings(
        kev_url=settings["kev"][0],
        kev_ttl=settings["kev"][1],
        epss_url=settings["epss"][0],
        epss_ttl=settings["epss"][1],
        nvd_url=settings["nvd"][0],
        nvd_ttl=settings["nvd"][1],
    )

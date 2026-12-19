import re
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

import requests

from vpe.feeds.config import load_feed_config
from vpe.feeds.epss import (
    fetch_epss_scores,
    load_epss_snapshot,
    save_epss_snapshot,
)
from vpe.feeds.kev import (
    fetch_kev_catalogue,
    load_kev_snapshot,
    save_kev_snapshot,
)
from vpe.feeds.nvd import (
    fetch_nvd_cves,
    load_nvd_snapshot,
    save_nvd_snapshot,
)

SnapshotLoader = Callable[[str | Path], dict[str, Any]]
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


class FeedCache:
    """Cache public vulnerability feeds and refresh expired snapshots."""

    def __init__(
        self,
        cache_dir: str | Path = "data/cache",
        kev_ttl: timedelta | None = None,
        epss_ttl: timedelta | None = None,
        nvd_ttl: timedelta | None = None,
    ) -> None:
        settings = load_feed_config()

        self.cache_dir = Path(cache_dir)
        self.kev_ttl = kev_ttl if kev_ttl is not None else settings.kev_ttl
        self.epss_ttl = epss_ttl if epss_ttl is not None else settings.epss_ttl
        self.nvd_ttl = nvd_ttl if nvd_ttl is not None else settings.nvd_ttl

        self.kev_url = settings.kev_url
        self.epss_url = settings.epss_url
        self.nvd_url = settings.nvd_url

        for name, ttl in (
            ("kev_ttl", self.kev_ttl),
            ("epss_ttl", self.epss_ttl),
            ("nvd_ttl", self.nvd_ttl),
        ):
            if not isinstance(ttl, timedelta) or ttl <= timedelta(0):
                raise ValueError(f"{name} must be greater than zero")

    @property
    def kev_path(self) -> Path:
        return self.cache_dir / "kev.json"

    @property
    def epss_path(self) -> Path:
        return self.cache_dir / "epss.json"

    @property
    def nvd_path(self) -> Path:
        return self.cache_dir / "nvd.json"

    @staticmethod
    def _validate_cve_ids(cve_ids: list[str]) -> None:
        if not isinstance(cve_ids, list) or not cve_ids:
            raise ValueError("At least one CVE ID must be provided")

        for cve_id in cve_ids:
            if not isinstance(cve_id, str) or not CVE_PATTERN.fullmatch(cve_id):
                raise ValueError(f"Invalid CVE ID: {cve_id!r}")

    @staticmethod
    def _is_fresh(path: Path, ttl: timedelta) -> bool:
        if not path.is_file():
            return False

        modified_at = datetime.fromtimestamp(path.stat().st_mtime, UTC)
        age = datetime.now(UTC) - modified_at

        return timedelta(0) <= age < ttl

    @staticmethod
    def _load_snapshot(
        path: Path,
        loader: SnapshotLoader,
        feed_name: str,
    ) -> dict[str, Any] | None:
        if not path.is_file():
            return None

        try:
            return loader(path)
        except (OSError, ValueError) as exc:
            warnings.warn(
                f"Could not load the existing {feed_name} snapshot: {exc}",
                RuntimeWarning,
                stacklevel=2,
            )
            return None

    @staticmethod
    def _warn_stale_fallback(
        feed_name: str,
        exc: requests.RequestException | ValueError,
    ) -> None:
        warnings.warn(
            f"Live {feed_name} refresh failed. Using the last valid cached "
            f"snapshot instead. Error: {exc}",
            RuntimeWarning,
            stacklevel=2,
        )

    def get_kev_catalogue(
        self,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Return KEV data from a fresh snapshot or the live CISA feed."""
        snapshot = self._load_snapshot(
            self.kev_path,
            load_kev_snapshot,
            "KEV",
        )

        if (
            snapshot is not None
            and not force_refresh
            and self._is_fresh(self.kev_path, self.kev_ttl)
        ):
            return snapshot["catalogue"]

        try:
            catalogue = fetch_kev_catalogue(url=self.kev_url)
        except (requests.RequestException, ValueError) as exc:
            if snapshot is None:
                raise

            self._warn_stale_fallback("KEV", exc)
            return snapshot["catalogue"]

        save_kev_snapshot(catalogue, self.kev_path)
        return catalogue

    def get_epss_scores(
        self,
        cve_ids: list[str],
        force_refresh: bool = False,
    ) -> dict[str, dict[str, float | str] | None]:
        """Return EPSS scores, refreshing expired or incomplete snapshots."""
        self._validate_cve_ids(cve_ids)

        snapshot = self._load_snapshot(
            self.epss_path,
            load_epss_snapshot,
            "EPSS",
        )

        if snapshot is not None:
            cached_scores = snapshot["scores"]
            covers_request = all(cve_id in cached_scores for cve_id in cve_ids)

            if (
                covers_request
                and not force_refresh
                and self._is_fresh(self.epss_path, self.epss_ttl)
            ):
                return {cve_id: cached_scores[cve_id] for cve_id in cve_ids}

        try:
            scores = fetch_epss_scores(cve_ids, url=self.epss_url)
        except (requests.RequestException, ValueError) as exc:
            if snapshot is None:
                raise

            cached_scores = snapshot["scores"]
            if not all(cve_id in cached_scores for cve_id in cve_ids):
                raise

            self._warn_stale_fallback("EPSS", exc)
            return {cve_id: cached_scores[cve_id] for cve_id in cve_ids}

        save_epss_snapshot(scores, self.epss_path)
        return scores

    def get_nvd_cves(
        self,
        cve_ids: list[str],
        api_key: str | None = None,
        force_refresh: bool = False,
    ) -> dict[str, dict[str, Any] | None]:
        """Return NVD records, refreshing expired or incomplete snapshots."""
        self._validate_cve_ids(cve_ids)

        snapshot = self._load_snapshot(
            self.nvd_path,
            load_nvd_snapshot,
            "NVD",
        )

        if snapshot is not None:
            cached_records = snapshot["records"]
            covers_request = all(cve_id in cached_records for cve_id in cve_ids)

            if covers_request and not force_refresh and self._is_fresh(self.nvd_path, self.nvd_ttl):
                return {cve_id: cached_records[cve_id] for cve_id in cve_ids}

        try:
            records = fetch_nvd_cves(
                cve_ids,
                api_key=api_key,
                url=self.nvd_url,
            )
        except (requests.RequestException, ValueError) as exc:
            if snapshot is None:
                raise

            cached_records = snapshot["records"]
            if not all(cve_id in cached_records for cve_id in cve_ids):
                raise

            self._warn_stale_fallback("NVD", exc)
            return {cve_id: cached_records[cve_id] for cve_id in cve_ids}

        save_nvd_snapshot(records, self.nvd_path)
        return records

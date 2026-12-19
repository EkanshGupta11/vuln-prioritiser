import os
import time
from datetime import timedelta

import pytest
import requests

import vpe.feeds.cache as cache_module
from vpe.feeds.cache import FeedCache
from vpe.feeds.epss import save_epss_snapshot
from vpe.feeds.kev import save_kev_snapshot
from vpe.feeds.nvd import save_nvd_snapshot

CVE_A = "CVE-2021-44228"
CVE_B = "CVE-2023-44487"

KEV_DATA = {
    "title": "CISA Known Exploited Vulnerabilities Catalog",
    "vulnerabilities": [{"cveID": CVE_A}],
}

EPSS_DATA = {
    CVE_A: {
        "epss_score": 0.99999,
        "epss_percentile": 1.0,
        "epss_snapshot_date": "2026-12-17",
    }
}

NVD_DATA = {
    CVE_A: {
        "cve_id": CVE_A,
        "cvss_score": 10.0,
        "cvss_version": "3.1",
    }
}


def expire_snapshot(path) -> None:
    old_time = time.time() - 60
    os.utime(path, (old_time, old_time))


def test_fresh_kev_snapshot_is_reused(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path)
    save_kev_snapshot(KEV_DATA, cache.kev_path)

    def unexpected_fetch(url=None):
        pytest.fail("Fresh KEV snapshot should be reused")

    monkeypatch.setattr(cache_module, "fetch_kev_catalogue", unexpected_fetch)

    assert cache.get_kev_catalogue() == KEV_DATA


def test_expired_kev_snapshot_is_refreshed(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path, kev_ttl=timedelta(seconds=1))
    save_kev_snapshot(KEV_DATA, cache.kev_path)
    expire_snapshot(cache.kev_path)

    updated_data = {
        "title": "Updated KEV catalogue",
        "vulnerabilities": [{"cveID": CVE_B}],
    }
    monkeypatch.setattr(
        cache_module,
        "fetch_kev_catalogue",
        lambda url=None: updated_data,
    )

    assert cache.get_kev_catalogue() == updated_data
    assert cache_module.load_kev_snapshot(cache.kev_path)["catalogue"] == updated_data


def test_failed_kev_refresh_preserves_snapshot(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path, kev_ttl=timedelta(seconds=1))
    save_kev_snapshot(KEV_DATA, cache.kev_path)
    expire_snapshot(cache.kev_path)
    original_content = cache.kev_path.read_bytes()

    def failed_fetch(url=None):
        raise ValueError("Malformed upstream response")

    monkeypatch.setattr(cache_module, "fetch_kev_catalogue", failed_fetch)

    with pytest.warns(RuntimeWarning, match="last valid cached snapshot"):
        result = cache.get_kev_catalogue()

    assert result == KEV_DATA
    assert cache.kev_path.read_bytes() == original_content


def test_epss_refreshes_when_requested_cve_is_missing(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path)
    save_epss_snapshot(EPSS_DATA, cache.epss_path)

    updated_scores = {
        **EPSS_DATA,
        CVE_B: {
            "epss_score": 0.5,
            "epss_percentile": 0.75,
            "epss_snapshot_date": "2026-12-17",
        },
    }

    def fetch_scores(cve_ids, url=None):
        assert cve_ids == [CVE_A, CVE_B]
        assert url == cache.epss_url
        return updated_scores

    monkeypatch.setattr(
        cache_module,
        "fetch_epss_scores",
        fetch_scores,
    )

    result = cache.get_epss_scores([CVE_A, CVE_B])

    assert result == updated_scores
    assert set(cache_module.load_epss_snapshot(cache.epss_path)["scores"]) == {
        CVE_A,
        CVE_B,
    }


def test_nvd_refreshes_when_requested_cve_is_missing(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path)
    save_nvd_snapshot(NVD_DATA, cache.nvd_path)

    updated_records = {
        **NVD_DATA,
        CVE_B: {
            "cve_id": CVE_B,
            "cvss_score": 7.5,
            "cvss_version": "3.1",
        },
    }

    def fetch_records(cve_ids, api_key=None, url=None):
        assert cve_ids == [CVE_A, CVE_B]
        assert url == cache.nvd_url
        return updated_records

    monkeypatch.setattr(cache_module, "fetch_nvd_cves", fetch_records)

    result = cache.get_nvd_cves([CVE_A, CVE_B])

    assert result == updated_records
    assert set(cache_module.load_nvd_snapshot(cache.nvd_path)["records"]) == {
        CVE_A,
        CVE_B,
    }


def test_failed_epss_refresh_uses_stale_snapshot(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path, epss_ttl=timedelta(seconds=1))
    save_epss_snapshot(EPSS_DATA, cache.epss_path)
    expire_snapshot(cache.epss_path)
    original_content = cache.epss_path.read_bytes()

    def failed_fetch(cve_ids, url=None):
        raise requests.ConnectionError("FIRST API unavailable")

    monkeypatch.setattr(cache_module, "fetch_epss_scores", failed_fetch)

    with pytest.warns(RuntimeWarning, match="last valid cached snapshot"):
        result = cache.get_epss_scores([CVE_A])

    assert result == EPSS_DATA
    assert cache.epss_path.read_bytes() == original_content


def test_force_refresh_bypasses_fresh_kev_snapshot(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path)
    save_kev_snapshot(KEV_DATA, cache.kev_path)

    updated_data = {
        "title": "Forced refresh",
        "vulnerabilities": [{"cveID": CVE_B}],
    }
    monkeypatch.setattr(
        cache_module,
        "fetch_kev_catalogue",
        lambda url=None: updated_data,
    )

    assert cache.get_kev_catalogue(force_refresh=True) == updated_data


def test_invalid_cve_id_is_rejected_before_fetch(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path)

    def unexpected_fetch(cve_ids):
        pytest.fail("Invalid CVE ID must be rejected before fetching")

    monkeypatch.setattr(cache_module, "fetch_epss_scores", unexpected_fetch)

    with pytest.raises(ValueError, match="Invalid CVE ID"):
        cache.get_epss_scores(["not-a-cve"])


def test_failed_nvd_refresh_uses_stale_snapshot(tmp_path, monkeypatch):
    cache = FeedCache(tmp_path, nvd_ttl=timedelta(seconds=1))
    save_nvd_snapshot(NVD_DATA, cache.nvd_path)
    expire_snapshot(cache.nvd_path)
    original_content = cache.nvd_path.read_bytes()

    def failed_fetch(cve_ids, api_key=None, url=None):
        raise requests.ConnectionError("NVD API unavailable")

    monkeypatch.setattr(cache_module, "fetch_nvd_cves", failed_fetch)

    with pytest.warns(RuntimeWarning, match="last valid cached snapshot"):
        result = cache.get_nvd_cves([CVE_A])

    assert result == NVD_DATA
    assert cache.nvd_path.read_bytes() == original_content


def test_cache_uses_configured_refresh_intervals(tmp_path):
    from vpe.feeds.config import load_feed_config

    settings = load_feed_config()
    cache = FeedCache(tmp_path)

    assert cache.kev_ttl == settings.kev_ttl
    assert cache.epss_ttl == settings.epss_ttl
    assert cache.nvd_ttl == settings.nvd_ttl
    assert cache.kev_url == settings.kev_url
    assert cache.epss_url == settings.epss_url
    assert cache.nvd_url == settings.nvd_url

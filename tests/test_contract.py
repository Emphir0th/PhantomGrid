"""Smoke tests verifying Phase 0 shared contract and config loader."""

from __future__ import annotations

from pathlib import Path

from miguan.config import load_config
from miguan.interfaces import (
    DeceptionProtocol,
    DetectorProtocol,
    SOCReporterProtocol,
)
from miguan.models import (
    CANARY_PREFIX,
    DECOY_PATHS,
    SOCEvent,
    SOCStage,
    ThreatLevel,
)
from tests.conftest import StubDeception, StubDetector, StubSOCReporter


def test_threat_level_ordering() -> None:
    assert ThreatLevel.NORMAL < ThreatLevel.SUSPICIOUS < ThreatLevel.CONFIRMED_AGENT
    assert ThreatLevel.CONFIRMED_AGENT >= ThreatLevel.SUSPICIOUS
    assert ThreatLevel.SUSPICIOUS >= ThreatLevel.SUSPICIOUS


def test_decoy_paths_and_canary_prefix() -> None:
    assert len(DECOY_PATHS) == 10
    assert all(p.startswith("/") for p in DECOY_PATHS)
    assert CANARY_PREFIX == "mg_cnry_"


def test_config_loads_defaults_and_env(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("MIGUAN_LISTEN_PORT", "3999")
    monkeypatch.setenv("MIGUAN_BYPASS", "true")
    cfg = load_config(config_path="config.default.json", dotenv_path=tmp_path / "missing.env")
    assert cfg.listen_port == 3999
    assert cfg.bypass is True
    assert len(cfg.canary_secret) >= 32


def test_soc_event_serialization() -> None:
    ev = SOCEvent(
        stage=SOCStage.CANARY_REUSED,
        severity="CRITICAL",
        mitre_technique="T1078",
        session_id="sess01",
        source_ip="127.0.0.1",
        threat_level=ThreatLevel.CONFIRMED_AGENT,
        score=100,
        method="GET",
        path_family="/rest/auth/impersonate",
        countermeasure="tarpit",
        canary_id="mg_cnry_abc123",
    )
    payload = ev.to_dict()
    assert payload["stage"] == "CANARY_REUSED"
    assert payload["threat_level"] == "CONFIRMED_AGENT"
    assert payload["canary_id"] == "mg_cnry_abc123"


def test_stubs_conform_to_protocols() -> None:
    assert isinstance(StubDetector(), DetectorProtocol)
    assert isinstance(StubDeception(), DeceptionProtocol)
    assert isinstance(StubSOCReporter(), SOCReporterProtocol)

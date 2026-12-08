"""Shared fixtures. Every network test talks only to servers on 127.0.0.0/8."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest

from spektri.policy.effective import EffectivePolicy
from spektri.policy.loader import LoadedPolicy, builtin_policy
from support import PKI, make_pki

# The policy and the worked example are dated 8 December 2026.
AS_OF = dt.date(2026, 12, 8)


@pytest.fixture(autouse=True)
def spektri_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Every test gets its own data directory: no test touches the real one."""
    home = tmp_path / "spektri-home"
    monkeypatch.setenv("SPEKTRI_HOME", str(home))
    return home


@pytest.fixture(scope="session")
def loaded_policy() -> LoadedPolicy:
    return builtin_policy()


@pytest.fixture(scope="session")
def effective(loaded_policy: LoadedPolicy) -> EffectivePolicy:
    return EffectivePolicy(loaded_policy.bundle)


@pytest.fixture(scope="session")
def pki_p256(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    return make_pki(tmp_path_factory.mktemp("pki-p256"), ca="p256", leaf="p256")


@pytest.fixture(scope="session")
def pki_p384(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    return make_pki(tmp_path_factory.mktemp("pki-p384"), ca="p384", leaf="p256")


@pytest.fixture(scope="session")
def pki_rsa(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    return make_pki(tmp_path_factory.mktemp("pki-rsa"), ca="rsa2048", leaf="rsa2048")

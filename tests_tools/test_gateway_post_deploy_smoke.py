"""Gateway post-deploy rollout identity. No live GitHub, deploy, or test plane."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "hypermesh-gateway-smoke.yml"


def _load(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


smoke = _load("gateway_post_deploy_smoke")
DEPLOYED = "a" * 40
SUPPORTED = {"hypermesh-gateway-service": "0.2.3"}


def test_independently_advanced_peers_remain_compatible():
    rows = {"services": [{"service": "payment-service", "version": "v0.15.12", "git_sha": "b" * 40}]}
    assert smoke.incompatible_peers(rows, SUPPORTED) == ()
    rows["services"][0]["version"] = "v1.0.1"
    assert smoke.incompatible_peers(rows, SUPPORTED) == ()
    rows["services"][0]["error"] = "offline"
    assert smoke.incompatible_peers(rows, SUPPORTED) == ("payment-service",)


def test_revision_only_diagnostic_and_unavailable_peer():
    rows = {"services": [{"service": "payment-service", "git_sha": "b" * 40}]}
    assert smoke.incompatible_peers(rows, SUPPORTED) == ()
    rows["services"][0]["error"] = "unreachable"
    assert smoke.incompatible_peers(rows, SUPPORTED) == ("payment-service",)


def test_wait_for_requested_plane_revision_without_matching_peer_build():
    stamps = iter((0.0, 0.0, 10.0))
    responses = iter((
        (200, {smoke.REVISION_HEADER: "b" * 40}, None),
        (200, {smoke.REVISION_HEADER: DEPLOYED}, None),
        (200, {}, {"services": [{"service": "payment-service", "version": "0.15.12"}]}),
    ))
    result = smoke.wait_rollout(lambda *_: next(responses), expected=DEPLOYED,
                                supported_versions=SUPPORTED, sleep=lambda _: None,
                                monotonic=lambda: next(stamps))
    assert result.ok
    assert result.deployed == DEPLOYED


@pytest.mark.parametrize("bad_version", ["1.0.0", "latest", 42])
def test_reject_incompatible_or_invalid_version_evidence(bad_version):
    rows = {"services": [{"service": "hypermesh-gateway", "version": bad_version}]}
    assert smoke.incompatible_peers(rows, SUPPORTED) == ("hypermesh-gateway",)

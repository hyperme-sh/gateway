#!/usr/bin/env python3
"""Check Plane readiness and compatibility of the peers discovered through TEST."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path


API_BASE = "https://api.test.hyperme.sh"
READY_PATH = "/api/v1/hypermesh/ready"
VERSIONS_PATH = "/versions"
REVISION_HEADER = "x-hypermesh-revision"
ROLLOUT_WAIT_S = 600.0
ROLLOUT_POLL_S = 10.0
_SHA = re.compile(r"^[0-9a-f]{40}$")
_SEMVER = re.compile(r"v?(0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
PlaneCall = Callable[[str, str], tuple[int, Mapping[str, str], object]]
@dataclass(frozen=True)
class RolloutResult:
    status: str
    detail: str
    deployed: str
    expected: str
    elapsed_s: float
    http_status: int
    missing: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.status == "pass"


def _sha(value: object) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    return text if _SHA.fullmatch(text) else ""


def _format_seconds(elapsed: float) -> str:
    if abs(elapsed - round(elapsed)) < 1e-6:
        return str(int(round(elapsed)))
    return f"{elapsed:.1f}"


class RevisionError(ValueError):
    """A dispatcher asked for a revision that is not a full commit sha."""

    def __init__(self, requested: str) -> None:
        self.requested = requested
        super().__init__(
            "HYPERMESH_SMOKE_EXPECT_REVISION "
            f"{requested!r} is not a full 40-character commit sha"
        )


def expected_revision(raw: str | None = None) -> str:
    """Deploy sha to wait for. Empty records the header and does not wait.

    A nonempty value that is not a full 40-character commit sha is rejected.
    It is not treated as an omitted revision.
    """

    text = os.environ.get("HYPERMESH_SMOKE_EXPECT_REVISION", "") if raw is None else raw
    if not isinstance(text, str):
        raise RevisionError(type(text).__name__)
    stripped = text.strip()
    if not stripped:
        return ""
    sha = _sha(stripped)
    if not sha:
        shown = stripped if len(stripped) <= 80 else stripped[:80] + "…"
        raise RevisionError(shown)
    return sha


def rollout_wait_s() -> float:
    raw = os.environ.get("HYPERMESH_SMOKE_ROLLOUT_WAIT_S", "").strip()
    if not raw:
        return ROLLOUT_WAIT_S
    try:
        value = float(raw)
    except ValueError:
        return ROLLOUT_WAIT_S
    if value < 0:
        return ROLLOUT_WAIT_S
    return value


def incompatible_peers(body: object, supported_versions: Mapping[str, str]) -> tuple[str, ...]:
    rows = body.get("services") if isinstance(body, dict) else None
    if not isinstance(rows, list) or not rows:
        return ("/versions",)
    incompatible = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("service"), str):
            return ("/versions",)
        service = row["service"]
        name = {"hypermesh-gateway": "hypermesh-gateway-service", "marketplace": "marketplace-service"}.get(service, service)
        expected = _SEMVER.fullmatch(supported_versions.get(name, ""))
        reported = row.get("version")
        if row.get("error"):
            incompatible.add(service)
        elif expected and reported is not None:
            actual = _SEMVER.fullmatch(reported) if isinstance(reported, str) else None
            if not actual or actual.group(1) != expected.group(1):
                incompatible.add(service)
    return tuple(sorted(incompatible))


def deployed_revision(headers: object) -> str:
    if not isinstance(headers, Mapping):
        return ""
    for key, value in headers.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        if key.lower() != REVISION_HEADER:
            continue
        return _sha(value.split(";", 1)[0])
    return ""


def _probe(client: PlaneCall, path: str) -> tuple[int, str, object]:
    try:
        status, headers, body = client("GET", path)
    except (OSError, TimeoutError, ValueError):
        return 0, "", None
    if not isinstance(status, int):
        return 0, "", None
    return status, deployed_revision(headers), body


def wait_rollout(
    client: PlaneCall,
    *,
    expected: str,
    supported_versions: Mapping[str, str],
    sleep: Callable[[float], None] = time.sleep,
    monotonic: Callable[[], float] = time.monotonic,
    deadline_s: float = ROLLOUT_WAIT_S,
) -> RolloutResult:
    started = monotonic()
    while True:
        status, deployed, _ = _probe(client, READY_PATH)
        elapsed = monotonic() - started
        incompatible = ()
        if status == 200 and (not expected or deployed == expected):
            versions_status, _, versions = _probe(client, VERSIONS_PATH)
            incompatible = ("/versions",) if versions_status != 200 else incompatible_peers(versions, supported_versions)
            if not incompatible:
                return RolloutResult("pass", f"Plane ready at {deployed or 'unknown'}", deployed, expected, elapsed, status)
        if not expected or elapsed >= deadline_s or (deployed == expected and status != 200):
            detail = f"Plane readiness HTTP {status}; revision {deployed or 'unknown'}"
            if incompatible:
                detail += "; incompatible or unavailable peers: " + ", ".join(incompatible)
            return RolloutResult("fail", detail, deployed, expected, elapsed, status, incompatible)
        sleep(min(ROLLOUT_POLL_S, deadline_s - elapsed))


class UrllibPlane:
    """GET the public test plane. No credentials are attached."""

    def __init__(self, base: str, timeout: float = 15.0) -> None:
        self.base = base.rstrip("/")
        self.timeout = timeout

    def __call__(self, method: str, path: str) -> tuple[int, Mapping[str, str], object]:
        if method != "GET" or not path.startswith("/"):
            raise ValueError(f"unsupported plane call {method} {path}")
        request = urllib.request.Request(
            self.base + path,
            headers={"Accept": "application/json", "User-Agent": "hypermesh-gateway-smoke"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(2 * 1024 * 1024 + 1)
                headers = {key.lower(): value for key, value in response.headers.items()}
                status = response.status
        except urllib.error.HTTPError as exc:
            raw = exc.read(2 * 1024 * 1024 + 1)
            headers = {key.lower(): value for key, value in exc.headers.items()} if exc.headers else {}
            status = exc.code
        if len(raw) > 2 * 1024 * 1024:
            raise ValueError("plane response exceeds 2 MiB")
        body: object
        try:
            body = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeError, json.JSONDecodeError):
            body = None
        return status, headers, body


def write_evidence(path: Path, result: RolloutResult) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {
        "check": "gateway-post-deploy-rollout",
        "status": result.status,
        "detail": result.detail,
        "deployed_revision": result.deployed,
        "expected_revision": result.expected,
        "http_status": result.http_status,
        "elapsed_s": round(result.elapsed_s, 3),
        "missing": list(result.missing),
    }
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--api-base", default=os.environ.get("HYPERMESH_SMOKE_API_BASE", API_BASE))
    args = parser.parse_args(argv)
    try:
        expected = expected_revision()
    except RevisionError as exc:
        result = RolloutResult(
            status="fail",
            detail=str(exc),
            deployed="",
            expected=exc.requested,
            elapsed_s=0.0,
            http_status=0,
        )
        write_evidence(args.evidence_dir / "gateway-rollout.json", result)
        print(result.detail, file=sys.stderr)
        return 1
    policy_path = Path(__file__).resolve().parents[1] / ".github/version-policy.json"
    version = json.loads(policy_path.read_text())["versions"]["pyproject.toml"]
    supported_versions = {"hypermesh-gateway-service": version}
    result = wait_rollout(
        UrllibPlane(args.api_base),
        expected=expected,
        supported_versions=supported_versions,
        deadline_s=rollout_wait_s(),
    )
    write_evidence(args.evidence_dir / "gateway-rollout.json", result)
    print(result.detail)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

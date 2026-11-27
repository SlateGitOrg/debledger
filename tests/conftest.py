from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from debledger.fleet import FleetReport, scan_fleet
from debledger.rules import Allowlist
from debledger.snapshot import load_snapshot
from debledger.synth import GroundTruth, generate

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def generated(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, GroundTruth]:
    directory = tmp_path_factory.mktemp("fleet")
    return directory, generate(directory, tarball_hosts=("web12",))


@pytest.fixture(scope="session")
def fleet_dir(generated: tuple[Path, GroundTruth]) -> Path:
    return generated[0]


@pytest.fixture(scope="session")
def truth(generated: tuple[Path, GroundTruth]) -> GroundTruth:
    return generated[1]


@pytest.fixture(scope="session")
def allowlist(fleet_dir: Path) -> Allowlist:
    return Allowlist.from_yaml(fleet_dir / "allowlist.yaml")


@pytest.fixture(scope="session")
def fleet(fleet_dir: Path, allowlist: Allowlist) -> FleetReport:
    return scan_fleet(fleet_dir, allowlist)


@pytest.fixture
def host_copy(fleet_dir: Path, tmp_path: Path):
    """A mutable copy of one clean host's collection."""

    def make(name: str = "web01") -> Path:
        target = tmp_path / name
        shutil.copytree(fleet_dir / name, target)
        return target

    return make


@pytest.fixture(scope="session")
def web03(fleet_dir: Path):
    with load_snapshot(fleet_dir / "web03") as snap:
        yield snap

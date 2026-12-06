"""Verify distribution contents match the current runtime and protocol files."""
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def verify_wheel(archive, root=ROOT):
    expected = {
        path.relative_to(root / "src").as_posix(): path.read_bytes()
        for path in (root / "src").rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    resource = root / "proto/spanopticon/v1/contractecho.proto"
    if resource.exists():
        expected["controlplane_proto_data/contractecho.proto"] = resource.read_bytes()
    names = archive.namelist()
    runtime = {name for name in names if ".dist-info/" not in name}
    if len(names) != len(set(names)) or runtime != set(expected):
        raise ValueError("Wheel inventory differs")
    for name, data in expected.items():
        if archive.read(name) != data:
            raise ValueError(f"Wheel bytes differ: {name}")


if __name__ == "__main__":
    wheel, = Path(sys.argv[1]).glob("*.whl")
    with zipfile.ZipFile(wheel) as archive:
        verify_wheel(archive)
    print("Wheel runtime and resources match the current source")

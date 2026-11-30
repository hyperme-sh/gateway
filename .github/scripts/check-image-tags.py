"""Reject literal digest selectors in checked-in container declarations."""

from pathlib import Path
import re
import subprocess
import sys


DIGEST = re.compile(r"@sha256:|(?<![\w:])sha256:[a-f0-9]{64}\b", re.IGNORECASE)
DOCKER_IMAGE = re.compile(r"^[ \t]*(?:from\s|(?:copy|add|run)\s.*?--(?:from|mount)\b|arg\s)", re.IGNORECASE)
YAML_IMAGE = re.compile(
    r"""(?:^[ \t]*(?:-[ \t]+)?|[{,][ \t]*)[\"']?(image|container|uses)[\"']?[ \t]*:[ \t]*([^,}#]*)""",
    re.IGNORECASE,
)


def docker_selectors(lines):
    start = 1
    instruction = ""
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            continue
        if not instruction:
            start = number
        if line.rstrip().endswith("\\"):
            instruction += line.rstrip()[:-1] + " "
            continue
        instruction += line
        if DOCKER_IMAGE.match(instruction):
            yield start, instruction
        instruction = ""


def yaml_selectors(lines):
    for index, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        for match in YAML_IMAGE.finditer(line):
            key, value = match.groups()
            value = value.strip().lstrip("\"'")
            if key == "uses" and not value.startswith("docker://"):
                continue
            if value.startswith(("{", "[")):
                continue
            if not value or value[0] in "|>":
                indent = len(line) - len(line.lstrip())
                for next_line in lines[index + 1:]:
                    content = next_line.lstrip()
                    if not content or content.startswith("#"):
                        continue
                    if len(next_line) - len(content) > indent and not YAML_IMAGE.match(next_line):
                        value = content
                    break
            yield index + 1, value


def main():
    files = subprocess.check_output(["git", "ls-files", "-z"], text=True).split("\0")
    failed = False
    for filename in filter(None, files):
        path = Path(filename)
        name = path.name.lower()
        if path.is_symlink():
            continue
        if name.startswith("dockerfile") or name.endswith(".dockerfile"):
            selectors = docker_selectors
        elif path.suffix in {".yaml", ".yml"}:
            selectors = yaml_selectors
        else:
            continue
        for number, selector in selectors(path.read_text(encoding="utf-8").splitlines()):
            if DIGEST.search(selector):
                print(f"{path}:{number}: select the container image with an explicit version or channel tag")
                failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

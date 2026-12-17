"""Reject literal digest selectors in checked-in container declarations."""

from itertools import chain
from pathlib import Path
import re
import subprocess
import sys


DIGEST = re.compile(r"(?:@sha256:|(?<![\w:])sha256:[a-f0-9]{64}\b)", re.IGNORECASE)
UV_COPY_SOURCE = (
    "ghcr.io/astral-sh/uv:0.13.17@"
    "sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9"
)
DOCKER_FROM = re.compile(r"^FROM\s+(?:--\S+\s+)*(\S+)", re.IGNORECASE)
DOCKER_TRANSFER = re.compile(r"^(?:COPY|ADD)\s+(?:--\S+\s+)*?--from(?:=|\s+)([^\s]+)", re.IGNORECASE)
DOCKER_RUN = re.compile(r"^RUN\s+((?:--\S+\s+)+)", re.IGNORECASE)
DOCKER_ARG = re.compile(r"^ARG\s+(\w+)=(.+)", re.IGNORECASE)
VARIABLE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
INTERPOLATION = re.compile(r"\$\{\{.*?\}\}|\$\{[^}]*\}")
YAML_KEY = r"""["']?(image|container|uses)["']?[ \t]*:[ \t]*"""
BLOCK_KEY = re.compile(r"^[ \t]*(?:-[ \t]+)?" + YAML_KEY, re.IGNORECASE)
FLOW_KEY = re.compile(r"[{,][ \t]*" + YAML_KEY, re.IGNORECASE)


def docker_instructions(lines):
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
        yield start, (instruction + line).strip()
        instruction = ""


def docker_image_operands(instruction):
    if source := DOCKER_FROM.match(instruction) or DOCKER_TRANSFER.match(instruction):
        if instruction[:4].upper() == "COPY" and source[1] == UV_COPY_SOURCE:
            return
        yield source[1]
    elif run := DOCKER_RUN.match(instruction):
        for flag in run[1].split():
            if flag.startswith("--mount="):
                options = dict(part.split("=", 1) for part in flag[8:].split(",") if "=" in part)
                if value := options.get("from"):
                    yield value


def docker_selectors(lines):
    arguments = []
    variables = set()
    for number, instruction in docker_instructions(lines):
        if argument := DOCKER_ARG.match(instruction):
            arguments.append((number, *argument.groups()))
        for value in docker_image_operands(instruction):
            variables.update(VARIABLE.findall(value))
            yield number, value
    while True:
        referenced = {name for _, key, value in arguments if key in variables for name in VARIABLE.findall(value)}
        if referenced <= variables:
            break
        variables.update(referenced)
    for number, name, value in arguments:
        if name in variables:
            yield number, value


def yaml_selectors(lines):
    for index, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        block_match = BLOCK_KEY.match(line)
        matches = (block_match,) if block_match else ()
        for match in chain(matches, FLOW_KEY.finditer(line)):
            key = match.group(1).lower()
            value = line[match.end():].split("#", 1)[0].strip()
            if value.startswith(("{", "[")):
                continue
            if not value or value[0] in "|>":
                indent = len(line) - len(line.lstrip())
                for next_line in lines[index + 1:]:
                    content = next_line.lstrip()
                    if not content or content.startswith("#"):
                        continue
                    if len(next_line) - len(content) > indent and not BLOCK_KEY.match(next_line):
                        value = content
                    break
            if match.re is FLOW_KEY:
                value = INTERPOLATION.sub(lambda part: part[0].replace(",", " "), value)
                value = value.split(",", 1)[0]
            value = value.lstrip("\"'")
            if key != "uses" or value.startswith("docker://"):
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

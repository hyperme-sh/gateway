"""Fetch only the ckzg source archive recorded in the frozen runtime lock."""

import hashlib
import json
from pathlib import Path
import sys
import tomllib
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


metadata = Path(sys.argv[1])
if metadata.suffix == ".json":
    package = json.loads(metadata.read_text())
else:
    lock = tomllib.loads(metadata.read_text())
    package, = (entry for entry in lock["package"] if entry["name"] == "ckzg")
source = package["sdist"]
filename = f"ckzg-{package['version']}.tar.gz"
url = urlsplit(source["url"])
if url.scheme != "https" or url.netloc != "files.pythonhosted.org" or not url.path.endswith(f"/{filename}"):
    raise ValueError("Unexpected ckzg source URL")

with build_opener(NoRedirect()).open(source["url"], timeout=60) as response:
    content = response.read(source["size"] + 1)
if len(content) != source["size"] or "sha256:" + hashlib.sha256(content).hexdigest() != source["hash"]:
    raise ValueError("ckzg source archive differs from the runtime lock")

Path(filename).write_bytes(content)

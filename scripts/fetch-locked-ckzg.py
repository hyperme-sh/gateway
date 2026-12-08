"""Fetch and verify the locked ckzg 2.1.8 archive for the offline build."""

import hashlib
import json
from pathlib import Path
from urllib.request import HTTPRedirectHandler, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


SOURCE_URL = (
    "https://files.pythonhosted.org/packages/2b/88/"
    "552337d9fc69dc85fb6102c18b73a9f3f77efb39bb9a0c1a8c61bbdd7274/ckzg-2.1.8.tar.gz"
)
package = json.loads(Path("ckzg-source.json").read_text())
source = package["sdist"]
if package["version"] != "2.1.8" or source["url"] != SOURCE_URL:
    raise ValueError("ckzg lock does not match the approved source archive")

with build_opener(NoRedirect()).open(SOURCE_URL, timeout=60) as response:
    content = response.read(source["size"] + 1)
if len(content) != source["size"] or "sha256:" + hashlib.sha256(content).hexdigest() != source["hash"]:
    raise ValueError("ckzg source archive differs from the runtime lock")

with Path("ckzg-2.1.8.tar.gz").open("xb") as archive:
    archive.write(content)

"""The Docker containers running on this host, for the nightly scan of their images (must_fix.py), read
through the Docker proxy: the docker-proxy service, a read-only proxy for Docker's API that answers only
the list of running containers and the image endpoints, on a socket file (SOCKET) in a volume that only
it and the scheduler mount. It runs only with the Compose profile containers.

Python 3.10+ standard library only.
"""

from __future__ import annotations

import fnmatch
import http.client
import json
import os
import socket
from pathlib import Path

# The proxy's socket file as the scheduler sees it (DOCKER_PROXY_SOCKET, which docker-compose.yml sets).
# Trivy reads the images through it too (inventory.scan_image).

SOCKET = Path(os.environ.get("DOCKER_PROXY_SOCKET") or "/docker-proxy/docker.sock")

class _Unix(http.client.HTTPConnection):

    """An HTTP connection to the proxy's socket file."""

    def __init__(self, path: Path, timeout: float = 60):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = str(path)

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)

def _get(path: str):

    """GET a Docker API path through the proxy, its answer as JSON. Raises OSError when the socket file
    can't be reached, and RuntimeError for an answer other than 200."""

    conn = _Unix(SOCKET)
    try:
        conn.request("GET", path)
        r = conn.getresponse()
        body = r.read()
    finally:
        conn.close()
    if r.status != 200:
        raise RuntimeError(f"the Docker proxy answered {r.status} to GET {path}")
    return json.loads(body)

def running(exclude: str) -> list[dict]:

    """The images of the running containers, once each however many containers use it, as [{"id": the
    image ID, "reference": the image as Docker lists it for its first container in name order (debian:12),
    "name": that reference shortened for the report (_name), "containers": the names of its containers,
    sorted, "registry_digest": whether it came from a registry (Docker knows its digest there,
    RepoDigests), so a newer one can be pulled}], in the order of their references.

    `exclude` is CONTAINER_EXCLUDE: comma-separated shell-style patterns (fnmatch's: *, ?, [...]); a
    container whose name matches one is left out, and an image whose containers are all left out with it.
    Raises as _get does when the proxy can't be asked."""

    patterns = [p.strip() for p in exclude.split(",") if p.strip()]
    images: dict[str, dict] = {}
    for c in _get("/containers/json"):
        name = c["Names"][0].lstrip("/")
        if any(fnmatch.fnmatchcase(name, p) for p in patterns):
            continue
        image = images.setdefault(c["ImageID"], {"id": c["ImageID"], "containers": {}})
        image["containers"][name] = c["Image"]

    out = []
    for image in images.values():
        names = sorted(image["containers"])
        details = _get(f"/images/{image['id']}/json")
        reference = image["containers"][names[0]]
        out.append({"id": image["id"], "reference": reference, "name": _name(reference), "containers": names,
                    "registry_digest": bool(details.get("RepoDigests"))})
    return sorted(out, key=lambda i: i["reference"])

def _name(reference: str) -> str:

    """An image reference as the report names it. A reference pinned by digest (repository@sha256:<64 hex
    digits>) would make the report's tables as wide as a screen, so its digest goes when it has a tag too,
    the tag being what people know it by (ghcr.io/aquasecurity/trivy:0.76.2), and is cut to 12 digits, as
    Docker shows IDs, when it hasn't (tecnativa/docker-socket-proxy@sha256:be1ac64f33bd). A tag is a ':'
    in the last part of the repository, since one in an earlier part is a registry's port."""

    base, at, digest = reference.partition("@")
    if not at:
        return reference
    algorithm, _, value = digest.partition(":")
    return base if ":" in base.rsplit("/", 1)[-1] else f"{base}@{algorithm}:{value[:12]}"

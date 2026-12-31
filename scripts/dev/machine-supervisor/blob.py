"""Azure Blob Storage over REST with Entra tokens: what the machine
supervisor needs (docs/development/machines.md). Python standard library
only; no account keys (the storage account has shared-key access off).

Tokens come from the VM's managed identity (the instance metadata service)
or, off Azure (tests, a developer's shell), from `az account
get-access-token` when WAFI_MACHINE_TOKEN=az.
"""

import concurrent.futures
import email.utils
import json
import os
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

API_VERSION = "2023-11-03"
IMDS = "http://169.254.169.254/metadata"
STORAGE = "https://storage.azure.com/"
ARM = "https://management.azure.com/"
BLOCK = 64 << 20  # bundle upload/download chunk
PARALLEL = 8


class HttpError(Exception):
    def __init__(self, status, body, headers=None):
        super().__init__(f"HTTP {status}: {body[:300]!r}")
        self.status = status
        self.body = body
        self.headers = headers or {}


class Tokens:
    """Access tokens per resource, cached until five minutes before expiry."""

    def __init__(self, source=None, subscription=None):
        self.source = source or os.environ.get("WAFI_MACHINE_TOKEN", "imds")
        # With az: the machines' subscription, which also picks its tenant
        # (the login's default may be another agent's).
        self.subscription = subscription or os.environ.get("WAFI_MACHINES_SUBSCRIPTION", "")
        self.cache = {}
        self.lock = threading.Lock()

    def get(self, resource):
        with self.lock:
            tok, exp = self.cache.get(resource, (None, 0))
            if tok and exp - 300 > time.time():
                return tok
            if self.source == "az":
                argv = ["az", "account", "get-access-token", "--resource", resource, "-o", "json"]
                if self.subscription:
                    argv += ["--subscription", self.subscription]
                out = subprocess.run(argv, check=True, capture_output=True, text=True).stdout
                data = json.loads(out)
                tok, exp = data["accessToken"], int(data.get("expires_on") or time.time() + 1800)
            else:
                url = (f"{IMDS}/identity/oauth2/token?api-version=2018-02-01&resource="
                       + urllib.parse.quote(resource, safe=""))
                data = json.loads(http("GET", url, headers={"Metadata": "true"}, timeout=30)[1])
                tok, exp = data["access_token"], int(data["expires_on"])
            self.cache[resource] = (tok, exp)
            return tok


def http(method, url, data=None, headers=None, timeout=60, ok=(200, 201, 202, 204)):
    """One request; returns (status, body bytes, headers). Raises HttpError
    for a status outside `ok`, after retrying throttling and server errors."""
    rbac_waited = 0
    attempt = -1
    while attempt < 5:
        attempt += 1
        req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read(), dict(r.headers)
        except urllib.error.HTTPError as e:
            body = e.read()
            if e.code in ok:
                return e.code, body, dict(e.headers)
            if e.code in (429, 500, 502, 503, 504) and attempt < 5:
                time.sleep(min(2 ** attempt, 20))
                continue
            # A role assignment made minutes ago (a new machine's identity)
            # can be in force for one request and not yet for the next:
            # give it two minutes more.
            # (A HEAD request's 403 has no body to tell why.)
            if (e.code == 403 and (b"AuthorizationPermissionMismatch" in body or (method == "HEAD" and not body))
                    and rbac_waited < 120):
                time.sleep(15)
                rbac_waited += 15
                attempt -= 1  # not one of the retries of throttling
                continue
            raise HttpError(e.code, body, dict(e.headers)) from None
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt < 5:
                time.sleep(min(2 ** attempt, 20))
                continue
            raise HttpError(0, str(e).encode()) from None
    raise AssertionError("unreachable")


class Blobs:
    def __init__(self, account, tokens=None):
        self.base = f"https://{account}.blob.core.windows.net"
        self.tokens = tokens or Tokens()

    def _url(self, container, name="", query=""):
        path = f"/{container}"
        if name:
            path += "/" + urllib.parse.quote(name)
        return self.base + path + (("?" + query) if query else "")

    def _headers(self, extra=None):
        h = {
            "Authorization": "Bearer " + self.tokens.get(STORAGE),
            "x-ms-version": API_VERSION,
            "x-ms-date": email.utils.formatdate(usegmt=True),
        }
        h.update(extra or {})
        return h

    def request(self, method, container, name="", query="", data=None, headers=None, ok=(200, 201, 202, 204),
                timeout=60):
        if data is not None and "Content-Length" not in (headers or {}):
            headers = dict(headers or {}, **{"Content-Length": str(len(data))})
        return http(method, self._url(container, name, query), data=data, headers=self._headers(headers),
                    ok=ok, timeout=timeout)

    # Small blobs ----------------------------------------------------------

    def get(self, container, name):
        """The blob's bytes, or None when it does not exist."""
        try:
            return self.request("GET", container, name)[1]
        except HttpError as e:
            if e.status == 404:
                return None
            raise

    def get_json(self, container, name):
        data = self.get(container, name)
        return None if data is None else json.loads(data)

    def put(self, container, name, data, content_type="application/octet-stream", if_none_match=False,
            lease=None, metadata=None):
        """Writes a block blob. With if_none_match, only if it does not exist
        yet: returns False when it did."""
        h = {"x-ms-blob-type": "BlockBlob", "Content-Type": content_type}
        if if_none_match:
            h["If-None-Match"] = "*"
        if lease:
            h["x-ms-lease-id"] = lease
        for k, v in (metadata or {}).items():
            h["x-ms-meta-" + k] = str(v)
        try:
            self.request("PUT", container, name, data=data, headers=h)
        except HttpError as e:
            # 409: it exists; 412: it exists and is leased.
            if if_none_match and e.status in (409, 412):
                return False
            raise
        return True

    def put_json(self, container, name, obj, **kw):
        return self.put(container, name, json.dumps(obj, indent=1, sort_keys=True).encode(),
                        content_type="application/json", **kw)

    def delete(self, container, name, lease=None):
        try:
            self.request("DELETE", container, name, headers={"x-ms-lease-id": lease} if lease else None)
        except HttpError as e:
            if e.status != 404:
                raise

    def exists(self, container, name):
        return self.properties(container, name) is not None

    def properties(self, container, name):
        """The blob's headers (lease state, metadata as x-ms-meta-*), or None."""
        try:
            return {k.lower(): v for k, v in self.request("HEAD", container, name)[2].items()}
        except HttpError as e:
            if e.status == 404:
                return None
            raise

    def list(self, container, prefix=""):
        """Blob names under a prefix."""
        names, marker = [], ""
        while True:
            q = "restype=container&comp=list&prefix=" + urllib.parse.quote(prefix)
            if marker:
                q += "&marker=" + urllib.parse.quote(marker)
            body = self.request("GET", container, query=q)[1].decode()
            names += _between_all(body, "<Name>", "</Name>")
            marker = (_between_all(body, "<NextMarker>", "</NextMarker>") or [""])[0]
            if not marker:
                return names

    def list_detail(self, container, prefix=""):
        """Blobs under a prefix with their metadata and lease state:
        [(name, {metadata, lower-case names}, "leased" | "available" | ...)]."""
        out, marker = [], ""
        while True:
            q = "restype=container&comp=list&include=metadata&prefix=" + urllib.parse.quote(prefix)
            if marker:
                q += "&marker=" + urllib.parse.quote(marker)
            root = ET.fromstring(self.request("GET", container, query=q)[1])
            for b in root.iter("Blob"):
                md = {m.tag.lower(): m.text or "" for m in (b.find("Metadata") or [])}
                out.append((b.findtext("Name"), md, (b.findtext("Properties/LeaseState") or "available").lower()))
            marker = root.findtext("NextMarker") or ""
            if not marker:
                return out

    # Leases ---------------------------------------------------------------

    def lease_acquire(self, container, name, seconds, lease_id):
        """Takes the blob's lease; False when someone else holds it."""
        try:
            self.request("PUT", container, name, query="comp=lease", headers={
                "x-ms-lease-action": "acquire", "x-ms-lease-duration": str(seconds),
                "x-ms-proposed-lease-id": lease_id})
            return True
        except HttpError as e:
            if e.status == 409:
                return False
            raise

    def lease_renew(self, container, name, lease_id):
        try:
            self.request("PUT", container, name, query="comp=lease", headers={
                "x-ms-lease-action": "renew", "x-ms-lease-id": lease_id})
            return True
        except HttpError as e:
            if e.status in (404, 409, 412):
                return False
            raise

    def lease_release(self, container, name, lease_id):
        try:
            self.request("PUT", container, name, query="comp=lease", headers={
                "x-ms-lease-action": "release", "x-ms-lease-id": lease_id})
        except HttpError as e:
            if e.status not in (404, 409, 412):
                raise

    def set_metadata(self, container, name, metadata, lease=None):
        h = {"x-ms-meta-" + k: str(v) for k, v in metadata.items()}
        if lease:
            h["x-ms-lease-id"] = lease
        self.request("PUT", container, name, query="comp=metadata", headers=h)

    # Append blobs (job logs) ---------------------------------------------

    def append_create(self, container, name):
        self.request("PUT", container, name, data=b"", headers={
            "x-ms-blob-type": "AppendBlob", "Content-Type": "text/plain; charset=utf-8"})

    def append(self, container, name, data):
        for i in range(0, len(data), 4 << 20):  # 4 MiB per append
            self.request("PUT", container, name, query="comp=appendblock", data=data[i:i + (4 << 20)])

    # Large files (results, dependency bundles) ----------------------------

    def upload_file(self, container, name, path, content_type="application/zstd"):
        """Uploads a file as a block blob, in parallel blocks."""
        size = os.path.getsize(path)
        if size <= BLOCK:
            with open(path, "rb") as f:
                self.put(container, name, f.read(), content_type=content_type)
            return
        ids = [("%08d" % i).encode().hex() for i in range((size + BLOCK - 1) // BLOCK)]

        def block(i):
            with open(path, "rb") as f:
                f.seek(i * BLOCK)
                data = f.read(BLOCK)
            self.request("PUT", container, name, query="comp=block&blockid=" + ids[i], data=data, timeout=300)

        with concurrent.futures.ThreadPoolExecutor(PARALLEL) as pool:
            list(pool.map(block, range(len(ids))))
        body = "<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>" + "".join(
            f"<Latest>{i}</Latest>" for i in ids) + "</BlockList>"
        self.request("PUT", container, name, query="comp=blocklist", data=body.encode(),
                     headers={"x-ms-blob-content-type": content_type})

    def download_file(self, container, name, path):
        """Downloads a blob to a file in parallel ranges; False when it does
        not exist."""
        props = self.properties(container, name)
        if props is None:
            return False
        size = int(props["content-length"])
        with open(path, "wb") as f:
            f.truncate(size)

        def part(offset):
            end = min(offset + BLOCK, size) - 1
            data = self.request("GET", container, name, headers={"x-ms-range": f"bytes={offset}-{end}"},
                                timeout=300)[1]
            fd = os.open(path, os.O_WRONLY)
            try:
                os.pwrite(fd, data, offset)
            finally:
                os.close(fd)

        with concurrent.futures.ThreadPoolExecutor(PARALLEL) as pool:
            list(pool.map(part, range(0, size, BLOCK)))
        return True


def _between_all(text, start, end):
    out, i = [], 0
    while True:
        a = text.find(start, i)
        if a < 0:
            return out
        b = text.find(end, a)
        out.append(_unescape(text[a + len(start):b]))
        i = b + len(end)


def _unescape(s):
    return (s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"")
            .replace("&apos;", "'").replace("&amp;", "&"))


def arm(tokens, method, path, api_version, body=None, ok=(200, 201, 202, 204)):
    """One Azure Resource Manager call (path starts with /subscriptions/)."""
    data = None if body is None else json.dumps(body).encode()
    h = {"Authorization": "Bearer " + tokens.get(ARM), "Content-Type": "application/json"}
    status, out, _ = http(method, f"https://management.azure.com{path}?api-version={api_version}", data=data,
                          headers=h, ok=ok)
    return status, (json.loads(out) if out else None)

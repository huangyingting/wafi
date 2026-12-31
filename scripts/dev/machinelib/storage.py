"""The storage account: leases, records in blob metadata, job files, logs.

Everything goes through `az storage blob ... --auth-mode login` (the
account has shared keys disabled). Records (machines, slots, tickets) are
kept in blob metadata, so one list call reads all of them with their lease
states. A fake with the same interface backs the unit tests
(tests/fakes.py).
"""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field

from .azcli import AzError, Unavailable, az

CONTAINERS = ("slots", "machines", "tickets", "jobs", "cache", "usage", "persist")


class Conflict(Exception):
    """A condition failed: the blob exists, its lease is held by someone
    else, or its ETag changed."""


class NotFound(Exception):
    pass


@dataclass
class BlobInfo:
    name: str
    metadata: dict[str, str] = field(default_factory=dict)
    # Azure's lease state: available, leased, expired, breaking, broken.
    lease_state: str = "available"
    etag: str = ""
    size: int = 0
    last_modified: str = ""

    @property
    def leased(self) -> bool:
        return self.lease_state in ("leased", "breaking")


_CONFLICT = {"LeaseAlreadyPresent", "LeaseIdMismatchWithLeaseOperation", "LeaseIdMismatch",
             "LeaseNotPresentWithLeaseOperation", "LeaseNotPresent", "LeaseLost", "LeaseIdMissing",
             "LeaseIdMismatchWithBlobOperation", "BlobAlreadyExists", "ConditionNotMet",
             "LeaseIsBrokenAndCannotBeRenewed", "LeaseIsBreakingAndCannotBeAcquired"}
_NOT_FOUND = {"BlobNotFound", "ContainerNotFound", "ResourceNotFound"}
_DENIED = {"AuthorizationPermissionMismatch", "AuthorizationFailure", "AuthenticationFailed",
           "KeyBasedAuthenticationNotPermitted"}


def _meta(md) -> dict[str, str]:
    """Metadata names are case-insensitive in Azure, and come back in the
    case of whichever client wrote them: lower-case them (and an empty
    value may come back as null)."""
    return {k.lower(): v or "" for k, v in (md or {}).items()}


class AzBlobStore:
    def __init__(self, account: str, timeout: float = 60):
        self.account = account
        self.timeout = timeout

    def _az(self, *args: str, parse: bool = True):
        try:
            return az("storage", *args, "--account-name", self.account, "--auth-mode", "login",
                      timeout=self.timeout, parse=parse)
        except AzError as e:
            if e.code in _CONFLICT or "412" in e.stderr and "condition" in e.stderr.lower():
                raise Conflict(e.stderr) from None
            if e.code in _NOT_FOUND or "does not exist" in e.stderr:
                raise NotFound(e.stderr) from None
            if e.code in _DENIED:
                raise Unavailable(f"storage account {self.account}: access denied ({e.code}); "
                                  "run scripts/dev/machine doctor") from None
            raise

    def list(self, container: str, prefix: str = "") -> list[BlobInfo]:
        args = ["blob", "list", "-c", container, "--include", "m", "--num-results", "*"]
        if prefix:
            args += ["--prefix", prefix]
        try:
            out = self._az(*args) or []
        except NotFound:
            raise Unavailable(f"storage container {container} is missing in {self.account} "
                              "(infra/machines/setup.sh creates it)") from None
        blobs = []
        for b in out:
            p = b.get("properties") or {}
            lease = p.get("lease") or {}
            blobs.append(BlobInfo(
                name=b["name"], metadata=_meta(b.get("metadata")),
                lease_state=(lease.get("state") or "available").lower(),
                etag=p.get("etag") or "", size=p.get("contentLength") or 0,
                last_modified=p.get("lastModified") or ""))
        return blobs

    def show(self, container: str, name: str) -> BlobInfo:
        b = self._az("blob", "show", "-c", container, "-n", name)
        p = b.get("properties") or {}
        lease = p.get("lease") or {}
        return BlobInfo(name=name, metadata=_meta(b.get("metadata")),
                        lease_state=(lease.get("state") or "available").lower(),
                        etag=p.get("etag") or "", size=p.get("contentLength") or 0,
                        last_modified=p.get("lastModified") or "")

    def put(self, container: str, name: str, data: bytes = b"", metadata: dict | None = None,
            create_only: bool = False, lease_id: str | None = None, if_match: str | None = None) -> None:
        with tempfile.NamedTemporaryFile(prefix="machine-blob-") as f:
            f.write(data)
            f.flush()
            args = ["blob", "upload", "-c", container, "-n", name, "-f", f.name, "--no-progress"]
            if metadata:
                args += ["--metadata", *(f"{k}={v}" for k, v in metadata.items())]
            if create_only:
                args += ["--if-none-match", "*"]
            else:
                args += ["--overwrite", "true"]
            if lease_id:
                args += ["--lease-id", lease_id]
            if if_match:
                args += ["--if-match", if_match]
            self._az(*args, parse=False)

    def get(self, container: str, name: str, start: int | None = None, end: int | None = None) -> bytes:
        fd, path = tempfile.mkstemp(prefix="machine-blob-")
        os.close(fd)
        try:
            args = ["blob", "download", "-c", container, "-n", name, "-f", path, "--no-progress",
                    "--overwrite", "true"]
            if start is not None:
                # az ignores a start without an end; an end past the blob's
                # size is fine.
                end = start + (64 << 20) - 1 if end is None else end
                args += ["--start-range", str(start), "--end-range", str(end)]
            try:
                self._az(*args, parse=False)
            except AzError as e:
                # A start past the end: nothing new yet.
                if e.code == "InvalidRange" or "InvalidRange" in e.stderr or "416" in e.stderr:
                    return b""
                raise
            with open(path, "rb") as f:
                return f.read()
        finally:
            os.unlink(path)

    def set_metadata(self, container: str, name: str, metadata: dict, lease_id: str | None = None,
                     if_match: str | None = None) -> None:
        args = ["blob", "metadata", "update", "-c", container, "-n", name,
                "--metadata", *(f"{k}={v}" for k, v in metadata.items())]
        if lease_id:
            args += ["--lease-id", lease_id]
        if if_match:
            args += ["--if-match", if_match]
        self._az(*args, parse=False)

    def delete(self, container: str, name: str, lease_id: str | None = None) -> None:
        args = ["blob", "delete", "-c", container, "-n", name]
        if lease_id:
            args += ["--lease-id", lease_id]
        try:
            self._az(*args, parse=False)
        except NotFound:
            pass

    def lease_acquire(self, container: str, name: str, lease_id: str, seconds: int) -> bool:
        """True when this caller now holds the lease, False when someone
        else does."""
        try:
            self._az("blob", "lease", "acquire", "-c", container, "-b", name,
                     "--lease-duration", str(seconds), "--proposed-lease-id", lease_id, parse=False)
            return True
        except Conflict:
            return False

    def lease_renew(self, container: str, name: str, lease_id: str) -> bool:
        try:
            self._az("blob", "lease", "renew", "-c", container, "-b", name, "--lease-id", lease_id,
                     parse=False)
            return True
        except (Conflict, NotFound):
            return False

    def lease_release(self, container: str, name: str, lease_id: str) -> None:
        try:
            self._az("blob", "lease", "release", "-c", container, "-b", name, "--lease-id", lease_id,
                     parse=False)
        except (Conflict, NotFound):
            pass

    def lease_break(self, container: str, name: str) -> None:
        try:
            self._az("blob", "lease", "break", "-c", container, "-b", name, "--lease-break-period", "0",
                     parse=False)
        except (Conflict, NotFound):
            pass

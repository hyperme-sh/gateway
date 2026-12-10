"""One request's view of Plane-owned caller, tenant-cache and audit documents."""

from collections import OrderedDict
from dataclasses import asdict
from hashlib import sha256
import os
import time

import httpx
from pydantic import TypeAdapter

from hypermesh_gateway_service.errors import DoorError
from hypermesh_gateway_service.verbs import AuditOverride, CallerSession, RouterVerbStore, _CacheEntry

_CALLER = TypeAdapter(CallerSession)


class SharedSession(RouterVerbStore):
    def __init__(self, plane, tenant, subject):
        super().__init__(clock=time.time)
        self.plane = plane
        self.tenant = tenant
        self.subject = subject
        self.key = "caller-" + sha256(subject.encode()).hexdigest()
        self.revisions = {}

    async def load(self, kind):
        key = self.key if kind == "caller" else kind
        if key in self.revisions:
            return
        try:
            reply = await self.plane.read_router_document(self.tenant, key)
            data = reply["document"]
            if kind == "caller" and data:
                # JSONB sorts object keys. Preserve insertion order in lists on the wire.
                data = dict(data)
                for name in ("thoughts", "attachments"):
                    data[name] = OrderedDict(data[name])
                self._callers[(self.tenant, self.subject)] = _CALLER.validate_python(data)
            elif kind == "cache":
                self._cache[self.tenant] = OrderedDict(
                    (key, _CacheEntry(**row)) for key, row in data.get("entries", [])
                )
                self._purge_cache(self.tenant)
            elif kind == "audit":
                self._audit[self.tenant] = [AuditOverride(**row) for row in data.get("entries", [])]
            self.revisions[key] = reply["revision"]
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            raise DoorError(503, "Router session is unavailable.", "router_session_unavailable") from None

    async def save(self, kind):
        if kind == "caller":
            caller = self.caller(self.tenant, self.subject)
            data = _CALLER.dump_python(caller, mode="json")
            for name in ("thoughts", "attachments"):
                data[name] = list(data[name].items())
        elif kind == "cache":
            data = {"entries": [(k, asdict(v)) for k, v in self._cache[self.tenant].items()]}
        else:
            data = {"entries": [asdict(row) for row in self.audit_for(self.tenant)]}
        key = self.key if kind == "caller" else kind
        try:
            await self.plane.write_router_document(self.tenant, key, self.revisions[key], data)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (409, 413, 429):
                raise DoorError(exc.response.status_code, "Router state changed or reached its limit.",
                                "router_session_conflict" if exc.response.status_code == 409 else "router_session_limit") from None
            raise DoorError(503, "Router session is unavailable.", "router_session_unavailable") from None
        except httpx.HTTPError:
            raise DoorError(503, "Router session is unavailable.", "router_session_unavailable") from None


async def load_session(request, tenant, subject, *kinds):
    if not os.environ.get("GATEWAY_REPLICA_NAME"):
        return
    state = getattr(request.state, "shared_session", None)
    if state is None:
        state = SharedSession(request.app.state.control_plane, tenant, subject)
        request.state.shared_session = state
    for kind in kinds:
        await state.load(kind)

from uuid import uuid4

import pytest
import httpx

from hypermesh_gateway_service.errors import DoorError
from hypermesh_gateway_service.shared_sessions import SharedSession


class Documents:
    def __init__(self):
        self.rows = {}

    async def read_router_document(self, tenant, key):
        return self.rows.get((tenant, key), {"revision": None, "document": {}})

    async def write_router_document(self, tenant, key, revision, document):
        actual = await self.read_router_document(tenant, key)
        if actual["revision"] != revision:
            request = httpx.Request("PUT", "https://plane.test")
            raise httpx.HTTPStatusError("conflict", request=request, response=httpx.Response(409))
        self.rows[tenant, key] = {"revision": str(uuid4()), "document": document}


async def test_independent_replicas_read_the_same_prompt_and_preserve_conflicts():
    plane, tenant = Documents(), uuid4()
    first, second = (SharedSession(plane, tenant, "jwt:issuer:subject") for _ in range(2))
    await first.load("caller")
    await second.load("caller")
    session = first.caller(tenant, first.subject)
    session.system_append.append("original instructions")
    session.thoughts.update([("z", "first"), ("a", "second")])
    session.affinity = uuid4()
    await first.save("caller")
    second.caller(tenant, second.subject).style = "stale"
    with pytest.raises(DoorError) as conflict:
        await second.save("caller")
    assert conflict.value.status_code == 409
    third = SharedSession(plane, tenant, first.subject)
    await third.load("caller")
    restored = third.caller_existing(tenant, third.subject)
    assert restored.system_append == ["original instructions"]
    assert list(restored.thoughts.items()) == [("z", "first"), ("a", "second")]
    assert restored.affinity == session.affinity
    another = SharedSession(plane, tenant, "jwt:issuer:different")
    await another.load("caller")
    assert another.caller_existing(tenant, another.subject) is None


async def test_cache_sharing_preserves_tenant_and_owner_across_replicas():
    plane, tenant = Documents(), uuid4()
    first = SharedSession(plane, tenant, "owner")
    await first.load("cache")
    first.cache_put(tenant, first.subject, "name", "private", 60)
    await first.save("cache")
    second = SharedSession(plane, tenant, "other")
    await second.load("cache")
    assert second.visible_cache_keys(tenant, second.subject) == []
    writer = SharedSession(plane, tenant, first.subject)
    await writer.load("cache")
    writer.share_cache(tenant, first.subject, "name", shared=True)
    await writer.save("cache")
    reader = SharedSession(plane, tenant, second.subject)
    await reader.load("cache")
    assert reader.cache_get(tenant, second.subject, "name") == "private"
    foreign = SharedSession(plane, uuid4(), second.subject)
    await foreign.load("cache")
    assert foreign.visible_cache_keys(foreign.tenant, foreign.subject) == []

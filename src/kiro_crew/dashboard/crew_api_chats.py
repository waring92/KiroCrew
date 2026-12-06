"""``GET /v1/crew/chats``: the user's live dashboard chats on this Kiro Crew, as metadata.

Who it serves:

* A verified app credential whose grant holds the chat list scope
  (:data:`crew_api_chat_names.SCOPE`). Token auth has already judged the credential
  (scope, pause, revoke) before this handler runs (``crew_api_auth``). A grant whose
  record lacks the scope's terms (``local_authorization.CHATS_LIST_TERMS``) lists no
  chat. Its rows carry titles only while the grant's titles setting is on.
* The machine owner, with titles. A Shared Crew teammate and any other caller get
  ``403 owner_only``.

What it answers: the list envelope of ``ChatSummary`` rows built by
:mod:`crew_api_chat_rows`, newest first by default (``order``: ``desc`` or ``asc``),
paged by ``after`` (a chat id from an earlier page, which still pages when that chat
has closed since) and ``limit`` (1 to 100, default 20), plus ``instances``, one entry
per Kiro Crew the list covers. This gateway lists only its own chats, so ``instances``
holds this Kiro Crew alone and ``instance`` takes only its id: any other value is
``404 instance_not_found``, so an app cannot learn which other crews exist.

Every page carries one weak ``ETag`` of the whole list the caller may see, after
every filter, and a request whose ``If-None-Match`` names it is answered ``304`` with
no body: a client that polls pays one row build and no transfer while nothing changed.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from typing import Any, Final

from aiohttp import web

from kiro_crew.dashboard import crew_api_chat_rows, local_authorization
from kiro_crew.dashboard.conditional_get import is_not_modified, weak_content_etag
from kiro_crew.dashboard.crew_api_auth import OWNER_ONLY_PUBLIC_ROUTES
from kiro_crew.dashboard.crew_api_chat_names import PATH
from kiro_crew.dashboard.crew_api_errors import contract_error, request_id_for
from kiro_crew.dashboard.crew_api_grant_requests import _host_owner_refusal
from kiro_crew.dashboard.crew_api_owner import owner_route
from kiro_crew.dashboard.crew_api_scopes import CREDENTIAL_KEY

logger = logging.getLogger(__name__)

ROUTE_KEY: Final = ("GET", PATH)
#: The audit operation of a caller the owner gate judges.
OPERATION: Final = OWNER_ONLY_PUBLIC_ROUTES[PATH]
LIMIT_DEFAULT: Final = 20
LIMIT_MAX: Final = 100
#: How many titles the owner is shown before giving the scope.
SAMPLE_TITLES: Final = 3
#: The list carries personal data: a cache may keep it only for this caller, and must
#: ask again before reusing it.
_CACHE_CONTROL: Final = "private, no-cache"
#: The state of an ``instances`` entry this gateway read. An open set.
_INSTANCE_OK: Final = "ok"
#: Where each listed chat sits in the order, so a closed chat still pages.
_POSITIONS = crew_api_chat_rows.Positions()


class _Invalid(Exception):
    """A query value the contract does not allow."""


class _NoSuchInstance(Exception):
    """An ``instance`` value that names no Kiro Crew this list covers."""


def _limit(request: web.Request) -> int:
    raw = request.query.get("limit")
    if raw is None:
        return LIMIT_DEFAULT
    # At most three digits: a longer run is out of range whatever its value.
    if not (raw.isascii() and raw.isdigit() and len(raw) <= 3):
        raise _Invalid("limit must be a whole number from 1 to 100")
    value = int(raw)
    if not 1 <= value <= LIMIT_MAX:
        raise _Invalid("limit is out of range")
    return value


def _newest_first(request: web.Request) -> bool:
    order = request.query.get("order", "desc")
    if order not in ("asc", "desc"):
        raise _Invalid("order must be asc or desc")
    return order == "desc"


def _check_instances(request: web.Request, own: str) -> None:
    """Refuse an ``instance`` value that is empty or names another Kiro Crew."""
    for value in request.query.getall("instance", []):
        if not value:
            raise _Invalid("instance must not be empty")
        if value != own:
            raise _NoSuchInstance(value)


class _Context:
    """What one read needs from disk: this Kiro Crew's id, the id key, the
    owner's principal ids and model ids, and the caller's grant terms."""

    def __init__(self, grant_id: str | None, owner_id: str) -> None:
        from kiro_crew.dashboard.crew_api_instance import _instance_id
        from kiro_crew.dashboard.crew_api_models import usable_models
        from kiro_crew.dashboard.token_secret import _get_secret
        from kiro_crew.shared_crew.owner import owner_principal_ids
        from kiro_crew.shared_crew.preview import preview_enabled

        self.instance = _instance_id()
        # shortcut: no name for this Kiro Crew yet. The machine's host name can carry a
        # login and an internal domain, which the consent sentence does not name; a name
        # the owner chooses comes with the crew range.
        self.display_name = None
        self.key = crew_api_chat_rows.id_key(_get_secret())
        self.models = frozenset(row["id"] for row in usable_models())
        self.owner_ids = owner_principal_ids(owner_id)
        self.shared = preview_enabled()
        if grant_id is None:
            self.allowed, self.titles = True, True
        else:
            self.allowed, self.titles = (
                local_authorization.gateway_local_authorization().chat_list_access(grant_id)
            )

    def is_owner(self) -> Callable[[Any], bool]:
        from kiro_crew.shared_crew.contracts import PrincipalKind

        ids = self.owner_ids
        return lambda p: p.kind not in (PrincipalKind.UNKNOWN, PrincipalKind.SYSTEM) and (
            p.id in ids
        )


async def _rows(state: Any, ctx: _Context, *, titles: bool) -> list[dict[str, Any]]:
    """Every chat row the caller of *ctx* may see, oldest first."""
    from kiro_crew.dashboard.slot_list_pass import shared_slot_list

    if not ctx.allowed:
        return []
    # The app audience's rows: every credential redaction runs on them.
    source = await shared_slot_list(state, include_check_status=False, dashboard_user=False)
    # On the loop: the live slots are read where they change.
    return crew_api_chat_rows.build(
        source,
        state._slots,
        id_key_bytes=ctx.key,
        instance=ctx.instance,
        titles=titles,
        models=ctx.models,
        is_owner=ctx.is_owner(),
        shared=ctx.shared,
    )


async def sample_titles(app: web.Application) -> list[str]:
    """Up to :data:`SAMPLE_TITLES` titles of the newest chats the scope would list,
    redacted and clamped as an app would get them, for the owner's consent read. An
    empty list when the chats cannot be read."""
    state = app.get("state")
    if state is None:
        return []
    try:
        ctx = await asyncio.to_thread(_Context, None, str(getattr(state, "owner_id", "") or ""))
        rows = await _rows(state, ctx, titles=True)
    except Exception:
        logger.warning("Crew API chat list sample titles could not be read")
        return []
    titles = [row["title"] for row in reversed(rows) if row["title"]]
    return titles[:SAMPLE_TITLES]


async def _list_chats(request: web.Request) -> web.Response:
    request_id = request_id_for(request)
    credential = request.get(CREDENTIAL_KEY)
    if credential is None:
        # Not a verified app credential: only the machine owner lists the chats.
        denied = await _host_owner_refusal(request, OPERATION)
        if denied is not None:
            return denied
    grant_id = credential.grant_id if credential is not None else None
    state = request.app.get("state")
    try:
        limit = _limit(request)
        newest_first = _newest_first(request)
        if state is None:
            raise RuntimeError("no dashboard state")
        owner_id = str(getattr(state, "owner_id", "") or "")
        ctx = await asyncio.to_thread(_Context, grant_id, owner_id)
        _check_instances(request, ctx.instance)
        rows = await _rows(state, ctx, titles=ctx.titles)
        _POSITIONS.remember(rows)
        after = request.query.get("after")
        place = _POSITIONS.of(after) if after is not None else None
        if after is not None and place is None:
            raise _Invalid("after is not an id of this list")
        data, has_more = crew_api_chat_rows.page(
            rows, after=place, limit=limit, newest_first=newest_first
        )
    except _Invalid as invalid:
        return contract_error(400, "invalid_request", str(invalid), request_id)
    except _NoSuchInstance:
        return contract_error(
            404, "instance_not_found", "no Kiro Crew of this list has that id", request_id
        )
    except Exception:
        # No row text and no chat key is logged.
        logger.warning("Crew API chat list read failed")
        return contract_error(
            503, "instance_unavailable", "the chat list is unavailable", request_id
        )
    instances = [{"id": ctx.instance, "display_name": ctx.display_name, "state": _INSTANCE_OK}]
    # One validator for the whole list after every filter, whatever page is asked for.
    etag = weak_content_etag(
        json.dumps({"data": rows, "instances": instances}, sort_keys=True).encode("utf-8")
    )
    headers = {"ETag": etag, "Cache-Control": _CACHE_CONTROL}
    if is_not_modified(request, etag):
        return web.Response(status=304, headers=headers)
    body = {
        "object": "list",
        "data": data,
        "first_id": data[0]["id"] if data else None,
        "last_id": data[-1]["id"] if data else None,
        "has_more": has_more,
        "instances": instances,
    }
    return web.json_response(body, headers=headers)


#: GET /v1/crew/chats serves a verified app credential that holds the chat list scope.
#: Every other caller passes the owner gate, and the handler then asks for the machine
#: owner.
api_chats = owner_route(_list_chats, OPERATION, app_route=ROUTE_KEY)

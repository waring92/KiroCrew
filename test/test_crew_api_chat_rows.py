"""The chat row builder behind ``GET /v1/crew/chats``: one allowlist, one listing rule.

Rows come in as the sidebar's slot rows and leave as ``ChatSummary`` rows. These tests
pin what may leave (the allowlist equals the OpenAPI schema), which chats are never
listed, how ids are made, and how a list is paged.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator

from kiro_crew.dashboard import crew_api_chat_names as names
from kiro_crew.dashboard import crew_api_chat_rows as rows_mod
from kiro_crew.dashboard.state import NEW_SESSION_TITLE
from kiro_crew.shared_crew.contracts import (
    AttributionAvailability,
    Principal,
    PrincipalKind,
    SessionAttribution,
)
from kiro_crew.testing.synthetic_credentials import github_classic

_SPEC = Path(__file__).resolve().parents[1] / "docs/request-for-change/assets/crew-api"
_COMPONENTS = yaml.safe_load((_SPEC / "components.yaml").read_text(encoding="utf-8"))["components"]
KEY = b"k" * 32
OWNER = Principal(id="p_" + "a" * 32, kind=PrincipalKind.HUMAN)
TEAMMATE = Principal(id="p_" + "b" * 32, kind=PrincipalKind.HUMAN)
MODELS = frozenset({"kirocrew", "writer"})


def _is_owner(principal: Principal) -> bool:
    return principal.id == OWNER.id


def _slot(**fields: Any) -> SimpleNamespace:
    base = {
        "_pending_memory_mode": None,
        "_dashboard_card_exempt": False,
        "channel_origin": False,
        "linked_session_key": "",
        "_attribution": None,
    }
    return SimpleNamespace(**{**base, **fields})


def _row(key: str, **fields: Any) -> dict[str, Any]:
    base = {
        "key": key,
        "history_key": f"dashboard:{key}",
        "title": "Plan the week",
        "agent": "kirocrew",
        "memory_mode": "persistent",
        "app": "",
        "created": "2026-12-01T10:00:00+00:00",
        "last_turn_ts": "2026-12-01T10:05:00+00:00",
        "last_activity_ts": "2026-12-01T10:06:00",
        "running": False,
        "pending_approval": False,
        "needs_input": False,
        "has_options": False,
        "last_conv_role": "assistant",
        # Content a row must never carry.
        "last_message": "the secret plan",
        "prompt_preview": "the user's words",
        "options": ["yes", "no"],
        "project": "/home/someone/work",
    }
    return {**base, **fields}


def _build(rows: list[dict], slots: dict | None = None, **kw: Any) -> list[dict]:
    slots = slots if slots is not None else {row["key"]: _slot() for row in rows}
    return rows_mod.build(
        rows,
        slots,
        id_key_bytes=kw.pop("key", KEY),
        instance=kw.pop("instance", "inst-1"),
        titles=kw.pop("titles", True),
        models=kw.pop("models", MODELS),
        is_owner=_is_owner,
        shared=kw.pop("shared", False),
    )


def test_the_allowlist_is_the_schema() -> None:
    schema = _COMPONENTS["schemas"][names.SCHEMA]
    assert set(rows_mod.FIELDS) == set(schema["properties"]) == set(schema["required"])
    assert schema["additionalProperties"] is False
    assert schema["properties"]["object"]["const"] == names.OBJECT
    assert schema["properties"]["id"]["pattern"].startswith("^" + names.ID_PREFIX)
    assert schema["properties"]["title"]["maxLength"] == rows_mod.TITLE_MAX_CHARS
    assert list(schema["properties"]["status"]["examples"]) == list(rows_mod.STATUSES)


def test_a_row_carries_only_the_allowlist_and_validates() -> None:
    (row,) = _build([_row("chat-1")])
    assert list(row) == list(rows_mod.FIELDS)
    Draft202012Validator(
        {"$ref": f"#/components/schemas/{names.SCHEMA}", "components": _COMPONENTS}
    ).validate(row)
    text = repr(row)
    for content in ("the secret plan", "the user's words", "/home/someone", "chat-1"):
        assert content not in text
    assert row["created_at"] == 1796119200
    # A naive time is read as UTC, as the gateway reads its own transcript times.
    assert row["last_activity_at"] == 1796119560
    assert (row["object"], row["instance"], row["model"]) == ("chat", "inst-1", "kirocrew")
    assert (row["status"], row["last_speaker"], row["conductor"]) == ("idle", "agent", False)


@pytest.mark.parametrize(
    ("flags", "status"),
    [
        (
            {"pending_approval": True, "needs_input": True, "has_options": True, "running": True},
            "needs_approval",
        ),
        ({"needs_input": True, "has_options": True, "running": True}, "needs_input"),
        ({"has_options": True, "running": True}, "needs_choice"),
        ({"running": True}, "running"),
        ({}, "idle"),
    ],
)
def test_status_takes_the_first_that_holds(flags: dict, status: str) -> None:
    (row,) = _build([_row("c", **flags)])
    assert row["status"] == status


@pytest.mark.parametrize(
    ("role", "speaker"), [("user", "user"), ("assistant", "agent"), ("", None)]
)
def test_last_speaker(role: str, speaker: str | None) -> None:
    (row,) = _build([_row("c", last_conv_role=role)])
    assert row["last_speaker"] == speaker


def test_a_model_no_list_holds_is_null() -> None:
    (row,) = _build([_row("c", agent="retired-agent")])
    assert row["model"] is None


def test_a_title_is_redacted_then_clamped() -> None:
    secret = github_classic(seed=41)
    (row,) = _build([_row("c", title="x" * 70 + secret)])
    assert secret not in row["title"]
    assert len(row["title"]) <= rows_mod.TITLE_MAX_CHARS
    (hidden,) = _build([_row("c")], titles=False)
    assert hidden["title"] is None


def test_an_untitled_chat_has_a_null_title_not_the_placeholder() -> None:
    (row,) = _build([_row("c", title=NEW_SESSION_TITLE)])
    assert row["title"] is None


@pytest.mark.parametrize(
    ("row_fields", "slot_fields"),
    [
        ({"memory_mode": "incognito"}, {}),
        ({"memory_mode": "temporary"}, {}),
        ({"memory_mode": None}, {}),
        ({}, {"_pending_memory_mode": "incognito"}),
        ({"app": "some-app"}, {}),
        ({}, {"channel_origin": True}),
        ({}, {"linked_session_key": "slack:1700000000.000100"}),
        ({"slack_origin_channel": "C1"}, {}),
        ({}, {"_dashboard_card_exempt": True}),
        ({"history_key": ""}, {}),
    ],
)
def test_a_chat_that_must_not_be_listed_is_left_out(row_fields: dict, slot_fields: dict) -> None:
    row = _row("c", **row_fields)
    assert _build([row], {"c": _slot(**slot_fields)}) == []


def test_a_channel_shaped_key_is_left_out() -> None:
    row = _row("slack:1700000000.000100")
    assert _build([row]) == []


def test_a_row_without_its_live_slot_is_left_out() -> None:
    assert _build([_row("c")], {}) == []


def _recorded(creator: Principal) -> SessionAttribution:
    return SessionAttribution(creator=creator, availability=AttributionAvailability.RECORDED)


def test_shared_crew_lists_only_the_owners_recorded_chats() -> None:
    slots = {
        "mine": _slot(_attribution=_recorded(OWNER)),
        "theirs": _slot(_attribution=_recorded(TEAMMATE)),
        "legacy": _slot(_attribution=SessionAttribution.legacy()),
        "unstamped": _slot(),
    }
    rows = [_row(key) for key in slots]
    assert [r["id"] for r in _build(rows, slots, shared=True)] == [
        rows_mod.chat_id(KEY, "dashboard:mine")
    ]
    # Without Shared Crew only a teammate's recorded chat is left out.
    kept = _build(rows, slots, shared=False)
    assert rows_mod.chat_id(KEY, "dashboard:theirs") not in {r["id"] for r in kept}
    assert len(kept) == 3


def test_an_id_is_keyed_on_the_history_key_and_the_same_for_every_caller() -> None:
    first = _build([_row("chat-1", history_key="dashboard:abc")])[0]["id"]
    # The same chat back under another slot key after a restart: the same id.
    again = _build([_row("chat-7", history_key="dashboard:abc")])[0]["id"]
    assert first == again == rows_mod.chat_id(KEY, "dashboard:abc")
    assert first.startswith(names.ID_PREFIX) and len(first) == len(names.ID_PREFIX) + 32
    assert _build([_row("chat-1", history_key="dashboard:abc")], key=b"o" * 32)[0]["id"] != first


def test_a_parent_the_list_does_not_show_is_null() -> None:
    slots = {"parent": _slot(), "child": _slot(), "orphan": _slot(), "hidden": _slot()}
    rows = [
        _row("parent"),
        _row("child", parent={"key": "parent"}),
        _row("hidden", memory_mode="incognito"),
        _row("orphan", parent={"key": "hidden"}),
    ]
    by_key = {r["id"]: r for r in _build(rows, slots)}
    child = by_key[rows_mod.chat_id(KEY, "dashboard:child")]
    orphan = by_key[rows_mod.chat_id(KEY, "dashboard:orphan")]
    assert child["parent_id"] == rows_mod.chat_id(KEY, "dashboard:parent")
    assert orphan["parent_id"] is None


def _numbered(n: int) -> list[dict]:
    return [_row(f"c{i}", created=f"2026-12-01T10:{i:02d}:00+00:00") for i in range(n)]


def test_paging_newest_first_and_a_closed_chat_still_pages() -> None:
    rows = _build(_numbered(5))
    positions = rows_mod.Positions()
    positions.remember(rows)
    first, more = rows_mod.page(rows, after=None, limit=2, newest_first=True)
    assert [r["created_at"] for r in first] == [rows[4]["created_at"], rows[3]["created_at"]]
    assert more is True
    # The chat the page ended on closes before the next read.
    gone = first[-1]["id"]
    left = [r for r in rows if r["id"] != gone]
    second, more = rows_mod.page(left, after=positions.of(gone), limit=2, newest_first=True)
    assert [r["id"] for r in second] == [rows[2]["id"], rows[1]["id"]]
    assert more is True
    oldest, _ = rows_mod.page(rows, after=None, limit=1, newest_first=False)
    assert oldest == [rows[0]]


def test_positions_forget_the_oldest_past_the_bound(monkeypatch) -> None:
    monkeypatch.setattr(rows_mod.Positions, "MAX", 2)
    positions = rows_mod.Positions()
    rows = _build(_numbered(3))
    positions.remember(rows)
    assert positions.of(rows[0]["id"]) is None
    assert positions.of(rows[2]["id"]) == rows_mod.sort_key(rows[2])

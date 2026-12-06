"""Per-test resets of process-global ``kiro_crew.dashboard.crew_api_chats`` state.

Part of ``test/conftest.py``, which imports and re-binds these names so pytest registers
each fixture as the suite conftest's own; see the import block there. Plain module,
never collected.
"""

from __future__ import annotations

import sys

from conftest_guards import per_test_guard


@per_test_guard
def _reset_chat_list_positions():
    """No remembered chat list positions: ``crew_api_chats._POSITIONS`` keeps the place
    of every chat id the route listed, so an ``after`` naming one still pages. A later
    test on the same worker would accept an ``after`` it never listed itself. Cleared in
    place, only when the module is already imported."""

    def clear():
        module = sys.modules.get("kiro_crew.dashboard.crew_api_chats")
        if module is not None:
            module._POSITIONS.clear()

    clear()
    try:
        yield
    finally:
        clear()

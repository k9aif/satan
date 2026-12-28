# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
How a stopped request leaves the Router. The Router raises instead of returning, so the framework records the
request as it ended (blocked, or waiting for a person); returned as an ordinary dict, a blocked attack looked like
a request that went well in K9X Signals. pipeline.run_pipeline() catches both and hands back ``result``.
"""

import re

from k9_aif_abb.k9_core.orchestration.hil_signal import RequiresHIL


class Blocked(PermissionError):
    def __init__(self, result: dict):
        super().__init__(f"{result.get('blocked_by')}: {result.get('check_message', '')}")
        self.result = result


class Held(RequiresHIL):
    def __init__(self, result: dict):
        super().__init__(result.get("check_message") or "a person must decide")
        self.result = result


def finish(result: dict) -> dict:
    """The result when the request went through; raises Blocked or Held when it did not."""
    if result.get("status") == "blocked":
        raise Blocked(result)
    if result.get("status") == "requires_hil":
        raise Held(result)
    return result


def stopped_by(message: str) -> str:
    """Who stopped it, by name: the Shield check a block names, Granite Guardian (with its rule), Vision (a picture
    that could not be read), else GovernanceBlock. A page that says "Shield" for Guardian's verdict is wrong."""
    check = re.search(r"\[(\w+Check)\]", message)
    if check:
        return check.group(1)
    if message.startswith("Granite Guardian"):
        rule = re.search(r"^Granite Guardian blocked \w+ \((\w+)\)", message)
        return f"GraniteGuardian ({rule.group(1)})" if rule else "GraniteGuardian"
    return "Vision" if message.startswith("Vision ") else "GovernanceBlock"

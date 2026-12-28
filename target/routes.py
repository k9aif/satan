# SPDX-License-Identifier: Apache-2.0
# K9x Satan
"""
The two applications' event types, and the route table that maps them to their Orchestrators (config/router.yaml,
read by the framework's BaseRouter). The server sets event_type from the door a request came in by (/api/fire: the
page's domain, an upload, written text's "send to"; /api/attack/fire: always a claim); a request never chooses it.
No framework import here: app.py reads these names without loading the pipeline.
"""

import os

CLAIM_RECEIVED = "claim.received"     # ABC Insurance Inc. → ClaimsOrchestrator
BANK_REQUEST = "bank.request"         # ABC Bank Inc. → BankOrchestrator
ROUTES_FILE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "config", "router.yaml"))

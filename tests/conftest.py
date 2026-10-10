"""Test-wide setup.

The scan history is a real SQLite file under data/. Several tests call
``scan_history.clear()`` to start from a known state, which -- with the
default path -- deletes whatever the developer had actually scanned. Running
the suite should not destroy data, so the database is redirected to a
temporary file before ``src.api.main`` is imported and binds it.

This must run at collection time: ``scan_history = ScanHistory()`` executes on
import, and reads the path once.
"""

from __future__ import annotations

import os
import tempfile

_TEMP_DB = os.path.join(
    tempfile.mkdtemp(prefix="securecode-tests-"), "scan_history.db"
)
os.environ["SECURECODE_HISTORY_DB"] = _TEMP_DB

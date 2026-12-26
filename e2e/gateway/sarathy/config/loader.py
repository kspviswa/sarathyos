"""Stand-in for the gateway's ``sarathy.config.loader``.

``sarathy/sc/registry.py`` calls ``get_data_dir()`` only when no explicit
database path is given (the ``SC_REGISTRY_DB`` override is what the harness
uses). The real gateway resolves this from its own config tree; the fixture
needs the same one-line contract and nothing else, so it is reimplemented here
rather than dragging the gateway's config system along.

Resolution order: ``SARATHY_DATA_DIR`` → ``~/.sarathy``.
"""

from __future__ import annotations

import os
from pathlib import Path


def get_data_dir() -> Path:
    """Return the data directory the fixture should write under."""
    override = os.environ.get("SARATHY_DATA_DIR")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".sarathy"

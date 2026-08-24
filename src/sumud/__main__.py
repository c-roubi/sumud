"""Enable ``python -m sumud``."""

from __future__ import annotations

import sys

from sumud.cli import main

if __name__ == "__main__":
    sys.exit(main())

"""Entry point for FlareSuite Unified Local Web Dashboard.
Starts the local HTTP server on http://localhost:5080 and launches
the web dashboard automatically in the user's default browser.
"""

import sys
import os
from pathlib import Path

# Ensure root directory is in sys.path
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src import config_manager
from web.server import run_server, find_available_port


def main():
    cfg = config_manager.load_config()
    default_port = cfg.get("port", 5080)

    port = default_port
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        port = int(sys.argv[1])
    else:
        port = find_available_port(start_port=port)

    run_server(port=port, open_browser=True)


if __name__ == "__main__":
    main()


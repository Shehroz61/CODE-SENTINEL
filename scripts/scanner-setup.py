"""Standalone VSIX scanner setup. Its JSON output is separate from the scan RPC channel."""

import argparse
import json
from pathlib import Path
import sys
import zipfile

# Isolated mode excludes the script directory from imports. Allow only the
# companion library staged beside this trusted first-party entry point.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_tools as tools


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("operation", choices=("status", "install", "repair"))
    parser.add_argument("name", choices=tuple(tools.RELEASES))
    parser.add_argument("--wheelhouse", type=Path)
    args = parser.parse_args()
    roots = tools.workspace_roots()
    try:
        result = (tools.status(args.name, roots) if args.operation == "status" else
                  tools.install(args.name, roots, repair=args.operation == "repair", wheelhouse=args.wheelhouse))
    except (OSError, ValueError, tools.SetupError, zipfile.BadZipFile) as error:
        result = {"name": args.name, "state": "failed", "source": None, "version": None,
                  "detail": str(error) if isinstance(error, tools.SetupError) else
                  "Could not stage the scanner. Check the download, disk space, and offline wheelhouse."}
    print(json.dumps(result))


if __name__ == "__main__":
    main()

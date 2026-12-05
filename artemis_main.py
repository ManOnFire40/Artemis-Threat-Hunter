"""PyInstaller entry point (kept outside the package so the package dir is not the script dir)."""
from artemis.__main__ import main

if __name__ == "__main__":
    raise SystemExit(main())

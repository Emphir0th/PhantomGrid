"""Allow `python -m miguan` execution."""

from miguan.main import main

if __name__ == "__main__":
    raise SystemExit(main())

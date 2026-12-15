"""Allow running `python -m pii_redact_gate`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())

"""Shared paths for the tests. Works when starter/ is inside the kit and after
you move its contents to the root of your repository."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DATA = Path(__file__).resolve().parent / "data"
KIT = next((d for d in [ROOT, *ROOT.parents] if (d / "sboms").is_dir() and (d / "advisories").is_dir()), None)

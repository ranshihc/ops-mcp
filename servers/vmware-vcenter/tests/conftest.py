import sys
from pathlib import Path

# the fake source next to the tests, and the shared test helpers
here = Path(__file__).resolve().parent
sys.path.insert(0, str(here))
sys.path.insert(0, str(here.parents[2] / 'shared-py' / 'tests'))

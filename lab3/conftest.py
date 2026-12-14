"""A tesztek importálhassák a lab3 `common` csomagját és a lab2 blockcipher-t."""
import os
import sys

_LAB3 = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_LAB3)
for _p in (_LAB3, os.path.join(_ROOT, "blockcipher")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

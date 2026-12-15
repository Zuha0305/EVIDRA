"""LANL account history, applicable only to this anonymized LANL collection."""
import json
from functools import lru_cache
from pathlib import Path

PROFILE = Path(__file__).resolve().parents[2] / "AI_Model/models/lanl_profile.json"
CUTOFF = 86400


@lru_cache(maxsize=1)
def account_sources():
    return {user: frozenset(sources) for user, sources in json.loads(PROFILE.read_text()).items()}


def unfamiliar_source(seconds, user, source, outcome):
    if seconds < CUTOFF or outcome != "Success" or not source or source == "?":
        return False
    known = account_sources().get(user)
    return known is not None and source not in known


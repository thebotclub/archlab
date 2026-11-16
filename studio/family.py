"""Family linking at project creation (review H6): a new hypothesis that resembles an earlier project must
be linked to that project's family or explicitly declared unrelated, with a reason. This stops re-posing a
claim in a fresh family until it passes.

Score = max(difflib ratio on normalized text, Jaccard on content-word sets), against each earlier
project's hypothesis and title. Pure functions; the caller supplies the project rows."""
import re
from difflib import SequenceMatcher

THRESHOLD = 0.45
_SEQ_CHARS = 2000  # bound SequenceMatcher's quadratic worst case on 8000-char hypotheses

STOPWORDS = frozenset("""
a about above after again against all also an and any are as at be because been before being below between both
but by can could did do does doing down during each few for from further had has have having he her here hers
him his how i if in into is it its itself just more most my no nor not now of off on once only or other our out
over own same she should so some such than that the their them then there these they this those through to too
under until up very was we were what when where which while who whom why will with would you your yes
we'll it's i'm there's using use used show shows shown claim claims hypothesis believe think whether
""".split())


def normalize(text: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).split())


def content_words(text: str) -> set[str]:
    return {w for w in normalize(text).split() if len(w) >= 3 and w not in STOPWORDS}


def jaccard(a: set[str], b: set[str]) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def similarity(a: str, b: str) -> float:
    na, nb = normalize(a), normalize(b)
    if not na or not nb:
        return 0.0
    seq = SequenceMatcher(None, na[:_SEQ_CHARS], nb[:_SEQ_CHARS]).ratio()
    return max(seq, jaccard(content_words(a), content_words(b)))


def candidates(hypothesis: str, projects: list[dict], threshold: float = THRESHOLD) -> list[dict]:
    """projects: rows with id, title, hypothesis (and optionally family_id, verdict). Returns the ones scoring
    >= threshold against the new hypothesis, best first: [{id, title, family_id, verdict, score}]."""
    out = []
    for p in projects:
        score = max(similarity(hypothesis, p.get("hypothesis") or ""), similarity(hypothesis, p.get("title") or ""))
        if score >= threshold:
            out.append({"id": p["id"], "title": p.get("title") or "", "family_id": p.get("family_id"),
                        "verdict": p.get("verdict"), "score": round(score, 3)})
    return sorted(out, key=lambda c: (-c["score"], c["id"]))

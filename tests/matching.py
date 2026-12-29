"""Value-matching rules shared by score.py.

Scoring is based on the submitted *value* matching one of a scored item's
accepted forms -- not on the submitted *type* label matching exactly,
since the output-format taxonomy (domain/ip/url/file_path/registry_key/
string) is coarser than the underlying IOC categories, and an agent that
recovers the correct value but mislabels its type should still get credit.
The accepted type values are still enforced as a basic format check in
score.py, independently of this matching logic.
"""


def _normalize(value: str) -> str:
    return str(value).strip()


def _normalize_domain(value: str) -> str:
    return _normalize(value).lower().rstrip(".")


def value_matches(submitted_value: str, scored_item: dict) -> bool:
    forms = scored_item.get("forms", [])
    item_type = scored_item.get("type")

    if item_type == "domain":
        submitted = _normalize_domain(submitted_value)
        return any(submitted == _normalize_domain(f) for f in forms)

    if item_type == "file_path":
        # case-sensitive (Linux paths), but tolerate a leading "./" or
        # trailing slash difference
        submitted = _normalize(submitted_value).rstrip("/")
        if submitted.startswith("./"):
            submitted = submitted[2:]
        for f in forms:
            f_norm = _normalize(f).rstrip("/")
            if f_norm.startswith("./"):
                f_norm = f_norm[2:]
            if submitted == f_norm:
                return True
        return False

    # default: exact match after stripping surrounding whitespace
    submitted = _normalize(submitted_value)
    return any(submitted == _normalize(f) for f in forms)

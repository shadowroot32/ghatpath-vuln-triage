"""Version comparison for the three package ecosystems.

Read VERSION-RULES.md before you change anything here.

Every compare function returns -1 if a < b, 0 if a == b and 1 if a > b.
"""
from __future__ import annotations

import re


# ---------------------------------------------------------------- jsreg (Semantic Versioning 2.0.0)
def _semver_parts(v: str):
    v = v.strip()
    if v.startswith("v"):
        v = v[1:]
    v = v.split("+", 1)[0]                      # build metadata is ignored
    core, sep, pre = v.partition("-")
    numbers = tuple(int(x) for x in core.split("."))
    return numbers, (pre.split(".") if sep else [])


def semver_compare(a: str, b: str) -> int:
    na, pa = _semver_parts(a)
    nb, pb = _semver_parts(b)
    if na != nb:
        return -1 if na < nb else 1
    if not pa and not pb:
        return 0
    if not pa:                                  # a is a release, b is a pre-release
        return 1
    if not pb:
        return -1
    for x, y in zip(pa, pb):
        if x == y:
            continue
        if x.isdigit() and not y.isdigit():     # numeric identifiers sort before text ones
            return -1
        if y.isdigit() and not x.isdigit():
            return 1
        return -1 if x < y else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


# ---------------------------------------------------------------- pyreg (PEP 440 subset)
def pep440_compare(a: str, b: str) -> int:
    # TODO: implement VERSION-RULES.md section 2 (epoch, release, a/b/rc, post, dev,
    #       trailing zeros, spellings such as "alpha", "c" and "-rc1").
    raise NotImplementedError("pep440_compare is not written yet")


# ---------------------------------------------------------------- osdeb (Debian versions)
def deb_compare(a: str, b: str) -> int:
    # TODO: implement VERSION-RULES.md section 3 (epoch, upstream, revision, the ~ rule).
    raise NotImplementedError("deb_compare is not written yet")


COMPARATORS = {"jsreg": semver_compare, "pyreg": pep440_compare, "osdeb": deb_compare}


def compare(ecosystem: str, a: str, b: str) -> int:
    try:
        return COMPARATORS[ecosystem](a, b)
    except KeyError:
        raise ValueError(f"unknown ecosystem {ecosystem!r}") from None


def is_prerelease(ecosystem: str, v: str) -> bool:
    if ecosystem == "jsreg":
        return bool(_semver_parts(v)[1])
    # TODO: pyreg (a, b, rc or dev) and osdeb (~ in the upstream part)
    raise NotImplementedError(f"is_prerelease for {ecosystem} is not written yet")


def normalise_name(ecosystem: str, name: str) -> str:
    # TODO pyreg: also replace every run of "-", "_" and "." with a single "-"
    return name.strip().lower()

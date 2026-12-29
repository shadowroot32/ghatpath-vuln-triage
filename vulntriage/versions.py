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
        x_num, y_num = x.isdigit(), y.isdigit()
        if x_num and y_num:                     # keduanya angka -> bandingkan sebagai int
            ix, iy = int(x), int(y)
            if ix != iy:
                return -1 if ix < iy else 1
            continue
        if x_num and not y_num:                 # numeric identifiers sort before text ones
            return -1
        if y_num and not x_num:
            return 1
        return -1 if x < y else 1
    if len(pa) == len(pb):
        return 0
    return -1 if len(pa) < len(pb) else 1


# ---------------------------------------------------------------- pyreg (PEP 440 subset)
_PEP440_RE = re.compile(
    r"^\s*(?:(?P<epoch>\d+)!)?"
    r"(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>alpha|beta|rc|a|b|c)[-_.]?(?P<pre_n>\d+))?"
    r"(?:[-_.]?post[-_.]?(?P<post_n>\d+))?"
    r"(?:[-_.]?dev[-_.]?(?P<dev_n>\d+))?\s*$",
    re.IGNORECASE,
)
_PRE_MAP = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2}
_INF = float("inf")


def _pep440_match(v: str) -> re.Match:
    m = _PEP440_RE.match(v)
    if not m:
        raise ValueError(f"invalid pyreg version: {v!r}")
    return m


def _pep440_key(v: str):
    m = _pep440_match(v)
    epoch = int(m.group("epoch") or 0)
    rel = [int(x) for x in m.group("release").split(".")]
    while len(rel) > 1 and rel[-1] == 0:
        rel.pop()
    pre_l = m.group("pre_l")
    pre_n = m.group("pre_n")
    post_n = m.group("post_n")
    dev_n = m.group("dev_n")

    if pre_l is None and post_n is None and dev_n is not None:
        pre_key = (-1, 0)
    elif pre_l is None:
        pre_key = (3, 0)
    else:
        pre_key = (_PRE_MAP[pre_l.lower()], int(pre_n))

    post_key = -1 if post_n is None else int(post_n)
    dev_key = _INF if dev_n is None else int(dev_n)
    return (epoch, tuple(rel), pre_key, post_key, dev_key)


def pep440_compare(a: str, b: str) -> int:
    ka, kb = _pep440_key(a), _pep440_key(b)
    return -1 if ka < kb else (1 if ka > kb else 0)


# ---------------------------------------------------------------- osdeb (Debian versions)
def _deb_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    if ":" in v:
        ep_s, rest = v.split(":", 1)
        epoch = int(ep_s)
    else:
        epoch, rest = 0, v
    if "-" in rest:
        upstream, rev = rest.rsplit("-", 1)
    else:
        upstream, rev = rest, "0"
    return epoch, upstream, rev


def _deb_char_order(c: str) -> int:
    if c == "~":
        return -1
    if c == "":
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _deb_cmp_part(a: str, b: str) -> int:
    ia, ib = 0, 0
    la, lb = len(a), len(b)
    while ia < la or ib < lb:
        sa = ia
        while ia < la and not a[ia].isdigit():
            ia += 1
        sb = ib
        while ib < lb and not b[ib].isdigit():
            ib += 1
        nda, ndb = a[sa:ia], b[sb:ib]
        for k in range(max(len(nda), len(ndb))):
            ca = nda[k] if k < len(nda) else ""
            cb = ndb[k] if k < len(ndb) else ""
            oa, ob = _deb_char_order(ca), _deb_char_order(cb)
            if oa != ob:
                return -1 if oa < ob else 1

        sa = ia
        while ia < la and a[ia].isdigit():
            ia += 1
        sb = ib
        while ib < lb and b[ib].isdigit():
            ib += 1
        da = int(a[sa:ia]) if ia > sa else 0
        db = int(b[sb:ib]) if ib > sb else 0
        if da != db:
            return -1 if da < db else 1
    return 0


def deb_compare(a: str, b: str) -> int:
    ea, ua, ra = _deb_split(a)
    eb, ub, rb = _deb_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _deb_cmp_part(ua, ub)
    if c != 0:
        return c
    return _deb_cmp_part(ra, rb)


COMPARATORS = {"jsreg": semver_compare, "pyreg": pep440_compare, "osdeb": deb_compare}


def compare(ecosystem: str, a: str, b: str) -> int:
    try:
        return COMPARATORS[ecosystem](a, b)
    except KeyError:
        raise ValueError(f"unknown ecosystem {ecosystem!r}") from None


def is_prerelease(ecosystem: str, v: str) -> bool:
    if ecosystem == "jsreg":
        return bool(_semver_parts(v)[1])
    if ecosystem == "pyreg":
        m = _pep440_match(v)
        return (m.group("pre_l") is not None) or (m.group("dev_n") is not None)
    if ecosystem == "osdeb":
        _, upstream, _ = _deb_split(v)
        return "~" in upstream
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def normalise_name(ecosystem: str, name: str) -> str:
    n = name.strip().lower()
    if ecosystem == "pyreg":
        return re.sub(r"[-_.]+", "-", n)
    return n
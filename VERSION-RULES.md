# Version rules

The three package ecosystems in this kit are **invented for the exercise**, but each one copies the rules of a real ecosystem exactly:

| Ecosystem in this kit | Behaves like | purl type |
| --- | --- | --- |
| `jsreg` | npm packages, Semantic Versioning 2.0.0 | `pkg:jsreg/...` |
| `pyreg` | Python packages, a subset of PEP 440 | `pkg:pyreg/...` |
| `osdeb` | Debian operating-system packages (dpkg rules) | `pkg:osdeb/...` |

`starter/tests/data/version_vectors.csv` has 63 worked comparisons (column `expected` is -1 if `a` < `b`, 0 if equal, 1 if `a` > `b`). The starter tests already use it.

---

## 1. `jsreg` — Semantic Versioning

Form: `MAJOR.MINOR.PATCH`, then an optional `-PRERELEASE`, then optional `+BUILD`.

1. Some SBOMs write a leading `v` (`v1.9.4`). Ignore it.
2. Ignore `+BUILD` completely, for ordering **and** for equality: `2.1.0+build.77` equals `2.1.0`.
3. Compare `MAJOR`, `MINOR` and `PATCH` as **numbers**: `1.10.0` is higher than `1.9.4`.
4. A version with a pre-release is **lower** than the same version without one: `2.4.0-rc.2` < `2.4.0`.
5. To compare two pre-releases, split them on `.` and compare the parts from left to right:
   - parts made only of digits are compared as **numbers** (`beta.10` > `beta.9`);
   - other parts are compared as text, in ASCII order;
   - a numeric part is always lower than a text part;
   - if every part is equal, the version with **more** parts is higher.

Example order: `1.0.0-alpha` < `1.0.0-alpha.1` < `1.0.0-alpha.beta` < `1.0.0-beta` < `1.0.0-beta.2` < `1.0.0-beta.11` < `1.0.0-rc.1` < `1.0.0`.

**Pre-release (for the upgrade plan):** any `jsreg` version with a `-PRERELEASE` part.

## 2. `pyreg` — PEP 440 subset

Form: `[EPOCH!]RELEASE[PRE][.postN][.devN]`, not case-sensitive.

1. `RELEASE` is one or more numbers separated by dots. **Trailing zeros do not matter**: `2.0` equals `2.0.0`, and `1.10` is higher than `1.9.1`.
2. `PRE` is `a`, `b` or `rc` followed by a number. Also accept `alpha` (= `a`), `beta` (= `b`) and `c` (= `rc`), with an optional `.` or `-` before it: `3.1-rc1`, `3.1.rc1` and `3.1rc1` are the same.
3. `.postN` is a post-release. `.devN` is a development release.
4. For the same `RELEASE`, the order is:
   `X.devN` < `X.aN` < `X.bN` < `X.rcN` < `X` < `X.postN`.
   A `.devN` attached to a pre-release or post-release sorts just before that pre- or post-release (`1.4.post1.dev2` < `1.4.post1`).
5. `EPOCH` is a whole number followed by `!`. Missing means 0. A higher epoch always wins.

A sort key that implements this order: `(epoch, release with trailing zeros removed, pre_key, post_key, dev_key)` where
- `pre_key` = lowest possible value if the version has `.dev` but no pre-release and no post-release; highest possible value if it has no pre-release; otherwise (`a`=0 / `b`=1 / `rc`=2, number);
- `post_key` = lowest possible value if there is no post-release, otherwise its number;
- `dev_key` = highest possible value if there is no dev release, otherwise its number.

**Package names:** compare after lower-casing and replacing every run of `-`, `_` and `.` with a single `-`. `Rin_Socket.Utils` is the package `rin-socket-utils`.

**Pre-release (for the upgrade plan):** any `pyreg` version with `a`, `b`, `rc` or `.dev`.

## 3. `osdeb` — Debian package versions

Form: `[EPOCH:]UPSTREAM[-REVISION]`. The revision is everything after the **last** `-`. A missing revision counts as `0`. A missing epoch counts as `0`.

1. Compare the epochs as numbers. A higher epoch always wins: `1:2.4.1-3` > `2.6.0-1`.
2. If they are equal, compare `UPSTREAM`, then `REVISION`, both with this algorithm:
   - Repeat until both strings are used up:
     1. Take the leading **non-digit** part of each string (it may be empty) and compare them character by character, using this order: `~` comes first (before everything, even the end of the string), then the end of the string, then letters (ASCII order), then every other character (ASCII order).
     2. Take the leading **digit** part of each string and compare them as numbers (an empty part is 0).
3. Examples: `2.6.0~rc1-1` < `2.6.0-1`; `1.9-3` < `1.10-1`; `1.2.13-2` < `1.2.13-2+deb12u1` < `1.2.13-2+deb12u2` < `1.2.13-3`.

In a purl, the `:` of the epoch is written `%3A`: `pkg:osdeb/osbase/lumssh-client@1%3A8.4p1-5?arch=amd64&distro=bookworm` is version `1:8.4p1-5`. The part after `?` is qualifiers, not version.

**Pre-release (for the upgrade plan):** any `osdeb` version whose upstream part contains `~`.

## 4. Equality

Two versions are equal when your comparison returns 0, even if they are written differently (`2.0` and `2.0.0` in `pyreg`, `2.1.0` and `2.1.0+build.77` in `jsreg`).

## 5. Ranges in the advisory feeds

Both feeds describe affected versions with **ranges** (the OPA feed calls them `events`; each row of `sec-bulletins.csv` is one range):

- `introduced: "0"` means "from the very first version".
- A version `v` is affected by a range when `introduced <= v` and
  - `v < fixed` (the fixed version is **not** affected), or
  - `v <= last_affected` (the last affected version **is** affected), or
  - the range has neither: every version from `introduced` on is affected.
- An OPA advisory can also list exact `versions`. Those versions are affected too.
- An advisory affects a component only when the **ecosystem** and the (normalised) **package name** both match.

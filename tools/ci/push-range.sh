#!/bin/sh
# Prints the revision range a CI run must scan, for `gitleaks git --log-opts`
# and `leakscan.py --range`.
#
#   pull_request                     BASE..HEAD of the pull request
#   push, BEFORE an ancestor of SHA  BEFORE..SHA (the commits this push added)
#   push to a new branch, a forced
#   push, or anything unexpected     SHA (the whole history reachable from it)
#
# With --approved-from it prints instead the commit whose history counts as
# published for `leakscan.py --approved-only --approved-from`: DEPLOYED (the
# commit Pages last deployed, from tools/ci/pages-deployed.py) when it is the
# full name of a commit in this clone, and nothing otherwise.  The same for
# every event and every ref: a push to main, to another branch or of a tag, a
# pull request, a manual run, the sweep and the Pages build (README, D-S01-1,
# D-S01-7, D-S01-10).
#
# Never BEFORE, SHA, PR_BASE or origin/main.  Each may hold a vendor listing
# that no check ever passed: a push made with --no-verify that every check
# refused is still the previous tip of its branch (BEFORE of the next push),
# the base of a pull request opened on top of it, and on main if it was
# pushed there.  What Pages deployed has passed the whole build.  An empty
# DEPLOYED approves nothing, which only refuses more.
#
# Inputs come from the environment, never from interpolated expressions:
# EVENT, BEFORE, SHA, PR_BASE, PR_HEAD, DEPLOYED.
set -eu

is_oid() {
    case "$1" in
        "" | *[!0-9a-f]*) return 1 ;;
    esac
    case "${#1}" in
        40 | 64) ;;
        *) return 1 ;;  # an abbreviation is not the name of a commit
    esac
    case "$1" in
        *[!0]*) return 0 ;;
    esac
    return 1  # all zeros: no previous commit
}

if [ "${1:-}" = --approved-from ]; then
    if is_oid "${DEPLOYED:-}" && git cat-file -e "$DEPLOYED^{commit}" 2>/dev/null; then
        echo "$DEPLOYED"
    fi
elif [ -n "${1:-}" ]; then
    echo "push-range.sh: unknown option '$1'" >&2
    exit 2
elif [ "${EVENT:-}" = pull_request ] && is_oid "${PR_BASE:-}" && is_oid "${PR_HEAD:-}"; then
    echo "$PR_BASE..$PR_HEAD"
elif is_oid "${BEFORE:-}" \
    && git cat-file -e "$BEFORE^{commit}" 2>/dev/null \
    && git merge-base --is-ancestor "$BEFORE" "$SHA"; then
    echo "$BEFORE..$SHA"
else
    echo "$SHA"
fi

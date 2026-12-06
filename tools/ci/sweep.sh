#!/bin/sh
# The scheduled sweep (sweep.yml): scans every ref the remote has, whatever
# pushes created them.
#
# GitHub creates no push event for tags when more than three are pushed at
# once, and none for a push whose head commit message asks to skip CI, so the
# push-triggered job never sees such refs.  The sweep reads them from a clone
# made the way actions/checkout makes one with fetch-depth 0 (every branch as
# refs/remotes/origin/*, every tag as refs/tags/*):
#
#   0. every ref origin has (`git ls-remote origin`): HEAD, refs/heads/*,
#      refs/tags/* (and their peeled ^{} lines), refs/pull/<n>/head and
#      refs/pull/<n>/merge (GitHub's pull request refs) and nothing else.
#      Any other ref (refs/notes/*, a backup ref pushed by `git push
#      --mirror`, refs/changes/*, ...) fails the sweep, named: nothing below
#      would scan it.
#   1. every branch's whole history: leakscan.py --range <branch> ...
#   2. every tag: leakscan.py --range <tag> --exclude-remote origin, so each
#      tag object of the chain has its message scanned, a tag that names a
#      blob or a tree is refused, and the commits a tag brings that no branch
#      has are scanned too.
#   3. every pull request head, fetched as refs/leakscan/pull/<n>/head (not
#      under refs/remotes/origin, so --exclude-remote does not skip it): its
#      commits that no branch has, which a pull request from a fork brings.
#      A merge ref is GitHub's merge of a head into its base and holds
#      nothing else.  A head origin lists but this clone cannot fetch fails
#      the sweep.
#
# Vendor listings count only from what Pages last deployed (DEPLOYED, from
# tools/ci/pages-deployed.py; nothing when it is empty or not a commit here),
# as everywhere else: `push-range.sh --approved-from`.
#
# Inputs come from the environment: DEPLOYED, and PYTHON (default python).
# Exit status: 0 when every scan is clean, 1 otherwise.
set -eu

python="${PYTHON:-python}"
here=$(dirname "$0")

# --approved-only states the rule; no range below has a base to drop (each is
# a whole history, and a commit --exclude-remote skips approves nothing).
set -- --approved-only
for rev in $(sh "$here/push-range.sh" --approved-from); do
    set -- "$@" --approved-from "$rev"
done

status=0

pulls=""
if advertised=$(git ls-remote origin); then
    unexpected=$(printf '%s\n' "$advertised" | awk -F '\t' '
        NF == 0 { next }
        $2 == "HEAD" { next }
        $2 ~ /^refs\/(heads|tags)\// { next }
        $2 ~ /^refs\/pull\/[0-9]+\/(head|merge)$/ { next }
        { print $2 }')
    for ref in $unexpected; do
        echo "sweep: origin has $ref, outside refs/heads/, refs/tags/ and refs/pull/<n>/(head|merge); this sweep does not scan it" >&2
        status=1
    done
    pulls=$(printf '%s\n' "$advertised" | awk -F '\t' '$2 ~ /^refs\/pull\/[0-9]+\/head$/ { print $2 }')
else
    echo "sweep: git ls-remote origin failed; the refs origin has are unknown" >&2
    status=1
fi

branches=$(git for-each-ref --format='%(refname)' refs/remotes/origin)
for ref in $branches; do
    if [ "$ref" = refs/remotes/origin/HEAD ]; then
        continue  # a symbolic ref to the default branch, scanned under its own name
    fi
    echo "sweep: $ref, every commit in its history"
    "$python" "$here/../leakscan.py" --range "$ref" "$@" || status=1
done
tags=$(git for-each-ref --format='%(refname)' refs/tags)
for ref in $tags; do
    echo "sweep: $ref, its tag chain and any commit no branch has"
    "$python" "$here/../leakscan.py" --range "$ref" --exclude-remote origin "$@" || status=1
done
if [ -n "$pulls" ] && ! git fetch -q --no-tags --force origin "+refs/pull/*/head:refs/leakscan/pull/*/head"; then
    echo "sweep: the pull request heads could not be fetched" >&2
    status=1
fi
for ref in $pulls; do
    fetched="refs/leakscan/${ref#refs/}"
    if ! git rev-parse -q --verify "$fetched" >/dev/null; then
        echo "sweep: origin has $ref, but this clone could not fetch it" >&2
        status=1
        continue
    fi
    echo "sweep: $ref, every commit no branch has"
    "$python" "$here/../leakscan.py" --range "$fetched" --exclude-remote origin "$@" || status=1
done
if [ -z "$branches" ]; then
    echo "sweep: no branch in this clone; is it a fetch-depth 0 checkout?" >&2
    status=1
fi
exit "$status"

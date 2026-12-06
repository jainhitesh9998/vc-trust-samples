#!/bin/sh
# Fails unless this clone runs the leak-guard hooks (S-01, finding m6).
#
# The hooks are the local half of invariant I3, and git only runs them when
# core.hooksPath points at .githooks.  tools/publish.py (S-02) calls this
# before it writes anything, so a clone without the hooks cannot publish:
#
#     sh tools/check-hooks.sh
#
# Exit status: 0 the hooks are active, 1 they are not (the message says how to
# fix it), 2 not inside a git work tree.
set -eu

root=$(git rev-parse --show-toplevel 2>/dev/null) || {
    echo "check-hooks: not inside a git work tree" >&2
    exit 2
}

configured=$(git -C "$root" config --get core.hooksPath 2>/dev/null || true)
case "$configured" in
    "") resolved="" ;;
    /*) resolved="$configured" ;;
    *) resolved="$root/$configured" ;;
esac
expected="$root/.githooks"

if [ -z "$resolved" ] || [ ! -d "$resolved" ] \
    || [ "$(cd "$resolved" && pwd -P)" != "$(cd "$expected" && pwd -P)" ]; then
    echo "check-hooks: core.hooksPath is '${configured:-unset}', not .githooks; run:" >&2
    echo "    git -C \"$root\" config core.hooksPath .githooks" >&2
    exit 1
fi

for hook in pre-commit pre-merge-commit pre-push; do
    if [ ! -f "$expected/$hook" ] || [ ! -x "$expected/$hook" ]; then
        echo "check-hooks: .githooks/$hook is missing or not executable" >&2
        exit 1
    fi
done
echo "check-hooks: leak-guard hooks active (core.hooksPath = $configured)"

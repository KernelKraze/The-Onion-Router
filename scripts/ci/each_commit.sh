#!/bin/bash
# Check that every commit of a branch stands alone: each one builds and passes
# the tests, and the branch still builds after reverting any one of them, or
# two if a later commit builds on it.
# Also run the branch's tests on the code it started from, to see whether they
# notice the bugs.
#
# Usage: each_commit.sh BASE, in a configured checkout without local changes.
# LOGS is the directory for the output of each build and test.

set -u

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "each_commit.sh: the checkout has local changes" >&2
  exit 2
fi
tip=$(git rev-parse HEAD)
base=$(git merge-base "$1" "$tip") || exit 2
commits=$(git rev-list --reverse "$base..$tip")
if [ -z "$commits" ]; then
  echo "each_commit.sh: no commits after $base" >&2
  exit 2
fi

make=${MAKE:-make}
logs=${LOGS:-$(mktemp -d)}
mkdir -p "$logs"
table=$logs/table.md
status=0

# $make may carry arguments, so it is not quoted. The tests need a second
# call: automake's dependency files collide when "all" builds them as well.
build() {
  local tests="src/test/test src/test/test_workqueue"
  if [ -e src/test/test_workqueue_shutdown.c ]; then
    tests="$tests src/test/test_workqueue_shutdown"
  fi
  # shellcheck disable=SC2086
  $make all > "$logs/$1.build" 2>&1 && $make $tests >> "$logs/$1.build" 2>&1
}

# Run a command and set $outcome to "ok" or "FAILED".
try() {
  local log=$logs/$1
  shift
  if "$@" > "$log" 2>&1; then outcome=ok; else outcome=FAILED; fi
}

# Build and test what is checked out, and add a row to the table. Return 1 if
# it does not build, and 2 if it builds but a test fails.
check() {
  local name=$1 what=$2 unit pool shutdown=-
  if ! build "$name"; then
    echo "| $what | FAILED | - | - | - |" >> "$table"
    return 1
  fi
  try "$name.unit" ./src/test/test; unit=$outcome
  try "$name.pool" ./src/test/test_workqueue; pool=$outcome
  if [ -e src/test/test_workqueue_shutdown.sh ]; then
    try "$name.shutdown" sh src/test/test_workqueue_shutdown.sh
    shutdown=$outcome
    if [ "$shutdown" = FAILED ]; then
      shutdown="FAILED: $(sed -n 's/^workqueue shutdown: \(.*\) failed$/\1/p' \
        "$logs/$name.shutdown" | tr '\n' ' ')"
    fi
  fi
  echo "| $what | ok | $unit | $pool | $shutdown |" >> "$table"
  case "$unit $pool $shutdown" in *FAILED*) return 2 ;; esac
}

{
  echo "| | build | unit tests | test_workqueue | test_workqueue_shutdown |"
  echo "|---|---|---|---|---|"
} > "$table"

for c in $commits; do
  git checkout -q -f --detach "$c"
  check "at-${c:0:10}" "at $(git log -1 --format='%h %s')" || status=1
done

# Take the given commits out of the tip, the newest first.
revert() {
  git checkout -q -f --detach "$tip"
  if git revert --no-commit "$@" > "$logs/revert" 2>&1; then
    git revert --quit
    return 0
  fi
  git revert --abort
  return 1
}

# The tests of a fix should fail without the fix, so only the build counts.
for c in $commits; do
  what="without $(git log -1 --format='%h %s' "$c")"
  if ! revert "$c"; then
    # A later commit may build on this one. Then the two go together.
    needed_by=
    for later in $(git rev-list "$c..$tip"); do
      if revert "$later" "$c"; then
        needed_by=$later
        break
      fi
    done
    if [ -z "$needed_by" ]; then
      echo "| $what | CONFLICT | - | - | - |" >> "$table"
      status=1
      continue
    fi
    what="$what, and ${needed_by:0:10} that builds on it"
  fi
  check "without-${c:0:10}" "$what"
  [ $? -eq 1 ] && status=1
done

git checkout -q -f --detach "$tip"
git checkout -q "$base" -- src/lib src/core src/feature src/app
check base "the branch's tests on the code of $(git rev-parse --short "$base")"
git checkout -q -f --detach "$tip"

cat "$table"
exit $status

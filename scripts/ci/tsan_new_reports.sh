#!/bin/bash
# Run the workqueue tests and the unit tests of a ThreadSanitizer build. Fail
# if a test fails, or on a report that the code the branch started from does
# not give: Tor's maint branches have reports of their own.
#
# Usage: tsan_new_reports.sh BASE, in a checkout built with -fsanitize=thread.

set -u

base=$(git merge-base "$1" HEAD) || exit 2
make=${MAKE:-make}
logs=${LOGS:-$(mktemp -d)}
mkdir -p "$logs"
logs=$(realpath "$logs")
status=0

# The reports are read from the log, so a test that fails has failed by itself.
export TSAN_OPTIONS="halt_on_error=0 exitcode=0"

run_tests() {
  local log=$1 rc failed=0 t
  : > "$log"
  for t in "./src/test/test_workqueue" "./src/test/test_workqueue -T 16" \
           "sh src/test/test_workqueue_cancel.sh" \
           "sh src/test/test_workqueue_pipe.sh" \
           "sh src/test/test_workqueue_pipe2.sh" \
           "sh src/test/test_workqueue_socketpair.sh" \
           "sh src/test/test_workqueue_efd.sh" \
           "sh src/test/test_workqueue_efd2.sh" \
           "./src/test/test"; do
    rc=0
    $t >> "$log" 2>&1 || rc=$?
    # exit 77 is the automake skip code
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 77 ]; then
      echo "$t: exit $rc"
      failed=1
    fi
  done
  return $failed
}

# Print one line for each different report: its kind and the functions in its
# stacks. The rest of a report changes from one build to the next.
list_reports() {
  awk '/WARNING: ThreadSanitizer: / {
         report = $0
         sub(/.*ThreadSanitizer: /, "", report)
         sub(/ \(pid=.*/, "", report)
         report = report ":"
         next
       }
       /^SUMMARY: ThreadSanitizer/ && report { print report; report = "" }
       report && $1 ~ /^#[0-9]+$/ { report = report " " $2 }' "$1" | sort -u
}

run_tests "$logs/branch.log" || status=1
list_reports "$logs/branch.log" > "$logs/branch.reports"
if [ ! -s "$logs/branch.reports" ]; then
  echo "ThreadSanitizer has nothing to report."
  exit $status
fi

options=$(./config.status --config) || exit 2
git worktree add -q --detach "$logs/base" "$base" || exit 2
cd "$logs/base" || exit 2
# $make may carry arguments, so it is not quoted.
# shellcheck disable=SC2086
if ! { ./autogen.sh && eval "./configure $options" && $make all &&
       $make src/test/test src/test/test_workqueue; } \
     > "$logs/base.build" 2>&1; then
  tail -20 "$logs/base.build"
  exit 2
fi
echo "The same tests on $(git log -1 --format='%h %s'):"
run_tests "$logs/base.log" || :
list_reports "$logs/base.log" > "$logs/base.reports"

echo "Reports that the base gives as well:"
comm -12 "$logs/branch.reports" "$logs/base.reports"
echo "New reports:"
comm -23 "$logs/branch.reports" "$logs/base.reports" | tee "$logs/new.reports"
[ -s "$logs/new.reports" ] && status=1
exit $status

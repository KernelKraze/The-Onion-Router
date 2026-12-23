#!/bin/bash
# usage: ubsan_gate.sh CMD [ARG...]
#
# UBSan prints a report and lets the program carry on, so a report does not
# change the exit status of the test run. Run CMD, show its output, and fail
# if the output holds a "runtime error:" line from outside the allowlist.
#
# test_circuitlist.c and test_circuitstats.c are upstream files that compute
# a member address from a null pointer. Their reports are accepted; a report
# from anywhere else is not.

set -u -o pipefail

allowed_sources='test_circuitlist|test_circuitstats'

if [ "$#" -eq 0 ]; then
  echo "usage: $0 CMD [ARG...]" >&2
  exit 2
fi

log=$(mktemp) || exit 2
trap 'rm -f "$log"' EXIT

"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}

offending=$(grep -aF 'runtime error:' "$log" |
            grep -aEv "(^|/)(${allowed_sources})\.c:[0-9]+:[0-9]+: runtime error:" |
            sort -u)

if [ -n "$offending" ]; then
  while IFS= read -r line; do
    # Workflow commands treat a percent sign as an escape.
    echo "::error::${line//%/%25}"
  done <<< "$offending"
  echo "ubsan_gate: $(printf '%s\n' "$offending" | wc -l | tr -d ' ') distinct runtime error line(s) outside the allowlist" >&2
fi

if [ "$status" -ne 0 ]; then
  exit "$status"
fi
[ -z "$offending" ]

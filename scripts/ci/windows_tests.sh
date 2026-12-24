#!/bin/bash
# Run tor's tests in an MSYS2 shell on Windows.
# Usage: windows_tests.sh unit|workqueue, in a configured checkout.

set -eu

# Upstream's tests that fail on Windows. The first one allows a refused
# connection two seconds, and the others expect the first write to fail after
# the peer has closed.
known_failures="
  entrynodes/establishment_socket_completion
  entrynodes/establishment_reporting
  entrynodes/establishment_reporting_reasonably_future
  entrynodes/establishment_reporting_reasonably_past
"

case "$1" in
  unit)
    make src/test/test.exe
    # tinytest stops at a name that it does not know, and the older branches
    # do not have these tests.
    ./src/test/test.exe --list-tests | tr -d ' \r' > tests.txt
    skip=()
    for t in $known_failures; do
      if grep -qx "$t" tests.txt; then
        echo "::warning::skipped, fails on Windows: $t"
        skip+=(":$t")
      fi
    done
    # Without this, MSYS2 takes ":a/b" for a list of paths and rewrites it.
    MSYS2_ARG_CONV_EXCL='*' ./src/test/test.exe ${skip[@]+"${skip[@]}"}
    ;;
  workqueue)
    make src/test/test_workqueue.exe
    timeout 300 ./src/test/test_workqueue.exe
    timeout 300 ./src/test/test_workqueue.exe -T 16
    if [ -e src/test/test_workqueue_shutdown.c ]; then
      make src/test/test_workqueue_shutdown.exe
      # The test has no time limit of its own on Windows.
      timeout 600 sh src/test/test_workqueue_shutdown.sh
    fi
    ;;
  *)
    echo "usage: $0 unit|workqueue" >&2
    exit 2
    ;;
esac

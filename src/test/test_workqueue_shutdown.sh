#!/bin/sh

BIN="${builddir:-.}/src/test/test_workqueue_shutdown"

rc=0
for mode in busy unused idle update backlog nospawn late; do
    case "$mode" in
        busy) "$BIN" ;;
        *)    "$BIN" "$mode" ;;
    esac || { echo "workqueue shutdown: $mode failed"; rc=1; }
done
exit $rc

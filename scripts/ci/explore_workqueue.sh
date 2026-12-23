#!/bin/sh
# Build explore_workqueue.c in a configured tree, or run all its scenarios.
#
# usage: explore_workqueue.sh build
#        explore_workqueue.sh run [MAX_SWITCHES]
#
# "build" and "run" are apart so that mutation_check.py can tell a change that
# does not compile from one that a scenario notices. MAKE_ARGS is passed to
# make (the Apple archiver on macOS, for example).
set -eu

BIN=src/test/explore_workqueue
LIB=src/test/libtor-testing.a

show_var() {
    # make expands this one.
    # shellcheck disable=SC2016
    printf 'include Makefile\nshow-var:;@echo $(%s)\n' "$1" |
        make -s -f - show-var
}

case "${1:-}" in
    build)
        # shellcheck disable=SC2086
        make ${MAKE_ARGS:-} micro-revision.i
        # shellcheck disable=SC2086
        make ${MAKE_ARGS:-} "$LIB"
        # These are lists of options.
        # shellcheck disable=SC2046
        $(show_var CC) -DHAVE_CONFIG_H -I. -Isrc -Isrc/ext \
            $(show_var CPPFLAGS) $(show_var TOR_CPPFLAGS_libevent) \
            $(show_var TOR_CPPFLAGS_openssl) -O2 -g -Wall \
            -Wno-deprecated-declarations -Wno-unused-function \
            -o "$BIN" scripts/ci/explore_workqueue.c \
            $(show_var src_test_test_workqueue_shutdown_LDFLAGS) \
            $(show_var src_test_test_workqueue_shutdown_LDADD)
        ;;
    run)
        limit=${2:-3}
        scenarios=$("$BIN")
        [ -n "$scenarios" ]
        jobs=$(getconf _NPROCESSORS_ONLN)
        # Three workers have far more orders than two. xargs fails if one of
        # the scenarios does.
        # shellcheck disable=SC2016
        for s in $scenarios; do
            case "$s" in
                three) echo "$s $((limit - 1))" ;;
                *)     echo "$s $limit" ;;
            esac
        done | BIN="./$BIN" xargs -P "$jobs" -L 1 sh -c '
            rc=0
            out=$("$BIN" "$1" "$2" 2>&1) || rc=1
            printf "%s\n" "$out"
            exit $rc' explore
        ;;
    *)
        echo "usage: $0 build | run [MAX_SWITCHES]" >&2
        exit 2
        ;;
esac

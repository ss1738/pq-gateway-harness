#!/usr/bin/env bash
# Fresh-clone check: clone the repository into a temporary directory and follow only the README quickstart
# (`make setup`, `make demo`), then run `pqgh gate` on the bundle the demo wrote. No file from the working
# tree of the source repository is used: only what `git clone` copies, which is committed content.
#
# Usage: tools/fresh_clone_check.sh [SOURCE]
#   SOURCE   a path or URL for `git clone` (default: the public GitHub URL from the README)
# Environment: KEEP=1 keeps the temporary directory; POLICY (default web-default) is the gate policy.
#
# Exit code: 0 when every step passed, 1 otherwise. What it does not do: it does not pin or reset the
# Docker image cache, so images already present on the machine are reused (the demo pulls pinned digests).

set -u

SOURCE="${1:-https://github.com/ss1738/pq-gateway-harness}"
POLICY="${POLICY:-web-default}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/pqgh-fresh-clone.XXXXXX")" || exit 1
LOG="$WORK/logs"
mkdir -p "$LOG"

# shellcheck disable=SC2329  # invoked through the EXIT trap below
cleanup() {
    if [ "${KEEP:-0}" = "1" ]; then
        echo "kept: $WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT

declare -a NAMES=()
declare -a RESULTS=()
declare -a SECS=()
overall=0

# step NAME COMMAND...: run a command, record result and wall time, log its output.
step() {
    local name="$1"
    shift
    local start end rc
    start=$(date +%s)
    echo "--> $name"
    "$@" >"$LOG/$name.log" 2>&1
    rc=$?
    end=$(date +%s)
    NAMES+=("$name")
    SECS+=("$((end - start))")
    if [ "$rc" -eq 0 ]; then
        RESULTS+=("PASS")
    else
        RESULTS+=("FAIL (exit $rc)")
        overall=1
        echo "    failed, last lines of $LOG/$name.log:"
        tail -n 8 "$LOG/$name.log" | sed 's/^/    | /'
    fi
    return "$rc"
}

echo "fresh clone check"
echo "source:  $SOURCE"
if [ -d "$SOURCE/.git" ]; then
    echo "source working tree has $(git -C "$SOURCE" status --porcelain | wc -l | tr -d ' ') uncommitted change(s); they are not used"
fi

step clone git clone --quiet "$SOURCE" "$WORK/pq-gateway-harness" || { overall=1; }

if [ -d "$WORK/pq-gateway-harness" ]; then
    cd "$WORK/pq-gateway-harness" || exit 1
    echo "cloned commit: $(git rev-parse --short HEAD) ($(git log -1 --format=%s | cut -c1-60))"
    step make-setup make setup
    step make-demo make demo
    BUNDLE="$(sed -n 's/^Evidence bundle.*: //p' "$LOG/make-demo.log" | tail -n 1)"
    if [ -n "$BUNDLE" ] && [ -d "$BUNDLE" ]; then
        step gate .venv/bin/pqgh gate "$BUNDLE" --policy "$POLICY"
    else
        NAMES+=("gate")
        RESULTS+=("FAIL (no bundle path found in the demo output)")
        SECS+=("0")
        overall=1
    fi
    DEMO_RESULT="$(grep -E '^RESULT:' "$LOG/make-demo.log" | tail -n 1)"
    GATE_LINE="$(tail -n 1 "$LOG/gate.log" 2>/dev/null)"
fi

echo
echo "summary"
echo "-------"
for i in "${!NAMES[@]}"; do
    printf '%-12s %-34s %4ss\n' "${NAMES[$i]}" "${RESULTS[$i]}" "${SECS[$i]}"
done
echo "demo:    ${DEMO_RESULT:-none}"
echo "gate:    policy $POLICY, last line: ${GATE_LINE:-none}"
echo
echo "environment"
echo "-----------"
echo "os:      $(uname -srm)$(command -v sw_vers >/dev/null 2>&1 && printf ' (macOS %s)' "$(sw_vers -productVersion)")"
echo "docker:  $(docker --version 2>&1 | head -n 1)"
echo "         server $(docker version --format '{{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}' 2>&1 | head -n 1)"
echo "python3: $(python3 --version 2>&1)"
if [ -x "$WORK/pq-gateway-harness/.venv/bin/python" ]; then
    echo "venv:    $("$WORK/pq-gateway-harness/.venv/bin/python" --version 2>&1)"
fi
echo
if [ "$overall" -eq 0 ]; then
    echo "RESULT: PASS (this machine only)"
else
    echo "RESULT: FAIL"
fi
exit "$overall"

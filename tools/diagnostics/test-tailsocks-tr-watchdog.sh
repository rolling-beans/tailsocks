#!/system/bin/sh
# Non-destructive fixture tests for the actual watchdog matching/sampling code.
# Run with Android mksh or bash; no live process is signaled.
set -eu
source_script=$1
fixture=$(mktemp -d "${TMPDIR:-/data/local/tmp}/tailsocks-watchdog-test.XXXXXX")
trap 'rm -rf "$fixture"' EXIT
# Extract only functions; the production script is never executed/sourced.
sed -n '/^is_target() {/,/^}/p; /^proc_start_ticks() {/,/^}/p; /^is_monitor_process() {/,/^}/p' "$source_script" |
    sed "s#/proc/#$fixture/proc/#g" > "$fixture/functions"
. "$fixture/functions"
mkdir -p "$fixture/proc/101" "$fixture/proc/102" "$fixture/proc/103"
# /proc/PID/stat after comm: state, ppid, fields 5..13, utime/stime, fields 16..21, starttime.
fixture_stat() {
    printf '%s (%s) S %s 0 0 0 0 0 0 0 0 0 100 50 0 0 0 0 0 0 %s\n' "$1" "$2" "$3" "$4" > "$fixture/proc/$1/stat"
}
fixture_stat 101 tr 102 1000
fixture_stat 102 sh 103 900
fixture_stat 103 app 1 800
printf 'tr\n' > "$fixture/proc/101/comm"
printf 'Uid:\t0\t0\t0\t0\n' > "$fixture/proc/101/status"
printf 'tr\0\\0\0\\n\0' > "$fixture/proc/101/cmdline"
ln -s /system/bin/toybox "$fixture/proc/101/exe"
ln -s /system/bin/app_process64 "$fixture/proc/103/exe"
printf 'io.github.bropines.tailscaled\0\0' > "$fixture/proc/103/cmdline"
printf '/system/bin/sh\0' > "$fixture/proc/102/cmdline"

pass=0
expect() {
    label=$1 expected=$2; shift 2
    if "$@"; then result=0; else result=$?; fi
    if [ "$result" = "$expected" ]; then
        printf 'PASS %s\n' "$label"
        pass=$((pass+1))
    else
        printf 'FAIL %s expected=%s actual=%s\n' "$label" "$expected" "$result" >&2
        exit 1
    fi
}
expect exact_signature_and_ancestry 0 is_target 101
printf 'tr\0\\0\0\\n\0extra\0' > "$fixture/proc/101/cmdline"
expect extra_arg_rejected 1 is_target 101
printf 'tr\0\\0\0\\n\0' > "$fixture/proc/101/cmdline"
printf 'Uid:\t0\t1000\t0\t0\n' > "$fixture/proc/101/status"
expect nonroot_effective_uid_rejected 1 is_target 101
printf 'Uid:\t0\t0\t0\t0\n' > "$fixture/proc/101/status"
printf 'sh\0io.github.bropines.tailscaled\0' > "$fixture/proc/103/cmdline"
expect ancestry_arg_not_argv0_rejected 1 is_target 101
printf 'io.github.bropines.tailscaled.fake\0' > "$fixture/proc/103/cmdline"
expect package_prefix_rejected 1 is_target 101
printf 'io.github.bropines.tailscaled\0\0' > "$fixture/proc/103/cmdline"
fixture_stat 102 sh 1 900
expect reparented_target_rejected 1 is_target 101
fixture_stat 102 sh 103 900
SCRIPT=/data/adb/tailsocks-tr-watchdog.sh
printf '/system/bin/sh\0%s\0monitor\0' "$SCRIPT" > "$fixture/proc/102/cmdline"
expect matching_monitor_starttime 0 is_monitor_process 102 900
expect reused_pid_rejected 1 is_monitor_process 102 899
printf '/system/bin/sh\0%s\0status\0' "$SCRIPT" > "$fixture/proc/102/cmdline"
expect status_process_not_monitor 1 is_monitor_process 102 900

# Exercise the exact arithmetic/streak block, not a second implementation.
sed -n '/^            \[ "$old_start" = "$start" \] || { streak=0;/,/^            age_cs=/p' "$source_script" | sed '$d' > "$fixture/sample"
[ -s "$fixture/sample" ]
log() { :; }
HZ=100
THRESHOLD=20
sf="$fixture/sample-state"
p=101
ppid=102
sample_case() {
    expected_cpu=$1 expected_streak=$2
    old_start=$3 start=$4 old_ticks=$5 ticks=$6 old_cs=$7 sample_cs=$8 streak=$9
    . "$fixture/sample"
    [ "$cpu:$streak" = "$expected_cpu:$expected_streak" ]
}
expect full_core 0 sample_case 100 3 1000 1000 100 200 1000 1100 2
expect quarter_core 0 sample_case 25 3 1000 1000 100 125 1000 1100 2
expect below_threshold_resets_streak 0 sample_case 10 0 1000 1000 100 110 1000 1100 2
expect longer_interval_normalized 0 sample_case 50 3 1000 1000 100 350 1000 1500 2
expect invalid_sample_956_percent 0 sample_case 0 0 1000 1000 100 1056 1000 1100 2
expect reused_pid_resets_streak 0 sample_case 0 0 1000 1001 100 200 1000 1100 4
expect zero_interval_resets_streak 0 sample_case 0 0 1000 1000 100 200 1000 1000 4
printf 'PASS %s fixture checks\n' "$pass"

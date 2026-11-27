#!/system/bin/sh
# Root-only watchdog for the Toybox tr/procfs EOF loop in RootDaemon.wakeRootDaemon().
# The monitor and its reports persist under /data/adb.

SCRIPT=/data/adb/tailsocks-tr-watchdog.sh
DATA=/data/adb/tailsocks-tr-watchdog
STATE=$DATA/state
LOG=$DATA/watchdog.log
PIDFILE=$DATA/watchdog.pid
LIFECYCLE_LOCK=$DATA/lifecycle.lock
MONITOR_LOCK=$DATA/monitor.lock
umask 077
THRESHOLD=20
STREAK_LIMIT=5
INTERVAL=1

log() { echo "$(date -Iseconds) $*" >> "$LOG"; }

quote_arg() {
    printf "'"
    printf '%s' "$1" | sed "s/'/'\\\\''/g"
    printf "'"
}

notify_event() {
    tag=$1
    title=$2
    body=$3
    qtag=$(quote_arg "$tag")
    qtitle=$(quote_arg "$title")
    qbody=$(quote_arg "$body")
    notify_cmd="/system/bin/cmd notification post -i '@android:drawable/ic_dialog_info' -t $qtitle -S bigtext $qtag $qbody"
    if su 2000 -c "$notify_cmd" >/dev/null 2>&1; then
        log "NOTIFICATION_POSTED tag=$tag"
    else
        rc=$?
        log "NOTIFICATION_FAILED tag=$tag rc=$rc"
    fi
}

is_target() {
    tp=$1
    [ -r "/proc/$tp/comm" ] || return 1
    [ "$(cat "/proc/$tp/comm" 2>/dev/null)" = tr ] || return 1
    uid=$(awk '/^Uid:/ {print $2 ":" $3; exit}' "/proc/$tp/status" 2>/dev/null)
    [ "$uid" = 0:0 ] || return 1
    [ "$(readlink "/proc/$tp/exe" 2>/dev/null)" = /system/bin/toybox ] || return 1

    # Exact argv bytes: "tr\0\\0\0\\n\0".
    cmdhex=$(od -An -v -tx1 "/proc/$tp/cmdline" 2>/dev/null) || return 1
    set -- $cmdhex
    [ "$*" = "74 72 00 5c 30 00 5c 6e 00" ] || return 1

    # Fail closed unless the TailSocks app is still in the ancestry.
    parent=$(awk '{sub(/^.*\) /,""); print $2}' "/proc/$tp/stat" 2>/dev/null)
    depth=0
    while [ -n "$parent" ] && [ "$parent" -gt 1 ] 2>/dev/null && [ "$depth" -lt 10 ]; do
        # Android app_process argv[0] is the package name; never match
        # an SSH command or a shell argument containing the package string.
        ancestor_arg=
        if IFS= read -r -d '' ancestor_arg < "/proc/$parent/cmdline" 2>/dev/null &&
            [ "$ancestor_arg" = io.github.bropines.tailscaled ] &&
            [ "$(readlink "/proc/$parent/exe" 2>/dev/null)" = /system/bin/app_process64 ]; then
            return 0
        fi
        parent=$(awk '{sub(/^.*\) /,""); print $2}' "/proc/$parent/stat" 2>/dev/null)
        depth=$((depth + 1))
    done
    return 1
}

capture_report() {
    p=$1 start=$2 reason=$3 cpu=$4 streak=$5
    stamp=$(date +%Y%m%d-%H%M%S)
    report=$DATA/event-$stamp-p$p.log
    LAST_REPORT=$report
    {
        echo "TAILSOCKS TR WATCHDOG EVENT"
        echo "time=$(date -Iseconds) pid=$p start_ticks=$start reason=$reason cpu=$cpu% streak=$streak"
        echo "threshold=$THRESHOLD% samples=$STREAK_LIMIT interval=$INTERVAL"
        echo "device=$(getprop ro.product.model) android=$(getprop ro.build.version.release)"
        echo "fingerprint=$(getprop ro.build.fingerprint)"
        uname -a
        echo "uptime=$(cat /proc/uptime)"
        echo
        echo
        echo "=== PROCESS TABLE ==="
        ps -A -o PID,PPID,UID,STAT,ELAPSED,%CPU,%MEM,ARGS 2>&1 | grep -E '(^ *LABEL|tr|tailscaled|libtailscale)' | grep -v grep | head -160
        echo
        echo "=== TARGET ==="
        stdin_target=$(readlink "/proc/$p/fd/0" 2>/dev/null)
        echo "stdin_target=$stdin_target"
        case "$stdin_target" in
            /proc/[0-9]*/cmdline)
                source_pid=$(printf '%s' "$stdin_target" | sed 's#^/proc/##; s#/cmdline$##')
                echo "=== CMDLINE SOURCE PID $source_pid ==="
                if [ -r "/proc/$source_pid/status" ]; then
                    cat "/proc/$source_pid/status" 2>&1 | grep -E '^(Name|Pid|PPid|State|Uid):'
                    echo "-- source cmdline bytes --"
                    od -An -tx1c "/proc/$source_pid/cmdline" 2>&1
                    echo "-- source stat --"
                    cat "/proc/$source_pid/stat" 2>&1
                else
                    echo "source_pid_exited=1"
                fi
                ;;
        esac
        cat "/proc/$p/status" 2>&1
        echo "-- cmdline bytes --"; od -An -tx1c "/proc/$p/cmdline" 2>&1
        echo "-- stat --"; cat "/proc/$p/stat" 2>&1
        echo "-- exe/cwd/SELinux --"
        readlink "/proc/$p/exe" 2>&1
        readlink "/proc/$p/cwd" 2>&1
        cat "/proc/$p/attr/current" 2>&1
        echo "-- wchan/schedstat/io/syscall/stack --"
        cat "/proc/$p/wchan" "/proc/$p/schedstat" "/proc/$p/io" "/proc/$p/syscall" "/proc/$p/stack" 2>&1
        echo "-- fds --"; ls -l "/proc/$p/fd" 2>&1
        for f in /proc/$p/fdinfo/*; do
            [ -r "$f" ] || continue
            echo "--- $f ---"; cat "$f" 2>&1
        done
        echo
        echo "=== PARENT CHAIN ==="
        q=$p depth=0
        while [ -n "$q" ] && [ "$q" -gt 1 ] 2>/dev/null && [ "$depth" -lt 10 ]; do
            echo "--- PID $q ---"
            cat "/proc/$q/status" 2>&1 | grep -E '^(Name|Pid|PPid|State|Uid|Gid):'
            readlink "/proc/$q/exe" 2>&1
            od -An -tx1c "/proc/$q/cmdline" 2>&1 | head -12
            q=$(awk '{sub(/^.*\) /,""); print $2}' "/proc/$q/stat" 2>/dev/null)
            [ -n "$q" ] || break
            depth=$((depth + 1))
        done
        echo
        echo "=== CPU / THERMAL ==="
        cat /proc/loadavg
        head -20 /proc/stat
        dumpsys thermalservice 2>&1 | head -100
        dumpsys battery 2>&1 | grep -E 'status:|health:|level:|temperature:|voltage:' | head -30
        for z in /sys/class/thermal/thermal_zone*; do
            [ -d "$z" ] || continue
            echo "$z type=$(cat "$z/type" 2>/dev/null) temp=$(cat "$z/temp" 2>/dev/null)"
        done
        for f in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_cur_freq; do
            [ -r "$f" ] && echo "$f=$(cat "$f" 2>/dev/null)"
        done
        echo
        echo "=== TAILSOCKS LOGCAT ==="
        logcat -b all -d -v threadtime -t 8000 2>/dev/null | grep -iE 'RootUtils|TailscaledService|daemon-wake|root shell timed out|network moved|network reaches the internet|tailscaled' | tail -200
        echo
    } > "$report" 2>&1
    chmod 600 "$report"
    log "EVENT pid=$p start=$start reason=$reason cpu=$cpu% streak=$streak report=$report"
}

monitor_loop() {
    [ "$(id -u)" = 0 ] || { echo "ERROR: monitor must run as root" >&2; exit 2; }
    mkdir -p "$STATE" || exit 1
    chmod 700 "$DATA" "$STATE" || exit 1
    # Hold the same inode for the entire monitor lifetime. Never unlink locks.
    exec 8>> "$MONITOR_LOCK" || exit 1
    /system/bin/toybox flock -xn 8 8>&8 || { log "MONITOR_LOCK_BUSY pid=$$"; exit 1; }
    for sf in "$STATE"/*; do
        [ -e "$sf" ] && rm -f "$sf"
    done
    own_start=$(proc_start_ticks "$$")
    [ -n "$own_start" ] || exit 1
    printf '%s %s\n' "$$" "$own_start" > "$PIDFILE.tmp" || exit 1
    mv -f "$PIDFILE.tmp" "$PIDFILE" || exit 1
    HZ=$(getconf CLK_TCK 2>/dev/null)
    case "$HZ" in ''|*[!0-9]*|0) HZ=100 ;; esac
    log "START pid=$$ HZ=$HZ threshold=$THRESHOLD% streak=$STREAK_LIMIT interval=$INTERVAL"
    loops=0

    while :; do
        for p in $(pgrep -x tr 2>/dev/null); do
            is_target "$p" || { rm -f "$STATE/$p" "$STATE/$p.reported"; continue; }

            # Timestamp each PID immediately before reading its counters. A
            # report for an earlier PID can take several seconds; a loop-wide
            # timestamp would then inflate the next PID's calculated CPU%.
            sample_cs=$(awk '{printf "%.0f\n",$1*100}' /proc/uptime 2>/dev/null)
            [ -n "$sample_cs" ] || continue
            values=$(awk '{sub(/^.*\) /,""); print $2,$12+$13,$20}' "/proc/$p/stat" 2>/dev/null)
            [ -n "$values" ] || continue
            set -- $values
            [ "$#" -eq 3 ] || continue
            ppid=$1 ticks=$2 start=$3
            sf=$STATE/$p
            old_start= old_ticks=0 old_cs=$sample_cs streak=0
            if [ -r "$sf" ]; then read old_start old_ticks old_cs streak < "$sf"; fi

            [ "$old_start" = "$start" ] || { streak=0; rm -f "$sf.reported"; }
            cpu=0
            if [ "$old_start" = "$start" ] && [ "$sample_cs" -gt "$old_cs" ] 2>/dev/null; then
                dticks=$((ticks-old_ticks)); dcs=$((sample_cs-old_cs))
                [ "$dticks" -ge 0 ] || dticks=0
                cpu=$((dticks*10000/(HZ*dcs)))
                # Single-thread tr cannot sustain >100%; reject timing artifacts.
                if [ "$cpu" -gt 110 ]; then
                    log "INVALID_SAMPLE pid=$p cpu=$cpu% dticks=$dticks elapsed_cs=$dcs"
                    cpu=0
                    streak=0
                elif [ "$cpu" -ge "$THRESHOLD" ]; then
                    streak=$((streak+1))
                    log "sample pid=$p ppid=$ppid cpu=$cpu% streak=$streak dticks=$dticks elapsed_cs=$dcs"
                else
                    streak=0
                fi
            else
                streak=0
            fi
            age_cs=$((sample_cs-start*100/HZ))
            printf '%s %s %s %s\n' "$start" "$ticks" "$sample_cs" "$streak" > "$sf"

            if [ "$age_cs" -ge 3000 ] && [ "$streak" -lt "$STREAK_LIMIT" ] && [ ! -e "$sf.reported" ]; then
                capture_report "$p" "$start" "runtime-over-30s-observation-only" "$cpu" "$streak"
                body=$(printf 'PID: %s\nВремя жизни: более 30 секунд\nCPU: %s%%\nПроцесс не завершался.\nОтчёт: %s' "$p" "$cpu" "$LAST_REPORT")
                notify_event "tailsocks-tr-observe-$p-$start" "TailSocks: долгоживущий tr" "$body"
                : > "$sf.reported"
            fi

            if [ "$streak" -ge "$STREAK_LIMIT" ]; then
                capture_report "$p" "$start" "sustained-cpu" "$cpu" "$streak"
                # Revalidate signature and starttime before signaling to avoid PID reuse.
                action="not-signaled"
                if is_target "$p"; then
                    current_start=$(awk '{sub(/^.*\) /,""); print $20}' "/proc/$p/stat" 2>/dev/null)
                    if [ "$current_start" = "$start" ]; then
                        if kill -TERM "$p" 2>/dev/null; then
                            action="SIGTERM sent"
                            log "SIGTERM pid=$p"
                        else
                            action="SIGTERM failed"
                            log "SIGTERM failed pid=$p"
                        fi
                        sleep 1
                        if is_target "$p"; then
                            current_start=$(awk '{sub(/^.*\) /,""); print $20}' "/proc/$p/stat" 2>/dev/null)
                            if [ "$current_start" = "$start" ]; then
                                if kill -KILL "$p" 2>/dev/null; then
                                    action="$action; SIGKILL sent"
                                    log "SIGKILL pid=$p"
                                else
                                    action="$action; SIGKILL failed"
                                    log "SIGKILL failed pid=$p"
                                fi
                            else
                                action="$action; PID starttime changed after SIGTERM"
                            fi
                        else
                            action="$action; exited or no longer matched after SIGTERM"
                        fi
                    else
                        action="PID starttime changed; signal skipped"
                        log "PID $p starttime changed; skipped signal"
                    fi
                else
                    action="TailSocks signature/ancestry mismatch; signal skipped"
                    log "PID $p no longer matches TailSocks signature; skipped signal"
                fi

                {
                    echo
                    echo "=== WATCHDOG ACTION ==="
                    echo "action_time=$(date -Iseconds)"
                    echo "action=$action"
                } >> "$LAST_REPORT"
                chmod 600 "$LAST_REPORT"
                log "ACTION pid=$p result=$action report=$LAST_REPORT"
                body=$(printf 'PID: %s\nCPU: %s%% for at least %s seconds\nResult: %s\nDiagnostic report: %s' "$p" "$cpu" "$STREAK_LIMIT" "$action" "$LAST_REPORT")
                notify_event "tailsocks-tr-hot-$p-$start" "TailSocks: высокая нагрузка tr" "$body"
                rm -f "$sf" "$sf.reported"
            fi
        done

        for sf in "$STATE"/*; do
            [ -e "$sf" ] || continue
            case "$sf" in *.reported) continue ;; esac
            p=$(basename "$sf")
            if [ ! -r "/proc/$p/comm" ] || [ "$(cat "/proc/$p/comm" 2>/dev/null)" != tr ]; then
                rm -f "$sf" "$sf.reported"
            fi
        done
        loops=$((loops+1))
        [ $((loops%60)) -ne 0 ] || log "heartbeat pid=$$ uptime=$(cat /proc/uptime)"
        sleep "$INTERVAL"
    done
}

proc_start_ticks() {
    awk '{sub(/^.*\) /,""); print $20}' "/proc/$1/stat" 2>/dev/null
}

is_monitor_process() {
    mp=$1
    expected_start=$2
    [ -n "$mp" ] && [ -n "$expected_start" ] || return 1
    current_start=$(proc_start_ticks "$mp")
    [ "$current_start" = "$expected_start" ] || return 1
    # Match the exact argv of our detached shell, not a command mentioning it.
    (
        IFS= read -r -d '' arg0 &&
        IFS= read -r -d '' arg1 &&
        IFS= read -r -d '' arg2 &&
        [ "$arg0" = /system/bin/sh ] &&
        [ "$arg1" = "$SCRIPT" ] &&
        [ "$arg2" = monitor ] &&
        ! IFS= read -r -d '' extra
    ) < "/proc/$mp/cmdline" 2>/dev/null
}

start_monitor() {
    [ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
    mkdir -p "$STATE"; chmod 700 "$DATA" "$STATE"
    if [ -r "$PIDFILE" ]; then
        read oldpid oldstart < "$PIDFILE"
        if is_monitor_process "$oldpid" "$oldstart"; then
            echo "RUNNING pid=$oldpid start=$oldstart"; exit 0
        fi
        log "STALE_PIDFILE pid=$oldpid start=$oldstart"
        rm -f "$PIDFILE"
    fi
    /system/bin/toybox nohup /system/bin/sh "$SCRIPT" monitor >> "$LOG" 2>&1 </dev/null 9>&- &
    newpid=$!
    attempts=0
    while [ "$attempts" -lt 5 ]; do
        sleep 1
        if [ -r "$PIDFILE" ]; then
            read actualpid actualstart < "$PIDFILE"
            if is_monitor_process "$actualpid" "$actualstart"; then
                echo "RUNNING pid=$actualpid start=$actualstart"
                return 0
            fi
        fi
        kill -0 "$newpid" 2>/dev/null || break
        attempts=$((attempts+1))
    done
    echo "FAILED"; tail -20 "$LOG"; return 1
}

stop_monitor() {
    [ -r "$PIDFILE" ] || { echo "NOT RUNNING"; exit 0; }
    read p expected_start < "$PIDFILE"
    if is_monitor_process "$p" "$expected_start"; then
        kill -TERM "$p" 2>/dev/null || true
        sleep 1
        if is_monitor_process "$p" "$expected_start"; then
            kill -KILL "$p" 2>/dev/null || true
        fi
        if is_monitor_process "$p" "$expected_start"; then
            echo "FAILED TO STOP pid=$p"; return 1
        fi
        echo "STOPPED pid=$p"
    else
        echo "NOT RUNNING (stale pidfile)"
    fi
    rm -f "$PIDFILE"
}

test_notification() {
    [ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
    mkdir -p "$DATA"
    chmod 700 "$DATA"
    notify_event "tailsocks-tr-watchdog-test" "TailSocks watchdog: test" "Оповещения работают. При обнаружении аномального tr здесь появятся PID, причина, результат обработки и путь к диагностическому отчёту."
    tail -1 "$LOG"
}

status_monitor() {
    if [ -r "$PIDFILE" ]; then
        read p expected_start < "$PIDFILE"
        if is_monitor_process "$p" "$expected_start"; then
            echo "RUNNING pid=$p start=$expected_start"
        else
            echo "STOPPED (stale pidfile)"
        fi
    else
        echo STOPPED
    fi
    echo "LOG=$LOG"
    echo "REPORTS=$DATA/event-*.log"
    ps -A -o PID,PPID,STAT,ELAPSED,%CPU,ARGS 2>/dev/null | grep -E 'tr-watchdog|[[:space:]]tr([[:space:]]|$)' | grep -v grep || :
}

with_lifecycle_lock() (
    [ "$(id -u)" = 0 ] || { echo "ERROR: run as root" >&2; exit 2; }
    mkdir -p "$STATE" || exit 1
    chmod 700 "$DATA" "$STATE" || exit 1
    exec 9>> "$LIFECYCLE_LOCK" || exit 1
    /system/bin/toybox flock -x 9 9>&9 || exit 1
    "$@"
)

case "$1" in
    start) with_lifecycle_lock start_monitor ;;
    stop) with_lifecycle_lock stop_monitor ;;
    status) status_monitor ;;
    tail) tail -n 100 "$LOG" 2>/dev/null ;;
    test-notification) test_notification ;;
    monitor) monitor_loop ;;
    *) echo "Usage: $SCRIPT {start|stop|status|tail|test-notification|monitor}"; exit 2 ;;
esac

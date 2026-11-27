# TailSocks tr watchdog investigation

Branch: debug/tr-process-watchdog

## Confirmed failure mechanism (2026-11-22)

RootDaemon.wakeRootDaemon() enumerated processes with pgrep and checked each candidate by running Toybox tr to convert NUL-separated bytes from /proc/PID/cmdline to newline-separated text, then piping the result to grep. On Android 17, Toybox 0.8.13-android has a reproducible read-side loop when the target process exits after the procfs cmdline file has been opened.

Controlled reproduction on the OnePlus 13:

1. Start a harmless sleep process.
2. Open /proc/PID/cmdline and keep the descriptor open.
3. Terminate the target process.
4. Read the open descriptor using toybox tr.

After 250 ms, tr was still running in state R. Its counters showed 1,996,184 read syscalls, 256,112 bytes read, zero bytes written and zero write syscalls. The equivalent toybox grep -aF read from the same dead procfs descriptor exited normally.

The two live TailSocks incidents had the same signature. Their tr processes read from /proc/2717/cmdline and /proc/12958/cmdline respectively. The captured processes had billions of read syscalls, approximately 256 KB of cumulative read data, and no writes. This is consistent with the same procfs EOF loop. The second event's 956% CPU sample was a separate watchdog timing error, not actual single-thread CPU use.

SIGPIPE is not supported by the evidence: the runaway tr processes had not written to their output pipe.

### Source fix

The wake script now searches the NUL-containing procfs cmdline directly with:

    grep -azFx -- '--socket=<socket path>' /proc/$p/cmdline >/dev/null 2>&1
    grep -az -- '^--statedir=' /proc/$p/cmdline >/dev/null 2>&1

It does not start tr and does not create a pipeline. grep consumes the complete record; the command was tested on the device's Toybox 0.8.13. A JVM test also pins the generated script and prevents the tr/pipeline form from returning.

The current build targets OnePlus 13 / Android 17. On that device the new NUL-aware grep commands selected exactly one root daemon without sending a signal, rejected nonmatching socket and state-directory arguments, and returned promptly on a dead cmdline descriptor. The exact shell options have not been validated on all Android versions supported by the app (minSdk 24); this debug branch should not be treated as an upstream compatibility validation.

The debug APK has the application ID io.github.bropines.tailscaled.dev (the installed release uses io.github.bropines.tailscaled). It is separately signed with Android Debug rather than the installed release certificate; it is not an in-place update. The watchdog intentionally matches the installed release package only. Concurrent Root Mode instances have not been tested.

RootShell.runSu() still calls destroy() on the su Process after a timeout. Depending on the su implementation, descendants may outlive that parent; this is a separate process-tree cleanup concern. It is not the read-loop cause and is not changed in this patch.

## Watchdog behavior

- Exact process name tr, root real/effective UID, /system/bin/toybox executable and exact argv byte signature: tr, NUL, newline.
- Requires the exact argv[0] of the TailSocks app_process64 in the live parent chain. This intentionally fails closed and ignores reparented processes.
- CPU is calculated from per-process deltas of utime + stime in /proc/PID/stat, normalized to one logical CPU.
- Trigger: at least 20% of one CPU for five consecutive samples.
- Each PID now receives its own uptime timestamp immediately before its stat read. A report for an earlier PID can take several seconds; a loop-wide timestamp incorrectly inflated the next PID's CPU percentage.
- A matching process older than 30 seconds is reported once but is not killed unless the CPU trigger fires.
- Reports include status, raw cmdline, stat, exe, cwd, SELinux context, wchan, schedstat, io, syscall, stack, FDs, parent chain, the process referenced by stdin when it is /proc/PID/cmdline, thermal state, CPU frequencies, filtered TailSocks logcat.
- Revalidates the exact signature and starttime immediately before SIGTERM; after one second it sends SIGKILL only if the same process is still present.
- PID files store both PID and starttime, preventing a reused PID from being mistaken for the monitor. Separate flock locks serialize start/stop and enforce a single monitor, including concurrent starts. A small PID-reuse race between the final check and kill remains inherent to shell signals.

Linux procfs defines utime as field 14, stime as field 15 and starttime as field 22. The parser removes the leading PID/comm portion through the final closing parenthesis so spaces in comm do not shift the fields.

## Persistent deployment

The monitor is stored outside the temporary directory:

- Main script: /data/adb/tailsocks-tr-watchdog.sh, root-owned, mode 0700.
- Runtime data: /data/adb/tailsocks-tr-watchdog/, mode 0700.
- Boot hook: /data/adb/service.d/90-tailsocks-tr-watchdog.sh, root-owned, mode 0755.

The service.d hook starts a detached worker, waits for sys.boot_completed for at most 180 seconds, then invokes the monitor's idempotent start command. It does not change kernel, SELinux, module or network configuration and does not require a reboot to install. Actual boot execution remains to be confirmed at the next ordinary reboot; no reboot is part of this deployment.

Commands on device:

    /system/bin/sh /data/adb/tailsocks-tr-watchdog.sh status
    /system/bin/sh /data/adb/tailsocks-tr-watchdog.sh tail
    /system/bin/sh /data/adb/tailsocks-tr-watchdog.sh test-notification
    /system/bin/sh /data/adb/tailsocks-tr-watchdog.sh stop
    /system/bin/sh /data/adb/tailsocks-tr-watchdog.sh start

### Deployment verification (2026-11-27)

On OnePlus 13 / Android 17 / BakaSU, both scripts passed Android sh syntax checks. The permanent paths are visible in the init mount namespace. Two concurrent start calls and a concurrent manual hook invocation returned the same monitor PID. An additional direct monitor invocation was rejected by the lifetime lock. The monitor emitted a heartbeat and Android NotificationManager contained the test notification. The five existing event reports and old watchdog.log under /data/local/tmp were verified unchanged by SHA-256. No reboot or TailSocks restart was performed.

Android mksh marks descriptors opened using exec redirection close-on-exec; explicitly pass 8>&8 / 9>&9 to Toybox flock. The second lock acquisition fails while the first is held and succeeds after release.

The fixture checks run the actual matcher and CPU sampling block against synthetic procfs records without sending signals:

    /system/bin/sh tools/diagnostics/test-tailsocks-tr-watchdog.sh tools/diagnostics/tailsocks-tr-watchdog.sh

All 16 checks passed under both laptop bash and Android mksh, including exact argv, UID, package ancestry, stale PID, 100% and 25% CPU, longer interval normalization, 956% invalid sample, and streak reset. A genuine post-fix runaway event and actual boot-time invocation remain untested.

The boot hook writes its own startup log to /data/adb/tailsocks-tr-watchdog/boot.log. Event reports are written before the target receives SIGTERM.

## Runtime observations

On 2026-11-22, the monitor had been absent after a device reboot because it had only been started manually. Two TailSocks tr processes were then observed:

- PID 2719, PPID 2685: sampled at 95% CPU, then terminated with SIGTERM.
- PID 12972, PPID 12913: sampled at 956% CPU, then terminated with SIGTERM. The value was inflated because the previous event report delayed the next process sample while the old loop-wide timestamp remained in use.

Both event reports and notifications were created. The monitor was restarted manually and was confirmed running. The revised per-PID sampling prevents that measurement error.

The notification path remains /system/bin/cmd notification post executed as Android shell UID 2000 through su 2000 -c. The Shell command notification channel was tested successfully. No Termux:API dependency is used.

## 6.3.2 port (2026-11-27)

Official v6.3.2 (a3696d053c724655ba93dd81e9878b1421aca431) retains the original tr pipeline in both RootDaemon.wakeRootDaemon and SoMarkGate.daemonMarksByEnviron. Both now use NUL-aware grep and preserve their existing success markers and fail-closed behavior. The wake script additionally checks the full socket argument. The new script builders are covered by focused JVM tests and golden snapshots. The Android 17 watchdog boot hook was confirmed on a real reboot at 18:40 local time; its worker started the unique monitor PID 6388, with subsequent heartbeats. No new runaway event was required for this check.

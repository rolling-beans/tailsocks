#!/system/bin/sh
# Magisk/KernelSU service.d hook: start the persistent TailSocks tr watchdog after boot.

SCRIPT=/data/adb/tailsocks-tr-watchdog.sh
DATA=/data/adb/tailsocks-tr-watchdog

case "$1" in
    worker)
        ;;
    *)
        /system/bin/toybox nohup /system/bin/sh "$0" worker >/dev/null 2>&1 &
        exit 0
        ;;
esac

umask 077
mkdir -p "$DATA" || exit 1
chmod 700 "$DATA"
touch "$DATA/boot.log"
chmod 600 "$DATA/boot.log"
exec >> "$DATA/boot.log" 2>&1

echo "$(date -Iseconds) service.d worker started"
waited=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$waited" -lt 180 ]; do
    sleep 1
    waited=$((waited + 1))
done

if [ "$(getprop sys.boot_completed)" != "1" ]; then
    echo "$(date -Iseconds) ERROR boot_completed timeout after $waited seconds"
    exit 1
fi

if [ ! -r "$SCRIPT" ]; then
    echo "$(date -Iseconds) ERROR watchdog script missing: $SCRIPT"
    exit 1
fi

echo "$(date -Iseconds) starting watchdog"
/system/bin/sh "$SCRIPT" start

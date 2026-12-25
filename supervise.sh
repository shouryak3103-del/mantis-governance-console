#!/usr/bin/env sh
# Keep MANTIS serving. Restarts the server if it exits for any reason and can be
# started detached from the terminal that launched it:
#
#   setsid nohup ./supervise.sh >> /workspace/mantis.log 2>&1 &
#
# A single foreground terminal process does not survive session cleanup in this
# container, which took the public URL down with a 502.
set -u
cd "$(dirname "$0")" || exit 1

# One supervisor only, even if this is started twice.
exec 9>/tmp/mantis-supervisor.lock
if ! flock -n 9; then
  echo "[supervisor] another supervisor already holds the lock; exiting"
  exit 0
fi

# Both published hosts map to this container (12000 and 12001); serve both so
# neither bookmark 502s.
PORTS="${MANTIS_PORTS:-12000 12001}"

supervise_port() {
  port="$1"
  while true; do
    echo "[supervisor] start port $port $(date -u +%H:%M:%SZ)"
    PORT="$port" ./run.sh &
    wait "$!"
    echo "[supervisor] port $port exited with $?; restarting in 2s"
    sleep 2
  done
}

trap 'echo "[supervisor] signal received; stopping"; kill 0 2>/dev/null; exit 0' INT TERM

for port in $PORTS; do
  supervise_port "$port" &
done
wait

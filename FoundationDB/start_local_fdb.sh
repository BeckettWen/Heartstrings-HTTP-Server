#!/usr/bin/env bash
set -euo pipefail

# Starts a self-contained single-node FoundationDB server using the bundled
# fdbserver and fdbcli binaries. Ideal for local development and single-host
# deployments with Heartstrings.
#
# Usage:
#   ./start_local_fdb.sh [data_dir] [port]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${1:-$SCRIPT_DIR/local_data}"
PORT="${2:-4500}"
CLUSTER_FILE="$DATA_DIR/fdb.cluster"

mkdir -p "$DATA_DIR/data" "$DATA_DIR/logs"

if [[ ! -f "$CLUSTER_FILE" ]]; then
    echo "heartstrings:local@127.0.0.1:${PORT}" > "$CLUSTER_FILE"
fi

echo "Starting bundled FoundationDB server on 127.0.0.1:${PORT}"
echo "Cluster file: $CLUSTER_FILE"

"$SCRIPT_DIR/bin/fdbserver" \
    -p "127.0.0.1:${PORT}" \
    -l "127.0.0.1:${PORT}" \
    -d "$DATA_DIR/data" \
    -L "$DATA_DIR/logs" \
    -C "$CLUSTER_FILE" &
FDB_PID=$!

cleanup() {
    kill "$FDB_PID" 2>/dev/null || true
    wait "$FDB_PID" 2>/dev/null || true
}
trap cleanup INT TERM EXIT

sleep 1
"$SCRIPT_DIR/bin/fdbcli" -C "$CLUSTER_FILE" --exec "configure new single memory" >/dev/null 2>&1 || true

echo "FoundationDB ready. Point heartstrings.conf to:"
echo "  :: db_crud=on"
echo "  :: db_backend=foundationdb"
echo "  :: fdb_cluster_file=\"$CLUSTER_FILE\""
wait "$FDB_PID"

#!/usr/bin/env bash
# all-tool — khởi động (lại) server Flask bằng waitress trên port 2803.
# Idempotent: chạy lặp lại được — nếu đã có tiến trình nghe port 2803 thì
# kill đúng PID đó trước rồi mới start tiến trình mới.
# Cách dùng: ./run_server.sh        (thoát 0 khi server lên và /ping 200,
#                                     thoát 1 khi start thất bại)
# KHÔNG dùng pkill -f (dễ kill nhầm shell của chính mình) — chỉ kill PID
# lấy được từ ss/lsof/fuser và đã kiểm tra cmdline chứa waitress/app.
set -u
cd "$(dirname "$0")"

# L5 (01/12/2026): /tmp là tmpfs 512M, waitress buffer response history ~3MB
# ra file tạm trong /tmp -> OSError 28 khi /tmp đầy (profile Vivaldi dùng
# chung ~284M). Đặt TMPDIR sang thư mục dưới /home/hatch (rộng, sống qua
# VM replacement) để waitress con kế thừa.
TMPDIR_DIR="$PWD/.tmp"
mkdir -p "$TMPDIR_DIR" || { echo "run_server.sh: LỖI: không tạo được $TMPDIR_DIR" >&2; exit 1; }
export TMPDIR="$TMPDIR_DIR"

# Render (và PaaS khác) cấp PORT qua env và yêu cầu nghe 0.0.0.0;
# local không có PORT thì giữ 127.0.0.1:2803 như cũ.
# (Phải kiểm tra PORT trước khi gán mặc định, không thì env bị ghi đè.)
if [ -n "${PORT:-}" ]; then
    HOST="${HOST:-0.0.0.0}"
    RENDER_MODE=1
else
    PORT=2803
    HOST="${HOST:-127.0.0.1}"
fi
# Tìm waitress theo thứ tự: venv local (.venv-test) -> venv Render (.venv)
# -> waitress-serve trên PATH. Render không có .venv-test nên trước đây
# script chết ở bước này (deploy 01/12/2026).
WAITRESS_BIN=""
for cand in "$PWD/.venv-test/bin/waitress-serve" "$PWD/.venv/bin/waitress-serve"; do
    if [ -x "$cand" ]; then WAITRESS_BIN="$cand"; break; fi
done
if [ -z "$WAITRESS_BIN" ]; then WAITRESS_BIN="$(command -v waitress-serve || true)"; fi
LOG_FILE="$PWD/server.log"
START_TIMEOUT=20   # giây chờ /ping 200 sau khi start
KILL_TIMEOUT=10    # giây chờ tiến trình cũ thoát sau SIGTERM

fail() { echo "run_server.sh: LỖI: $*" >&2; exit 1; }

# In ra PID đang LISTEN trên port 2803 (ss trước, lsof/fuser dự phòng).
port_pid() {
    local pid=""
    if command -v ss >/dev/null 2>&1; then
        pid=$(ss -tlnp "sport = :$PORT" 2>/dev/null \
              | grep -oP 'pid=\K[0-9]+' | head -n 1)
    fi
    if [ -z "$pid" ] && command -v lsof >/dev/null 2>&1; then
        pid=$(lsof -t -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | head -n 1)
    fi
    if [ -z "$pid" ] && command -v fuser >/dev/null 2>&1; then
        pid=$(fuser "$PORT"/tcp 2>/dev/null \
              | tr -s ' ' '\n' | grep -E '^[0-9]+$' | head -n 1)
    fi
    printf '%s' "$pid"
}

# Chỉ kill khi PID thật sự là waitress của app này (tránh kill nhầm).
is_our_server() {
    local pid="$1"
    [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] || return 1
    tr '\0' ' ' < "/proc/$pid/cmdline" | grep -qE 'waitress-serve|app:app'
}

[ -n "$WAITRESS_BIN" ] && [ -x "$WAITRESS_BIN" ] \
    || fail "không thấy waitress-serve (thử .venv-test/bin, .venv/bin, hoặc PATH — venv chưa đúng?)"

OLD_PID=$(port_pid)
if [ -n "$OLD_PID" ]; then
    if is_our_server "$OLD_PID"; then
        echo "run_server.sh: port $PORT đang bị PID $OLD_PID giữ — kill..."
        kill -TERM "$OLD_PID" 2>/dev/null || true
        waited=0
        while [ "$waited" -lt "$KILL_TIMEOUT" ] && kill -0 "$OLD_PID" 2>/dev/null; do
            sleep 1; waited=$((waited + 1))
        done
        if kill -0 "$OLD_PID" 2>/dev/null; then
            echo "run_server.sh: PID $OLD_PID chưa thoát sau ${KILL_TIMEOUT}s — SIGKILL"
            kill -KILL "$OLD_PID" 2>/dev/null || true
            sleep 1
        fi
        kill -0 "$OLD_PID" 2>/dev/null \
            && fail "không kill được PID $OLD_PID trên port $PORT"
        echo "run_server.sh: đã dừng PID $OLD_PID"
    else
        fail "port $PORT đang bị PID $OLD_PID giữ nhưng không phải waitress/app — không dám kill, kiểm tra tay"
    fi
fi

# Chờ port thật sự trống (phòng TIME_WAIT/LISTEN sót).
waited=0
while [ -n "$(port_pid)" ] && [ "$waited" -lt "$KILL_TIMEOUT" ]; do
    sleep 1; waited=$((waited + 1))
done
[ -n "$(port_pid)" ] && fail "port $PORT vẫn chưa trống sau ${KILL_TIMEOUT}s"

if [ -n "${RENDER_MODE:-}" ]; then
    echo "run_server.sh: start waitress $HOST:$PORT (foreground — giữ process cho Render, log ra stdout)..."
    # exec thay shell bằng waitress: start command KHÔNG được thoát.
    # (Bản trước nohup + exit 0 nên Render báo "Application exited early"
    # rồi restart instance liên tục, dù /ping đã 200.)
    exec "$WAITRESS_BIN" --host="$HOST" --port="$PORT" --threads=16 app:app \
        3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
fi

echo "run_server.sh: start waitress $HOST:$PORT (log: server.log)..."
# Đóng các fd thừa (3-9) khi start waitress: nếu tiến trình cha (vd watchdog.sh)
# đang giữ fd lock (fd 9 = watchdog.lock), waitress sẽ thừa hưởng và giữ
# lock mãi, làm mọi lần watchdog sau đó đều bị skip. Đóng fd chưa mở là an toàn.
nohup "$WAITRESS_BIN" --host="$HOST" --port="$PORT" --threads=16 app:app \
    >>"$LOG_FILE" 2>&1 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
NEW_PID=$!
disown "$NEW_PID" 2>/dev/null || true

# Chờ server trả /ping 200.
waited=0
while [ "$waited" -lt "$START_TIMEOUT" ]; do
    if kill -0 "$NEW_PID" 2>/dev/null \
       && [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
               "http://127.0.0.1:$PORT/ping" 2>/dev/null)" = "200" ]; then
        echo "run_server.sh: OK — server đang chạy, PID $NEW_PID, /ping 200"
        exit 0
    fi
    sleep 1; waited=$((waited + 1))
done

kill -0 "$NEW_PID" 2>/dev/null \
    && fail "waitress PID $NEW_PID chạy nhưng /ping không 200 sau ${START_TIMEOUT}s (xem server.log)" \
    || fail "waitress PID $NEW_PID đã chết ngay sau khi start (xem server.log)"

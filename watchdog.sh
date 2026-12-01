#!/usr/bin/env bash
# all-tool watchdog — MỘT lần kiểm tra (không vòng lặp vô hạn).
# Cron gọi lặp lại (gợi ý: mỗi 5 phút). Script tự:
#   (1) GET /ping, timeout 5s — chết 2 lần liên tiếp thì restart.
#   (2) POST /api/check-ssl google.com, ngân sách 25s — lỗi/timeout
#       2 lần liên tiếp thì restart (bắt lỗi "server sống nhưng SSL
#       check treo", đúng sự cố tối 30/11).
#   (3) Ghi mọi kết quả + restart vào watchdog.log (kèm mốc thời gian).
#   (4) Chống restart-loop: tối đa 3 restart/giờ, quá thì dừng + ghi log.
# An toàn chạy đồng thời: flock trên watchdog.lock (chạy chồng thì bỏ qua).
# Thoát: 0 = bình thường (kể cả vừa restart xong), 2 = bị chặn bởi giới
# hạn restart/giờ, 1 = lỗi nội bộ script (vd không ghi được state/log).
set -u
cd "$(dirname "$0")"

BASE_URL="http://127.0.0.1:2803"
STATE_FILE="$PWD/watchdog.state"
LOG_FILE="$PWD/watchdog.log"
LOCK_FILE="$PWD/watchdog.lock"
RUN_SERVER="$PWD/run_server.sh"

PING_FAIL_LIMIT=2        # số lần /ping lỗi liên tiếp thì restart
SSL_FAIL_LIMIT=2         # số lần /api/check-ssl lỗi liên tiếp thì restart
MAX_RESTARTS_PER_HOUR=3  # chống restart-loop
HOUR_SECONDS=3600

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] $*" | tee -a "$LOG_FILE"; }

# ---- lock chống chạy đồng thời (flock, không chặn) ----
exec 9>"$LOCK_FILE" 2>/dev/null || { echo "watchdog: không mở được lock file" >&2; exit 1; }
if ! flock -n 9; then
    echo "[$(date '+%Y-%m-%d %H:%M:%S %Z')] watchdog: một lần chạy khác đang chạy — bỏ qua lần này" >>"$LOG_FILE"
    exit 0
fi

# ---- state: PING_FAIL / SSL_FAIL / RESTARTS (epoch, cách nhau bằng space) ----
[ -f "$STATE_FILE" ] || printf 'PING_FAIL=0\nSSL_FAIL=0\nRESTARTS=\n' >"$STATE_FILE"
state_get() { grep -E "^$1=" "$STATE_FILE" 2>/dev/null | tail -n 1 | cut -d= -f2-; }
state_set() { # state_set KEY VALUE — ghi nguyên tử qua file tạm
    local key="$1" value="$2" tmp
    tmp=$(mktemp "$STATE_FILE.tmp.XXXXXX") || exit 1
    grep -vE "^$key=" "$STATE_FILE" 2>/dev/null >"$tmp" || true
    printf '%s=%s\n' "$key" "$value" >>"$tmp"
    mv "$tmp" "$STATE_FILE"
}
prune_restarts() { # bỏ các mốc restart quá 1 giờ, in ra số còn lại
    local now kept="" count=0 ts
    now=$(date +%s)
    for ts in $(state_get RESTARTS); do
        if [ "$((now - ts))" -lt "$HOUR_SECONDS" ]; then
            kept="$kept $ts"; count=$((count + 1))
        fi
    done
    kept=$(echo "$kept" | sed 's/^ //')
    state_set RESTARTS "$kept"
    printf '%s' "$count"
}

do_restart() { # do_restart LÝ_DO — trả 0 nếu đã restart, 2 nếu bị giới hạn chặn
    local reason="$1" recent
    recent=$(prune_restarts)
    if [ "$recent" -ge "$MAX_RESTARTS_PER_HOUR" ]; then
        log "RESTART-BLOCKED: $reason nhưng đã restart $recent lần trong 1 giờ qua (tối đa $MAX_RESTARTS_PER_HOUR) — KHÔNG restart nữa, cần kiểm tra tay"
        return 2
    fi
    log "RESTART: $reason — chạy run_server.sh (lần thứ $((recent + 1)) trong giờ qua)"
    # Nhả lock TRƯỚC khi restart: nếu không, waitress mới sẽ thừa hưởng fd 9
    # (watchdog.lock) và giữ lock mãi, làm mọi lần watchdog sau đó đều bị skip.
    # Script này thoát ngay sau do_restart nên không cần giữ lock nữa.
    flock -u 9 2>/dev/null || true
    exec 9>&- 2>/dev/null || true
    if "$RUN_SERVER" >>"$LOG_FILE" 2>&1; then
        local now
        now=$(date +%s)
        state_set RESTARTS "$(echo "$(state_get RESTARTS) $now" | sed 's/^ //')"
        state_set PING_FAIL 0
        state_set SSL_FAIL 0
        log "RESTART-OK: server đã lên lại sau restart ($reason)"
        return 0
    fi
    log "RESTART-FAIL: run_server.sh thất bại ($reason) — xem server.log"
    return 1
}

# ---- (1) kiểm tra /ping, timeout 5s ----
ping_code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$BASE_URL/ping" 2>/dev/null) \
    || ping_code="000"
if [ "$ping_code" = "200" ]; then
    state_set PING_FAIL 0
    log "PING-OK: /ping 200"
else
    pf=$(state_get PING_FAIL); fails=$(( ${pf:-0} + 1 ))
    state_set PING_FAIL "$fails"
    log "PING-FAIL: /ping trả $ping_code (lỗi liên tiếp: $fails/$PING_FAIL_LIMIT)"
    if [ "$fails" -ge "$PING_FAIL_LIMIT" ]; then
        do_restart "/ping lỗi $fails lần liên tiếp (mã cuối: $ping_code)"
        exit $?
    fi
    exit 0
fi

# ---- (2) kiểm tra chức năng: POST /api/check-ssl google.com, ngân sách 25s ----
ssl_body=$(mktemp) || exit 1
trap 'rm -f "$ssl_body"' EXIT
ssl_start=$(date +%s)
ssl_code=$(curl -s -o "$ssl_body" -w '%{http_code}' --max-time 25 \
    -X POST -H 'Content-Type: application/json' \
    -d '{"domain":"google.com"}' "$BASE_URL/api/check-ssl" 2>/dev/null) \
    || ssl_code="000"
ssl_secs=$(( $(date +%s) - ssl_start ))
if [ "$ssl_code" = "200" ] && [ -s "$ssl_body" ]; then
    state_set SSL_FAIL 0
    log "SSL-OK: POST /api/check-ssl google.com 200 trong ${ssl_secs}s"
else
    sf=$(state_get SSL_FAIL); fails=$(( ${sf:-0} + 1 ))
    state_set SSL_FAIL "$fails"
    log "SSL-FAIL: POST /api/check-ssl google.com trả $ssl_code sau ${ssl_secs}s (lỗi liên tiếp: $fails/$SSL_FAIL_LIMIT)"
    if [ "$fails" -ge "$SSL_FAIL_LIMIT" ]; then
        do_restart "/api/check-ssl lỗi $fails lần liên tiếp (mã cuối: $ssl_code)"
        exit $?
    fi
fi
exit 0

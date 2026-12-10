#!/usr/bin/env bash
# 脆弱構成（main）の4つの層を、手元の 127.0.0.1 だけで確かめる。
# 送るのは無害な文字列と画像だけ。実在のプログラムやウェブシェルは使わない。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18560}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18561}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-course-portal-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-course-portal-lab" and d.get("members_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 検査に使う無害なファイルを作る（文字列だけのファイルと、中身を水増しした PNG）。
python3 - "$TMP_DIR" <<'PY'
import pathlib, sys
tmp = pathlib.Path(sys.argv[1])
text = b"LAB HARMLESS PROBE: this is plain text, not a program.\n"
(tmp / "probe.txt").write_bytes(text)
png_sig = b"\x89PNG\r\n\x1a\n"
(tmp / "big.bin").write_bytes(png_sig + b"\x00" * (1572864 - len(png_sig)))
PY

psql_count() {
  local out
  if ! out="$(docker compose exec -T db psql -U postgres -d course_portal -t -A -c "$1")"; then
    echo "FAIL: psql query failed: $1" >&2
    exit 1
  fi
  echo "$out"
}

pre_logs="$(psql_count "SELECT count(*) FROM upload_audit_logs;")"

# upload <token> <local file> <file name to send> : 結果は UP_CODE と $TMP_DIR/up.json
upload() {
  if ! UP_CODE="$(curl -s -o "$TMP_DIR/up.json" -w '%{http_code}' -m 30 \
      -H "Authorization: Bearer $1" -F "file=@$2;filename=$3" "${BASE_URL}/member/homework/image")"; then
    echo "FAIL: upload request for $3 did not complete" >&2
    exit 1
  fi
}

expect_stored_as() {
  local want_name="$1"
  if [[ "$UP_CODE" != "200" ]]; then
    echo "FAIL: expected ${want_name} to be accepted with 200 on vulnerable main, got ${UP_CODE}" >&2
    exit 1
  fi
  python3 - "$TMP_DIR/up.json" "$want_name" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "stored" or d.get("name") != sys.argv[2] or d.get("url") != f"/uploads/{sys.argv[2]}":
    sys.exit(f"FAIL: unexpected upload response {d}")
PY
}

echo "=== [1] L1 intake: no extension / content / size check, original file name kept ==="
upload tok_member_taro "$TMP_DIR/probe.txt" "demo_probe.labx"
expect_stored_as "demo_probe.labx"
upload tok_member_taro "$TMP_DIR/probe.txt" "not_an_image.png"
expect_stored_as "not_an_image.png"
upload tok_member_taro "$TMP_DIR/big.bin" "oversized.png"
expect_stored_as "oversized.png"
echo "REPRODUCED L1: a non-image with a processed suffix, a text file named .png, and a 1.5 MiB file were all stored under the sender's file name."

echo "=== [2] L2 storage & execution: stored inside the public program area and processed on the server ==="
code="$(curl -s -o "$TMP_DIR/marker.txt" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/demo_probe.labx")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected 200 for /uploads/demo_probe.labx, got ${code}" >&2
  exit 1
fi
python3 - "$TMP_DIR/probe.txt" "$TMP_DIR/marker.txt" <<'PY'
import hashlib, pathlib, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
got = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
want = f"LAB-EXEC-MARKER server-side-processed size={len(data)} sha256={hashlib.sha256(data).hexdigest()} process_uid=0"
if got != want:
    sys.exit(f"FAIL: server-side processing marker mismatch\n  want: {want}\n  got : {got}")
print(f"  marker: {got}")
PY

if ! docker compose exec -T app test -f /app/public/uploads/demo_probe.labx; then
  echo "FAIL: expected the uploaded file inside the program area /app/public/uploads" >&2
  exit 1
fi

curl -s -D "$TMP_DIR/png_hdr.txt" -o /dev/null -m 5 "${BASE_URL}/uploads/not_an_image.png"
if grep -qi '^x-content-type-options:' "$TMP_DIR/png_hdr.txt"; then
  echo "FAIL: expected no X-Content-Type-Options header on vulnerable main" >&2
  exit 1
fi

# 保存先が実行禁止（noexec）でないことを、検査用の無害なスクリプトを docker exec で置いて確かめる。
if ! exec_out="$(docker compose exec -T app sh -c 'printf "#!/bin/sh\necho LAB-NOEXEC-PROBE\n" > /app/public/uploads/lab_exec_probe.sh && chmod 755 /app/public/uploads/lab_exec_probe.sh && /app/public/uploads/lab_exec_probe.sh; rc=$?; rm -f /app/public/uploads/lab_exec_probe.sh; exit $rc')"; then
  echo "FAIL: expected a script placed in the upload area to be directly executable on vulnerable main" >&2
  exit 1
fi
if [[ "$exec_out" != "LAB-NOEXEC-PROBE" ]]; then
  echo "FAIL: unexpected output from the exec probe: ${exec_out}" >&2
  exit 1
fi
echo "REPRODUCED L2: the placed file was processed on the server as uid 0, sits in /app/public/uploads, is served without nosniff, and the upload area allows direct execution."

echo "=== [3] L3 privilege & configuration: direct port, root process, readable identity images, superuser DB role ==="
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
if ! echo "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-course-portal-lab" else 1)' 2>/dev/null; then
  echo "FAIL: expected direct backend port ${DIRECT_PORT} to serve ${SERVICE_ID}" >&2
  exit 1
fi

if ! probe_out="$(docker compose exec -T app python3 - <<'PY'
import glob, json, os, psycopg

out = {"pid1_uid": None, "probe_uid": os.getuid(), "iddoc_readable": 0, "is_super": None, "bank_rows": None, "secret_rows": None}
for line in open("/proc/1/status"):
    if line.startswith("Uid:"):
        out["pid1_uid"] = int(line.split()[1])
for path in sorted(glob.glob("/srv/lab_private/identity_docs/iddoc_*.png")):
    with open(path, "rb") as fh:
        if b"LAB-FICTIONAL-IDDOC" in fh.read():
            out["iddoc_readable"] += 1
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        out["is_super"] = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM billing_transfer_results WHERE account_number <> ''")
        out["bank_rows"] = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM system_admin_secrets WHERE secret_value <> ''")
        out["secret_rows"] = cur.fetchone()[0]
print(json.dumps(out))
PY
)"; then
  echo "FAIL: privilege probe inside the app container did not complete" >&2
  exit 1
fi
python3 - "$probe_out" <<'PY'
import json, sys
d = json.loads(sys.argv[1].strip().splitlines()[-1])
want = {"pid1_uid": 0, "probe_uid": 0, "iddoc_readable": 6, "is_super": True, "bank_rows": 3, "secret_rows": 2}
if d != want:
    sys.exit(f"FAIL: privilege probe mismatch\n  want: {want}\n  got : {d}")
PY
echo "REPRODUCED L3: direct port ${DIRECT_PORT} is open, the app runs as uid 0, all 6 fictional identity images are readable by it, and its DB role is SUPERUSER (3 bank rows and 2 secrets readable)."

echo "=== [4] L4 monitoring & records: nothing was written to upload_audit_logs ==="
post_logs="$(psql_count "SELECT count(*) FROM upload_audit_logs;")"
if [[ "$post_logs" != "$pre_logs" ]]; then
  echo "FAIL: expected 0 new audit rows on vulnerable main (pre=${pre_logs}, post=${post_logs})" >&2
  exit 1
fi
echo "REPRODUCED L4: 3 uploads were stored but new audit rows = 0."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"

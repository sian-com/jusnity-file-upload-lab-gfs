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

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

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

# HTTP で話す相手と、docker compose exec で調べる相手が同じ Compose プロジェクトであること。
# 別のコピーや別のプロジェクトが同じポートにいると、HTTP の結果と中身の検査が食い違うので、ここで止める。
if ! gw_port="$(docker compose port gateway 8080 2>/dev/null)" || [[ "$gw_port" != "127.0.0.1:${PORT}" ]]; then
  fail "this Compose project does not publish gateway:8080 on 127.0.0.1:${PORT} (got '${gw_port:-none}'); check COMPOSE_PROJECT_NAME and LAB_PORT"
fi

# 実行ごとの目印。送るファイルの名前と中身に入れ、HTTP の結果とコンテナ・DB の中身を突き合わせる（前回の残りでは通らない）。
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
LABX_NAME="demo_probe_${RUN_ID}.labx"
FAKE_NAME="not_an_image_${RUN_ID}.png"
BIG_NAME="oversized_${RUN_ID}.png"

# 検査に使う無害なファイルを作る（文字列だけのファイルと、中身を水増しした PNG）。
python3 - "$TMP_DIR" "$RUN_ID" <<'PY'
import pathlib, sys
tmp, run_id = pathlib.Path(sys.argv[1]), sys.argv[2]
text = f"LAB HARMLESS PROBE {run_id}: this is plain text, not a program.\n".encode()
(tmp / "probe.txt").write_bytes(text)
head = b"\x89PNG\r\n\x1a\n" + f"LAB-OVERSIZED {run_id}".encode()
(tmp / "big.bin").write_bytes(head + b"\x00" * (1572864 - len(head)))
PY

psql_value() {
  local out
  if ! out="$(docker compose exec -T db psql -U postgres -d course_portal -t -A -c "$1")"; then
    fail "psql query failed: $1"
  fi
  echo "$out"
}

pre_logs="$(psql_value "SELECT count(*) FROM upload_audit_logs;")"
pre_subs="$(psql_value "SELECT count(*) FROM homework_submissions;")"

# upload <token> <local file> <file name to send> : 結果は UP_CODE と $TMP_DIR/up.json
upload() {
  if ! UP_CODE="$(curl -s -o "$TMP_DIR/up.json" -w '%{http_code}' -m 30 \
      -H "Authorization: Bearer $1" -F "file=@$2;filename=$3" "${BASE_URL}/member/homework/image")"; then
    fail "upload request for $3 did not complete"
  fi
}

expect_stored_as() {
  local want_name="$1"
  if [[ "$UP_CODE" != "200" ]]; then
    fail "expected ${want_name} to be accepted with 200 on vulnerable main, got ${UP_CODE}"
  fi
  python3 - "$TMP_DIR/up.json" "$want_name" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "stored" or d.get("name") != sys.argv[2] or d.get("url") != f"/uploads/{sys.argv[2]}":
    sys.exit(f"FAIL: unexpected upload response {d}")
PY
}

echo "=== [1] L1 intake: no extension / content / size check, original file name kept ==="
upload tok_member_taro "$TMP_DIR/probe.txt" "$LABX_NAME"
expect_stored_as "$LABX_NAME"
upload tok_member_taro "$TMP_DIR/probe.txt" "$FAKE_NAME"
expect_stored_as "$FAKE_NAME"
upload tok_member_taro "$TMP_DIR/big.bin" "$BIG_NAME"
expect_stored_as "$BIG_NAME"
echo "REPRODUCED L1: a non-image with a processed suffix, a text file named .png, and a 1.5 MiB file were all stored under the sender's file name (run ${RUN_ID})."

echo "=== [2] L2 storage & execution: stored inside the public program area and processed on the server ==="
code="$(curl -s -o "$TMP_DIR/marker.txt" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${LABX_NAME}")"
if [[ "$code" != "200" ]]; then
  fail "expected 200 for /uploads/${LABX_NAME}, got ${code}"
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

# 置かれたファイルが、この Compose プロジェクトの app の /app/public/uploads に、送った中身のまま在ること。
probe_sha="$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$TMP_DIR/probe.txt")"
if ! stored_sha="$(docker compose exec -T app python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "/app/public/uploads/${LABX_NAME}")"; then
  fail "expected the uploaded file inside the program area /app/public/uploads/${LABX_NAME}"
fi
if [[ "$stored_sha" != "$probe_sha" ]]; then
  fail "the file in /app/public/uploads does not match what this run sent (sha256 ${stored_sha} != ${probe_sha})"
fi

# 文字列を .png と名乗らせたファイルが、200 で中身のまま、nosniff なしで返る。
code="$(curl -s -D "$TMP_DIR/png_hdr.txt" -o "$TMP_DIR/png_body.bin" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${FAKE_NAME}")"
if [[ "$code" != "200" ]]; then
  fail "expected 200 for /uploads/${FAKE_NAME}, got ${code}"
fi
if ! cmp -s "$TMP_DIR/png_body.bin" "$TMP_DIR/probe.txt"; then
  fail "the text file named .png was not returned byte-for-byte"
fi
if grep -qi '^x-content-type-options:' "$TMP_DIR/png_hdr.txt"; then
  fail "expected no X-Content-Type-Options header on vulnerable main"
fi

# 保存先が実行禁止（noexec）でないことを、検査用の無害なスクリプトを docker exec で置いて確かめる。
if ! exec_out="$(docker compose exec -T app sh -c 'printf "#!/bin/sh\necho LAB-NOEXEC-PROBE\n" > /app/public/uploads/lab_exec_probe.sh && chmod 755 /app/public/uploads/lab_exec_probe.sh && /app/public/uploads/lab_exec_probe.sh; rc=$?; rm -f /app/public/uploads/lab_exec_probe.sh; exit $rc')"; then
  fail "expected a script placed in the upload area to be directly executable on vulnerable main"
fi
if [[ "$exec_out" != "LAB-NOEXEC-PROBE" ]]; then
  fail "unexpected output from the exec probe: ${exec_out}"
fi
echo "REPRODUCED L2: the placed file was processed on the server as uid 0, sits in /app/public/uploads with the same bytes, a text file named .png is served as-is without nosniff, and the upload area allows direct execution."

echo "=== [3] L3 privilege & configuration: direct port, root process, readable identity images, superuser DB role, admin login from app ==="
# 直通ポートも、このプロジェクトの app が公開しているものであること（別のプロジェクトの直通ポートと取り違えない）。
if ! app_port="$(docker compose port app 8000 2>/dev/null)" || [[ "$app_port" != "127.0.0.1:${DIRECT_PORT}" ]]; then
  fail "this Compose project does not publish app:8000 on 127.0.0.1:${DIRECT_PORT} (got '${app_port:-none}'); check LAB_DIRECT_PORT"
fi
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
if ! echo "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-course-portal-lab" else 1)' 2>/dev/null; then
  fail "expected direct backend port ${DIRECT_PORT} to serve ${SERVICE_ID}"
fi

if ! probe_out="$(docker compose exec -T app python3 - <<'PY'
import glob, json, os, psycopg

base = "/srv/lab_private/identity_docs"
out = {"pid1_uid": None, "probe_uid": os.getuid(), "iddoc_readable": 0, "iddoc_dir_mode": None,
       "iddoc_file_modes": [], "is_super": None, "bank_rows": None, "secret_rows": None, "admin_login_iddocs": None}
for line in open("/proc/1/status"):
    if line.startswith("Uid:"):
        out["pid1_uid"] = int(line.split()[1])
out["iddoc_dir_mode"] = oct(os.stat(base).st_mode & 0o777)
for path in sorted(glob.glob(base + "/iddoc_*.png")):
    out["iddoc_file_modes"].append(oct(os.stat(path).st_mode & 0o777))
    with open(path, "rb") as fh:
        if b"LAB-FICTIONAL-IDDOC" in fh.read():
            out["iddoc_readable"] += 1
out["iddoc_file_modes"] = sorted(set(out["iddoc_file_modes"]))
with psycopg.connect(os.environ["DATABASE_URL"]) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        out["is_super"] = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM billing_transfer_results WHERE account_number <> ''")
        out["bank_rows"] = cur.fetchone()[0]
        cur.execute("SELECT count(*) FROM system_admin_secrets WHERE secret_value <> ''")
        out["secret_rows"] = cur.fetchone()[0]
# docker-compose.yml に書いてある管理者 postgres の固定パスワードで、アプリの位置から入れてしまう。
with psycopg.connect(host="db", port=5432, dbname="course_portal", user="postgres",
                     password="demo_pg_root_pass_change_me", connect_timeout=5) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM identity_documents")
        out["admin_login_iddocs"] = cur.fetchone()[0]
print(json.dumps(out))
PY
)"; then
  fail "privilege probe inside the app container did not complete"
fi
python3 - "$probe_out" <<'PY'
import json, sys
d = json.loads(sys.argv[1].strip().splitlines()[-1])
want = {"pid1_uid": 0, "probe_uid": 0, "iddoc_readable": 6, "iddoc_dir_mode": "0o777", "iddoc_file_modes": ["0o777"],
        "is_super": True, "bank_rows": 3, "secret_rows": 2, "admin_login_iddocs": 6}
if d != want:
    sys.exit(f"FAIL: privilege probe mismatch\n  want: {want}\n  got : {d}")
PY
echo "REPRODUCED L3: direct port ${DIRECT_PORT} is open, the app runs as uid 0, the 6 fictional identity images (dir and files 0777) are readable by it, its DB role is SUPERUSER (3 bank rows and 2 secrets readable), and the admin role accepts the compose password from the app container."

echo "=== [4] L4 monitoring & records: nothing was written to upload_audit_logs ==="
post_logs="$(psql_value "SELECT count(*) FROM upload_audit_logs;")"
post_subs="$(psql_value "SELECT count(*) FROM homework_submissions;")"
run_subs="$(psql_value "SELECT count(*) FROM homework_submissions WHERE stored_name IN ('${LABX_NAME}', '${FAKE_NAME}', '${BIG_NAME}');")"
if [[ "$post_subs" != "$((pre_subs + 3))" || "$run_subs" != "3" ]]; then
  fail "expected exactly this run's 3 submissions in this project's DB (pre=${pre_subs}, post=${post_subs}, this run=${run_subs})"
fi
if [[ "$post_logs" != "$pre_logs" ]]; then
  fail "expected 0 new audit rows on vulnerable main (pre=${pre_logs}, post=${post_logs})"
fi
echo "REPRODUCED L4: this run's 3 uploads were registered as submissions but new audit rows = 0."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"

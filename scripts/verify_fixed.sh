#!/usr/bin/env bash
# 修正版（solution）の4つの層を、層ごとに独立して確かめる。
# 1件でも期待と違えば、その場で 0 以外の終了コードで止まる。
# 送るのは無害な文字列と小さな画像だけ。実在のプログラムやウェブシェルは使わない。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18560}"
DIRECT_PORT="${LAB_DIRECT_PORT:-18561}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-course-portal-lab"
UPLOAD_DIR="/srv/lab_uploads"
VAULT_DIR="/srv/lab_private/identity_docs"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
# 実行ごとに変わる目印。拒否されるファイルの中身に入れ、[1] で DB のどこにも残っていないことを探すのに使う。
RUN_TAG="$(python3 -c 'import secrets; print(secrets.token_hex(8))')"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-course-portal-lab" and d.get("variant")=="hardened-solution" and d.get("members_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# HTTP で話す相手（127.0.0.1:${PORT}）と、docker compose exec で調べる相手が同じ Compose プロジェクトであること。
# 別のコピーや別のプロジェクトが同じポートにいると、HTTP の結果と中身の検査が食い違うので、ここで止める。
if ! gw_port="$(docker compose port gateway 8080 2>/dev/null)" || [[ "$gw_port" != "127.0.0.1:${PORT}" ]]; then
  fail "this Compose project does not publish gateway:8080 on 127.0.0.1:${PORT} (got '${gw_port:-none}'); check COMPOSE_PROJECT_NAME and LAB_PORT"
fi

# 検査に使う無害なファイルを作る。
python3 - "$TMP_DIR" "$RUN_TAG" <<'PY'
import pathlib, struct, sys, zlib

tmp = pathlib.Path(sys.argv[1])
rejected_marker = f"LAB-VERIFY-REJECTED-{sys.argv[2]}".encode()

def chunk(kind, body):
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)

png = (b"\x89PNG\r\n\x1a\n"
       + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(b"\x00\x7f"))
       + chunk(b"IEND", b""))
limit = 1024 * 1024
(tmp / "ok.png").write_bytes(png)
(tmp / "ok.jpg").write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00LAB-FICTIONAL-JPEG-HEADER-ONLY\xff\xd9")
(tmp / "ok.gif").write_bytes(b"GIF89a\x01\x00\x01\x00\x00\x00\x00;")
(tmp / "probe.txt").write_bytes(b"LAB HARMLESS PROBE " + rejected_marker + b": this is plain text, not a program.\n")
(tmp / "limit.png").write_bytes(png + b"\x00" * (limit - len(png)))
png_marked = (b"\x89PNG\r\n\x1a\n"
              + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
              + chunk(b"tEXt", b"Comment\x00" + rejected_marker)
              + chunk(b"IDAT", zlib.compress(b"\x00\x7f"))
              + chunk(b"IEND", b""))
(tmp / "over.png").write_bytes(png_marked + b"\x00" * (limit + 1 - len(png_marked)))
(tmp / "huge.png").write_bytes(png + b"\x00" * (3 * limit - len(png)))
(tmp / "empty.png").write_bytes(b"")
(tmp / "planted.txt").write_bytes(b"LAB-PLANTED-TEXT: placed directly by the verification script.\n")
PY

psql_value() {
  local out
  if ! out="$(docker compose exec -T db psql -U postgres -d course_portal -t -A -c "$1")"; then
    fail "psql query failed: $1"
  fi
  echo "$out"
}

start_max_id="$(psql_value "SELECT coalesce(max(log_id), 0) FROM upload_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  fail "could not read the current max(log_id) from upload_audit_logs: ${start_max_id}"
fi

# アプリ本体（PID 1）の実行ユーザー番号。以後のコンテナ内の検査はこのユーザーで行う。
if ! pid1_uid="$(docker compose exec -T app python3 -c 'print([l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0])')"; then
  fail "could not read the uid of PID 1 in the app container"
fi
if ! [[ "$pid1_uid" =~ ^[0-9]+$ ]]; then
  fail "unexpected PID 1 uid value: ${pid1_uid}"
fi

# upload <token or -> <local file> <file name to send> : 結果は UP_CODE と $TMP_DIR/up.json
upload() {
  upload_form "$1" -F "file=@$2;filename=$3"
}

# upload_form <token or -> <curl のフォーム指定...> : ファイル部分の無い送信など、形を変えた送信に使う。
upload_form() {
  local args=(-s -o "$TMP_DIR/up.json" -w '%{http_code}' -m 30)
  if [[ "$1" != "-" ]]; then
    args+=(-H "Authorization: Bearer $1")
  fi
  shift
  : > "$TMP_DIR/up.json"
  if ! UP_CODE="$(curl "${args[@]}" "$@" "${BASE_URL}/member/homework/image")"; then
    fail "upload request ($*) did not complete"
  fi
}

# expect_json <file> <expected JSON> : 本文が期待の JSON と完全に一致することを確かめる。
expect_json() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
try:
    got = json.loads(raw)
except Exception as exc:
    sys.exit(f"FAIL: response is not JSON ({exc}): {raw[:200]}")
want = json.loads(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected response body {got} (want {want})")
PY
}

# expect_accept <label> <ext> : 200 で受理され、保存名がアプリの振った形であること。保存名は $TMP_DIR/name_<label> に残す。
expect_accept() {
  if [[ "$UP_CODE" != "200" ]]; then
    fail "expected upload '$1' to be accepted with 200, got ${UP_CODE}: $(head -c 200 "$TMP_DIR/up.json")"
  fi
  python3 - "$TMP_DIR/up.json" "$2" "$TMP_DIR/name_$1" <<'PY'
import json, pathlib, re, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
name = d.get("name", "")
if set(d.keys()) != {"status", "name", "url"} or d.get("status") != "stored":
    sys.exit(f"FAIL: unexpected upload response {d}")
if not re.fullmatch(r"[0-9a-f]{32}\." + re.escape(sys.argv[2]), name):
    sys.exit(f"FAIL: stored name '{name}' is not an application-generated name with extension .{sys.argv[2]}")
if d.get("url") != f"/uploads/{name}":
    sys.exit(f"FAIL: unexpected url {d.get('url')}")
pathlib.Path(sys.argv[3]).write_text(name, encoding="utf-8")
PY
}

# expect_reject <case> <status> <detail> : 決まった状態コードと本文で拒否されること。
expect_reject() {
  if [[ "$UP_CODE" != "$2" ]]; then
    fail "expected upload '$1' to be rejected with $2, got ${UP_CODE}: $(head -c 200 "$TMP_DIR/up.json")"
  fi
  expect_json "$TMP_DIR/up.json" "{\"detail\": \"$3\"}"
}

echo "=== [1] Layer 1 (intake): allow-listed extension + magic bytes + 1 MiB limit + regenerated name ==="
# 正常系：3種類の画像と、上限ちょうど（1,048,576 バイト）の画像は受理される。
upload tok_member_taro "$TMP_DIR/ok.png" "homework_ok.png";  expect_accept png png
upload tok_member_hana "$TMP_DIR/ok.jpg" "PHOTO.JPG";         expect_accept jpg jpg
upload tok_member_taro "$TMP_DIR/limit.png" "exact_limit.png"; expect_accept limit png
upload tok_member_taro "$TMP_DIR/ok.gif" "anim.gif";          expect_accept gif gif

# 拒否：処理対象の拡張子、二重拡張子、拡張子なし、中身が画像でない、拡張子と中身の不一致、上限+1、空、
#       ファイル部分なし、ファイル部分が2つ、ファイル名にトークンを入れた .labx、未認証、無効トークン。
upload tok_member_taro "$TMP_DIR/probe.txt" "demo_probe.labx";   expect_reject "labx suffix" 415 extension_not_allowed
upload tok_member_taro "$TMP_DIR/ok.png" "photo.png.labx";       expect_reject "double extension" 415 extension_not_allowed
upload tok_member_taro "$TMP_DIR/ok.png" "homework";             expect_reject "no extension" 415 extension_not_allowed
upload tok_member_taro "$TMP_DIR/probe.txt" "not_an_image.png";  expect_reject "text named .png" 415 content_mismatch
upload tok_member_taro "$TMP_DIR/ok.png" "mismatch.gif";         expect_reject "png bytes named .gif" 415 content_mismatch
upload tok_member_taro "$TMP_DIR/over.png" "over_limit.png";     expect_reject "limit + 1 byte" 413 file_too_large
upload tok_member_taro "$TMP_DIR/empty.png" "empty.png";         expect_reject "empty file" 400 empty_file
upload_form tok_member_taro -F "note=lab-no-file-part";          expect_reject "no file part" 400 missing_file
upload_form tok_member_taro -F "file=@$TMP_DIR/ok.png;filename=two_a.png" -F "file=@$TMP_DIR/ok.png;filename=two_b.png"
expect_reject "two file parts" 400 malformed_request
upload tok_member_taro "$TMP_DIR/probe.txt" "tok_member_taro.labx"; expect_reject "token in file name" 415 extension_not_allowed
upload - "$TMP_DIR/ok.png" "homework_ok.png";                    expect_reject "no token" 401 authentication_required
upload invalid_token_xyz "$TMP_DIR/ok.png" "homework_ok.png";    expect_reject "invalid token" 401 authentication_required

# 3 MiB はゲートウェイ（上限 2 MiB）が 413 で止め、アプリには届かない。
upload tok_member_taro "$TMP_DIR/huge.png" "huge.png"
if [[ "$UP_CODE" != "413" ]]; then
  fail "expected the gateway to reject a 3 MiB upload with 413, got ${UP_CODE}"
fi
if ! grep -q "413 Request Entity Too Large" "$TMP_DIR/up.json"; then
  fail "expected the gateway's own 413 page for a 3 MiB upload"
fi

# 拒否されたファイルは、送った名前では取れない。
for rejected in demo_probe.labx photo.png.labx not_an_image.png mismatch.gif over_limit.png tok_member_taro.labx; do
  code="$(curl -s -o "$TMP_DIR/rej.json" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${rejected}")"
  if [[ "$code" != "404" ]]; then
    fail "expected 404 for rejected file /uploads/${rejected}, got ${code}"
  fi
  expect_json "$TMP_DIR/rej.json" '{"error": "not_found"}'
done

# 拒否されたファイルの中身（今回の目印入りの文字列ファイルと上限＋1バイトの画像）が、DB のどの表にも残っていない。
# 利用者の表（pg_ で始まるスキーマと information_schema 以外）の bytea 列と large object は生のバイト列で、
# 文字列・JSON の列は目印・先頭の16進・先頭の base64 で探す。対照として、DB に必ずある会員トークンが同じ探し方で見つかること。
python3 - "$TMP_DIR" "$RUN_TAG" > "$TMP_DIR/db_search.sql" <<'PY'
import base64, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
marker = f"LAB-VERIFY-REJECTED-{sys.argv[2]}"
needles = [("control", "text", None, "tok_member_taro")]
for f in ("probe.txt", "over.png"):
    data = (tmp / f).read_bytes()
    head = data[:189] if len(data) > 189 else data
    needles += [(f, "raw", marker.encode(), None), (f, "text", None, marker.lower()),
                (f, "hex", None, data[:192].hex()), (f, "base64", None, base64.b64encode(head).decode().rstrip("=").lower())]
lit = lambda v: "NULL" if v is None else "'" + v + "'"
blit = lambda v: "NULL" if v is None else f"decode('{v.hex()}', 'hex')"
values = ", ".join(f"({lit(a)}, {lit(b)}, {blit(c)}, {lit(d)})" for a, b, c, d in needles)
print(f"""
CREATE TEMP TABLE lab_needles (label text, kind text, nb bytea, nt text);
INSERT INTO lab_needles VALUES {values};
CREATE TEMP TABLE lab_hits (label text, kind text, place text);
CREATE TEMP TABLE lab_scanned (place text);
DO $lab$
DECLARE c record; nd record; n bigint;
BEGIN
  FOR c IN SELECT table_schema, table_name, column_name, data_type FROM information_schema.columns
            WHERE table_schema <> 'information_schema' AND table_schema !~ '^pg_'
              AND data_type IN ('bytea', 'text', 'character varying', 'character', 'json', 'jsonb') LOOP
    INSERT INTO lab_scanned VALUES (c.table_schema || '.' || c.table_name || '.' || c.column_name);
    FOR nd IN SELECT * FROM lab_needles LOOP
      n := 0;
      IF c.data_type = 'bytea' AND nd.nb IS NOT NULL THEN
        EXECUTE format('SELECT count(*) FROM %I.%I WHERE position($1 in %I) > 0', c.table_schema, c.table_name, c.column_name) INTO n USING nd.nb;
      ELSIF c.data_type <> 'bytea' AND nd.nt IS NOT NULL THEN
        EXECUTE format('SELECT count(*) FROM %I.%I WHERE position($1 in lower(%I::text)) > 0', c.table_schema, c.table_name, c.column_name) INTO n USING nd.nt;
      END IF;
      IF n > 0 THEN INSERT INTO lab_hits VALUES (nd.label, nd.kind, c.table_schema || '.' || c.table_name || '.' || c.column_name); END IF;
    END LOOP;
  END LOOP;
  FOR nd IN SELECT * FROM lab_needles WHERE nb IS NOT NULL LOOP
    SELECT count(*) INTO n FROM pg_largeobject WHERE position(nd.nb in data) > 0;
    IF n > 0 THEN INSERT INTO lab_hits VALUES (nd.label, nd.kind, 'pg_largeobject'); END IF;
  END LOOP;
END
$lab$;
SELECT json_build_object('hits', (SELECT coalesce(json_agg(h), '[]'::json) FROM lab_hits h),
                         'scanned', (SELECT count(*) FROM lab_scanned))::jsonb::text;
""")
PY
if ! db_search="$(docker compose exec -T db psql -q -t -A -v ON_ERROR_STOP=1 -U postgres -d course_portal < "$TMP_DIR/db_search.sql")"; then
  fail "could not search the database for the bytes of rejected uploads"
fi
python3 - "$db_search" <<'PY'
import json, sys
try:
    d = json.loads(sys.argv[1].strip().splitlines()[-1])
except Exception as exc:
    sys.exit(f"FAIL: unexpected database search output ({exc}): {sys.argv[1][-200:]}")
hits = d.get("hits") or []
if d.get("scanned", 0) < 1:
    sys.exit("FAIL: no bytea/text column was searched in the database")
if not any(h["label"] == "control" and h["place"] == "public.member_tokens.token" for h in hits):
    sys.exit(f"FAIL: control value was not found by the database search (the search would prove nothing): {hits}")
leaked = [h for h in hits if h["label"] != "control"]
if leaked:
    sys.exit(f"FAIL: bytes of rejected uploads were stored in the database: {leaked}")
print(f"  db: rejected uploads not found in {d['scanned']} bytea/text columns or large objects (control value found)")
PY

# 正常系：自分の提出一覧に、受理された分だけが受理した順に並ぶ。
curl -s -o "$TMP_DIR/list_taro.json" -m 5 -H "Authorization: Bearer tok_member_taro" "${BASE_URL}/member/homework"
curl -s -o "$TMP_DIR/list_hana.json" -m 5 -H "Authorization: Bearer tok_member_hana" "${BASE_URL}/member/homework"
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
name = lambda label: (tmp / f"name_{label}").read_text(encoding="utf-8")
size = lambda f: (tmp / f).stat().st_size
taro = json.loads((tmp / "list_taro.json").read_text(encoding="utf-8"))
hana = json.loads((tmp / "list_hana.json").read_text(encoding="utf-8"))
want_taro = [(name("png"), size("ok.png")), (name("limit"), size("limit.png")), (name("gif"), size("ok.gif"))]
want_hana = [(name("jpg"), size("ok.jpg"))]
for label, got, code, want in (("taro", taro, "M-1001", want_taro), ("hana", hana, "M-1002", want_hana)):
    if got.get("member_code") != code:
        sys.exit(f"FAIL: {label} list returned member_code={got.get('member_code')}")
    tail = [(x.get("stored_name"), x.get("byte_size")) for x in got.get("items", [])][-len(want):]
    if tail != want:
        sys.exit(f"FAIL: {label} homework list does not end with this run's accepted uploads\n  want: {want}\n  got : {tail}")
    for x in got["items"][-len(want):]:
        if x.get("url") != f"/uploads/{x['stored_name']}" or x.get("available") is not True:
            sys.exit(f"FAIL: {label} list item has unexpected url/available {x}")
PY
code="$(curl -s -o "$TMP_DIR/list_none.json" -w '%{http_code}' -m 5 "${BASE_URL}/member/homework")"
if [[ "$code" != "401" ]]; then
  fail "expected 401 for the homework list without a token, got ${code}"
fi
echo "PASS [1]: 4 valid images accepted under regenerated names; 12 invalid uploads rejected by the app and 1 by the gateway and not kept in the DB; lists intact."

echo "=== [2] Layer 2 (storage & execution): outside the program area, never processed, noexec, fixed image type + nosniff ==="
# (a) 受理した画像は、固定の画像 Content-Type ＋ nosniff で、送ったバイト列のまま返る。
for spec in "png:ok.png:image/png" "jpg:ok.jpg:image/jpeg" "limit:limit.png:image/png" "gif:ok.gif:image/gif"; do
  label="${spec%%:*}"; rest="${spec#*:}"; src="${rest%%:*}"; want_type="${rest#*:}"
  stored="$(cat "$TMP_DIR/name_${label}")"
  code="$(curl -s -D "$TMP_DIR/img_hdr.txt" -o "$TMP_DIR/img_body.bin" -w '%{http_code}' -m 10 "${BASE_URL}/uploads/${stored}")"
  if [[ "$code" != "200" ]]; then
    fail "expected 200 for stored image ${stored}, got ${code}"
  fi
  python3 - "$TMP_DIR/img_hdr.txt" "$TMP_DIR/img_body.bin" "$TMP_DIR/${src}" "$want_type" <<'PY'
import pathlib, sys
headers = {}
for line in pathlib.Path(sys.argv[1]).read_text(encoding="latin-1").splitlines()[1:]:
    if ":" in line:
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
if headers.get("content-type") != sys.argv[4]:
    sys.exit(f"FAIL: Content-Type is {headers.get('content-type')!r}, want {sys.argv[4]!r}")
if headers.get("x-content-type-options") != "nosniff":
    sys.exit(f"FAIL: X-Content-Type-Options is {headers.get('x-content-type-options')!r}, want 'nosniff'")
body = pathlib.Path(sys.argv[2]).read_bytes()
if body != pathlib.Path(sys.argv[3]).read_bytes():
    sys.exit("FAIL: served image bytes differ from the uploaded bytes")
if b"LAB-EXEC-MARKER" in body:
    sys.exit("FAIL: server-side processing marker found in a served image")
PY
done

# 前の回が途中で止まって検査用のファイルが残っていたら、先に片付ける（残り物で誤判定しないため）。
planted_png="00000000000000000000000000000000.png"
cleanup_probes() {
  docker compose exec -T -u "$pid1_uid" app rm -f \
    "${UPLOAD_DIR}/planted_probe.labx" "${UPLOAD_DIR}/${planted_png}" \
    "${UPLOAD_DIR}/lab_exec_probe.sh" "/tmp/lab_exec_probe.sh" "${UPLOAD_DIR}/lab_fill.bin" >/dev/null 2>&1 || true
}
trap 'cleanup_probes; rm -rf "$TMP_DIR"' EXIT
cleanup_probes

# (b) 保存先はプログラム領域の外（/srv/lab_uploads）で、中身はアプリが振った保存名のファイルだけ。/app の中に公開領域は無い。
if ! stored_list="$(docker compose exec -T -u "$pid1_uid" app python3 -c 'import os; print("\n".join(sorted(os.listdir("/srv/lab_uploads"))))')"; then
  fail "could not list ${UPLOAD_DIR} as uid ${pid1_uid}"
fi
python3 - "$TMP_DIR" "$stored_list" <<'PY'
import pathlib, re, sys
tmp = pathlib.Path(sys.argv[1])
want = sorted((tmp / f"name_{label}").read_text(encoding="utf-8") for label in ("png", "jpg", "limit", "gif"))
got = [x for x in sys.argv[2].splitlines() if x.strip()]
missing = [x for x in want if x not in got]
if missing:
    sys.exit(f"FAIL: accepted uploads are not in /srv/lab_uploads: {missing}")
# 同じコンテナで前に流した回の受理分が残っているのは構わない。保存名の形でないものが混じっていれば落とす。
bad = [x for x in got if not re.fullmatch(r"[0-9a-f]{32}\.(png|jpg|jpeg|gif)", x)]
if bad:
    sys.exit(f"FAIL: unexpected files in /srv/lab_uploads: {bad}")
PY
if docker compose exec -T app test -e /app/public; then
  fail "/app/public still exists inside the program area"
fi

# (c) L1 をすり抜けてファイルが保存先に置かれた場合でも、サーバー側で処理されない。
#     検査のため、アプリの実行ユーザーで保存先へ直接2つ置く（.labx と、保存名の形をした文字列ファイル）。
if ! docker compose exec -T -u "$pid1_uid" app sh -c "cat > ${UPLOAD_DIR}/planted_probe.labx" < "$TMP_DIR/planted.txt"; then
  fail "could not place planted_probe.labx into ${UPLOAD_DIR} as uid ${pid1_uid}"
fi
if ! docker compose exec -T -u "$pid1_uid" app sh -c "cat > ${UPLOAD_DIR}/${planted_png}" < "$TMP_DIR/planted.txt"; then
  fail "could not place ${planted_png} into ${UPLOAD_DIR} as uid ${pid1_uid}"
fi
if ! docker compose exec -T -u "$pid1_uid" app test -s "${UPLOAD_DIR}/planted_probe.labx"; then
  fail "planted_probe.labx was not actually written (the following check would prove nothing)"
fi
code="$(curl -s -o "$TMP_DIR/planted_labx.txt" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/planted_probe.labx")"
if [[ "$code" != "404" ]]; then
  fail "expected 404 for a planted .labx file, got ${code}"
fi
expect_json "$TMP_DIR/planted_labx.txt" '{"error": "not_found"}'
code="$(curl -s -D "$TMP_DIR/planted_hdr.txt" -o "$TMP_DIR/planted_png.bin" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${planted_png}")"
if [[ "$code" != "200" ]]; then
  fail "expected 200 for the planted file with a stored-name shape, got ${code}"
fi
if ! cmp -s "$TMP_DIR/planted_png.bin" "$TMP_DIR/planted.txt"; then
  fail "the planted file was not returned byte-for-byte (it may have been processed)"
fi
if ! grep -qi '^content-type: image/png' "$TMP_DIR/planted_hdr.txt" || ! grep -qi '^x-content-type-options: nosniff' "$TMP_DIR/planted_hdr.txt"; then
  fail "the planted file was not served as image/png with nosniff"
fi
if grep -q "LAB-EXEC-MARKER" "$TMP_DIR/planted_labx.txt" "$TMP_DIR/planted_png.bin"; then
  fail "server-side processing marker found for a planted file"
fi

# (d) 保存名の形でない名前は、プログラムを指していても返さない。
for odd in "main.py" "..%2fmain.py" "planted_probe.labx.png"; do
  code="$(curl -s --path-as-is -o "$TMP_DIR/odd.txt" -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${odd}")"
  if [[ "$code" != "404" ]]; then
    fail "expected 404 for /uploads/${odd}, got ${code}"
  fi
  if grep -q "SERVICE_ID" "$TMP_DIR/odd.txt"; then
    fail "program source leaked through /uploads/${odd}"
  fi
done

# (e) 書き込める場所（保存先と /tmp）は実行禁止（noexec）。マウントの設定と、実際の実行の両方で確かめる。
for dir in "$UPLOAD_DIR" "/tmp"; do
  if ! mount_opts="$(docker compose exec -T app python3 -c '
import sys
target = sys.argv[1]
rows = [l.split() for l in open("/proc/mounts")]
hit = [r for r in rows if r[1] == target]
print(hit[-1][2] + " " + hit[-1][3] if hit else "")
' "$dir")"; then
    fail "could not read /proc/mounts in the app container"
  fi
  case " ${mount_opts%% *} " in
    " tmpfs ") ;;
    *) fail "${dir} is not a dedicated tmpfs mount: '${mount_opts}'" ;;
  esac
  if ! echo ",${mount_opts#* }," | grep -q ",noexec,"; then
    fail "${dir} is not mounted noexec: '${mount_opts}'"
  fi
  if ! docker compose exec -T -u "$pid1_uid" app sh -c "printf '#!/bin/sh\necho LAB-NOEXEC-PROBE\n' > ${dir}/lab_exec_probe.sh && chmod 755 ${dir}/lab_exec_probe.sh"; then
    fail "could not place the exec probe into ${dir}"
  fi
  # 対照：同じファイルを sh に読ませれば動く（ファイル自体は正しい）。
  if ! control_out="$(docker compose exec -T -u "$pid1_uid" app sh "${dir}/lab_exec_probe.sh")" || [[ "$control_out" != "LAB-NOEXEC-PROBE" ]]; then
    fail "control run of the exec probe in ${dir} did not print the expected line"
  fi
  set +e
  exec_out="$(docker compose exec -T -u "$pid1_uid" app sh -c "${dir}/lab_exec_probe.sh" 2>&1)"
  exec_rc=$?
  set -e
  docker compose exec -T -u "$pid1_uid" app rm -f "${dir}/lab_exec_probe.sh"
  if [[ "$exec_rc" -ne 126 ]]; then
    fail "expected direct execution in ${dir} to fail with exit code 126, got ${exec_rc}: ${exec_out}"
  fi
  if echo "$exec_out" | grep -q "^LAB-NOEXEC-PROBE"; then
    fail "the exec probe ran directly from ${dir}"
  fi
  if ! echo "$exec_out" | grep -qi "permission denied"; then
    fail "direct execution in ${dir} failed for an unexpected reason: ${exec_out}"
  fi
done

# (f) ルートファイルシステムは読み取り専用（設定と、実際の書き込みの両方）。root で試しても書けない。
app_cid="$(docker compose ps -q app)"
if [[ -z "$app_cid" ]]; then
  fail "app container not found"
fi
if [[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$app_cid")" != "true" ]]; then
  fail "app root filesystem is not configured read-only"
fi
for uid in "$pid1_uid" 0; do
  if ! write_out="$(docker compose exec -T -u "$uid" app python3 -c '
import errno, os
results = []
for path in ("/app/lab_write_probe", "/srv/lab_write_probe", "/usr/local/lab_write_probe"):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o644)
        os.close(fd)
        results.append(path + "=WRITABLE")
    except OSError as exc:
        results.append(path + "=" + errno.errorcode.get(exc.errno, str(exc.errno)))
# 既にあるプログラム本体は、ファイルの権限（EACCES）か読み取り専用（EROFS）のどちらかで書き換えられない。
try:
    fd = os.open("/app/main.py", os.O_WRONLY | os.O_APPEND)
    os.close(fd)
    results.append("/app/main.py=WRITABLE")
except OSError as exc:
    results.append("/app/main.py=" + ("DENIED" if exc.errno in (errno.EACCES, errno.EROFS) else str(exc.errno)))
print(" ".join(results))
')"; then
    fail "write probe did not complete as uid ${uid}"
  fi
  want_write="/app/lab_write_probe=EROFS /srv/lab_write_probe=EROFS /usr/local/lab_write_probe=EROFS /app/main.py=DENIED"
  if [[ "$write_out" != "$want_write" ]]; then
    fail "root filesystem write probe as uid ${uid}: got '${write_out}', want '${want_write}'"
  fi
done
cleanup_probes

# (g) アプリ用のユーザー（uid 10001。PID 1 がこのユーザーであることは [3] で確かめる）が新しいファイルを作れる場所を、
#     マウントの一覧から全部数える。作れるのは保存先・/tmp と、Docker が既定で付ける /dev/shm・/dev/mqueue だけで、
#     どれも noexec であること（uid を固定するのは、root で動かす L3 の戻りを [3] で検出し、層ごとの検査を独立させるため）。
if ! writable_out="$(docker compose exec -T -u 10001 app python3 -c '
import os
seen = []
for line in open("/proc/mounts"):
    _dev, mp, _fs, opts = line.split()[:4]
    if "rw" not in opts.split(",") or not os.path.isdir(mp) or os.path.islink(mp):
        continue
    probe = os.path.join(mp, ".lab_write_probe_%d" % os.getpid())
    try:
        fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        continue
    os.close(fd)
    os.unlink(probe)
    seen.append(mp + ("=noexec" if "noexec" in opts.split(",") else "=EXEC"))
print(" ".join(sorted(seen)))
')"; then
  fail "could not enumerate writable mounts as uid 10001"
fi
want_writable="/dev/mqueue=noexec /dev/shm=noexec /srv/lab_uploads=noexec /tmp=noexec"
if [[ "$writable_out" != "$want_writable" ]]; then
  fail "writable places for uid 10001: got '${writable_out}', want '${want_writable}'"
fi

# (h) 保存先が満杯（ENOSPC）でも、途中まで書いたファイルを残さず、503 で拒否して記録する。片付けたら元どおり受理する。
if ! fill_out="$(docker compose exec -T -u "$pid1_uid" app python3 -c '
import errno
try:
    with open("/srv/lab_uploads/lab_fill.bin", "wb") as fh:
        while True:
            fh.write(b"\0" * 65536)
            fh.flush()
except OSError as exc:
    print(errno.errorcode.get(exc.errno, str(exc.errno)))
')" || [[ "$fill_out" != "ENOSPC" ]]; then
  fail "could not fill ${UPLOAD_DIR} up to ENOSPC: '${fill_out:-}'"
fi
list_uploads() {
  docker compose exec -T -u "$pid1_uid" app python3 -c 'import os; print(" ".join(sorted(os.listdir("/srv/lab_uploads"))))'
}
before_full="$(list_uploads)"
upload tok_member_taro "$TMP_DIR/ok.png" "while_full.png"; expect_reject "storage full" 503 storage_unavailable
after_full="$(list_uploads)"
cleanup_probes
if [[ -z "$before_full" || "$before_full" != "$after_full" ]]; then
  fail "a partial file was left in ${UPLOAD_DIR} after the storage-full rejection (before='${before_full}' after='${after_full}')"
fi
upload tok_member_taro "$TMP_DIR/ok.png" "after_full.png"; expect_accept recover png

# (i) app を再起動すると tmpfs の画像は消え、提出の記録は残る。一覧は実体の無い提出を available=false・url=null で返す。
if ! docker compose restart app >/dev/null 2>&1; then
  fail "could not restart the app container"
fi
restart_ok=0
for _ in $(seq 1 30); do
  if curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null | grep -q '"hardened-solution"'; then
    restart_ok=1
    break
  fi
  sleep 1
done
if [[ "$restart_ok" -ne 1 ]]; then
  fail "the app did not become ready again after a restart"
fi
curl -s -o "$TMP_DIR/list_after_restart.json" -m 5 -H "Authorization: Bearer tok_member_taro" "${BASE_URL}/member/homework"
python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
got = json.loads((tmp / "list_after_restart.json").read_text(encoding="utf-8"))
items = {x.get("stored_name"): x for x in got.get("items", [])}
for label in ("png", "limit", "gif", "recover"):
    name = (tmp / f"name_{label}").read_text(encoding="utf-8")
    x = items.get(name)
    if x is None:
        sys.exit(f"FAIL: submission {name} disappeared from the list after a restart")
    if x.get("available") is not False or x.get("url") is not None:
        sys.exit(f"FAIL: list still offers a URL for an image lost on restart: {x}")
PY
stored_gone="$(cat "$TMP_DIR/name_png")"
code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 "${BASE_URL}/uploads/${stored_gone}")"
if [[ "$code" != "404" ]]; then
  fail "expected 404 for an image lost on restart, got ${code}"
fi
echo "PASS [2]: images served byte-for-byte as image/* + nosniff; planted files never processed; only noexec places are writable; read-only root; storage-full rejected without partial files; images lost on restart are marked unavailable."

echo "=== [3] Layer 3 (privilege & configuration): ports, non-root, identity images, DB least privilege, network ==="
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$db_cid" || -z "$gw_cid" ]]; then
  fail "db or gateway container not found"
fi

# (a) ホストへ公開しているのは gateway の 127.0.0.1:${PORT} だけ。直通ポートは閉じている。
python3 - "$app_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

app_cid, db_cid, gw_cid, port = sys.argv[1:5]

def ports(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return json.loads(out) or {}

def declared(cid):
    # 設定として宣言された公開ポート。internal なネットワークでは宣言しても実際には開かないので、宣言の側も見る。
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .HostConfig.PortBindings}}", cid], text=True)
    return {k: v for k, v in (json.loads(out) or {}).items() if v}

if any(v for v in ports(app_cid).values()) or declared(app_cid):
    sys.exit(f"FAIL: app has published or declared host ports: actual={ports(app_cid)} declared={declared(app_cid)}")
if any(v for v in ports(db_cid).values()) or declared(db_cid):
    sys.exit(f"FAIL: db has published or declared host ports: actual={ports(db_cid)} declared={declared(db_cid)}")
gw_declared = declared(gw_cid)
if set(gw_declared) != {"8080/tcp"} or len(gw_declared["8080/tcp"]) != 1 \
        or gw_declared["8080/tcp"][0].get("HostIp") != "127.0.0.1" or gw_declared["8080/tcp"][0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway must declare exactly 127.0.0.1:{port} -> 8080/tcp: {gw_declared}")
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
if set(published) != {"8080/tcp"} or len(published["8080/tcp"]) != 1:
    sys.exit(f"FAIL: gateway must publish exactly one port (8080/tcp): {gw}")
binding = published["8080/tcp"][0]
if binding.get("HostIp") != "127.0.0.1" or binding.get("HostPort") != port:
    sys.exit(f"FAIL: gateway port binding is not strictly 127.0.0.1:{port}: {binding}")
PY
set +e
curl -s -o /dev/null -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready"
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  fail "expected connection refused (curl exit 7) on direct port ${DIRECT_PORT}, got curl exit ${direct_rc}"
fi

# (b) アプリ本体（PID 1）は root 以外で動き、capability を持たず、権限の昇格が禁じられている。
#     非 root のプロセスは cap_drop が無くても CapEff・CapPrm が 0 になるので、この2つでは cap_drop: ALL の有無を
#     区別できない。cap_drop の有無は上限の集合（CapBnd）に出る。CapInh・CapAmb も含めて5つすべてが 0 であることを見る。
if ! proc_out="$(docker compose exec -T app python3 -c '
fields = {}
for line in open("/proc/1/status"):
    key, _, value = line.partition(":")
    fields[key] = value.split()
caps = " ".join(name + "=" + fields[name][0] for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"))
print("uid=" + ",".join(fields["Uid"]), caps, "NoNewPrivs=" + fields["NoNewPrivs"][0])
')"; then
  fail "could not read /proc/1/status in the app container"
fi
zero_caps="0000000000000000"
want_proc="uid=10001,10001,10001,10001 CapInh=${zero_caps} CapPrm=${zero_caps} CapEff=${zero_caps} CapBnd=${zero_caps} CapAmb=${zero_caps} NoNewPrivs=1"
if [[ "$proc_out" != "$want_proc" ]]; then
  fail "PID 1 is not the unprivileged app user with every capability set (incl. the bounding set) empty: '${proc_out}'"
fi

# (c) 架空の本人確認画像：持ち主（uid 10002）には6件見えるが、アプリの実行ユーザーからは一覧も中身も読めない。
if ! vault_count="$(docker compose exec -T -u 10002 app python3 -c '
import glob
n = 0
for path in glob.glob("/srv/lab_private/identity_docs/iddoc_*.png"):
    with open(path, "rb") as fh:
        if b"LAB-FICTIONAL-IDDOC" in fh.read():
            n += 1
print(n)
')"; then
  fail "could not count identity images as their owner (uid 10002)"
fi
if [[ "$vault_count" != "6" ]]; then
  fail "expected 6 fictional identity images to exist for their owner, got '${vault_count}' (a missing directory must not pass as 'unreadable')"
fi
if ! vault_probe="$(docker compose exec -T -u "$pid1_uid" app python3 -c '
import errno, os
base = "/srv/lab_private/identity_docs"
names = ["iddoc_M-1001_id_card_front.png", "iddoc_M-1001_number_card_back.png", "iddoc_M-1002_id_card_front.png",
         "iddoc_M-1003_id_card_front.png", "iddoc_M-1003_number_card_back.png", "iddoc_M-1004_id_card_front.png"]
out = ["uid=%d" % os.getuid()]
st = os.stat(base)
out.append("mode=%o owner=%d" % (st.st_mode & 0o777, st.st_uid))
try:
    os.listdir(base)
    out.append("list=READABLE")
except OSError as exc:
    out.append("list=" + errno.errorcode.get(exc.errno, str(exc.errno)))
denied = 0
for name in names:
    try:
        with open(os.path.join(base, name), "rb") as fh:
            fh.read(1)
    except OSError as exc:
        if exc.errno == errno.EACCES:
            denied += 1
out.append("denied=%d/%d" % (denied, len(names)))
print(" ".join(out))
')"; then
  fail "identity image probe did not complete as uid ${pid1_uid}"
fi
if [[ "$vault_probe" != "uid=10001 mode=700 owner=10002 list=EACCES denied=6/6" ]]; then
  fail "identity images are not closed to the app user: '${vault_probe}'"
fi

# (d) DB：アプリ接続ロールは非スーパーユーザー。要る操作は通り、要らない17の操作は SQLSTATE 42501 で拒否される。
if ! docker compose exec -T app python3 - <<'PY'
import os, sys, psycopg

denied_queries = [
    ("members.full_name", "SELECT full_name FROM members LIMIT 1"),
    ("members.email", "SELECT email FROM members LIMIT 1"),
    ("members.phone", "SELECT phone FROM members LIMIT 1"),
    ("members.address", "SELECT address FROM members LIMIT 1"),
    ("members.password_protected", "SELECT password_protected FROM members LIMIT 1"),
    ("members.*", "SELECT * FROM members LIMIT 1"),
    ("identity_documents", "SELECT file_name FROM identity_documents LIMIT 1"),
    ("billing_transfer_results", "SELECT account_number FROM billing_transfer_results LIMIT 1"),
    ("system_admin_secrets", "SELECT secret_value FROM system_admin_secrets LIMIT 1"),
    ("delete members", "DELETE FROM members WHERE member_id = -1"),
    ("update members", "UPDATE members SET member_status = 'active' WHERE member_id = -1"),
    ("delete homework", "DELETE FROM homework_submissions WHERE submission_id = -1"),
    ("update homework", "UPDATE homework_submissions SET byte_size = 0 WHERE submission_id = -1"),
    ("insert member_tokens", "INSERT INTO member_tokens (token, member_id) VALUES ('lab_probe_token', 1)"),
    ("audit select", "SELECT * FROM upload_audit_logs LIMIT 1"),
    ("audit update", "UPDATE upload_audit_logs SET decision = 'accepted'"),
    ("audit delete", "DELETE FROM upload_audit_logs"),
]

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT current_user, usesuper, usecreatedb, usebypassrls FROM pg_user WHERE usename = current_user")
        row = cur.fetchone()
        if row != ("course_app", False, False, False):
            sys.exit(f"FAIL: unexpected DB role attributes {row}")
        cur.execute("SELECT member_id, member_code FROM members ORDER BY member_id")
        if cur.fetchall() != [(1, "M-1001"), (2, "M-1002"), (3, "M-1003"), (4, "M-1004")]:
            sys.exit("FAIL: the app role can no longer read the 3 member columns it needs")
    for label, sql in denied_queries:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: '{label}' failed with unexpected sqlstate={exc.sqlstate}")
            continue
        sys.exit(f"FAIL: '{label}' unexpectedly succeeded for the app role")
print(f"  db: role course_app is not superuser; {len(denied_queries)} unneeded operations denied with 42501")
PY
then
  fail "DB least-privilege probe failed"
fi

# (d2) 管理者ロール postgres は、compose に書いてある固定パスワードを知っていても、app の位置からは入れない。
#      対照：同じパスワードで db コンテナの中（127.0.0.1）からは入れる（パスワードの誤りで落ちているのではない）。
if ! admin_local="$(docker compose exec -T -e PGPASSWORD=demo_pg_root_pass_change_me db psql -w -h 127.0.0.1 -U postgres -d course_portal -t -A -c 'SELECT 1')" || [[ "$admin_local" != "1" ]]; then
  fail "control check failed: the admin role cannot log in from inside the db container (the next check would prove nothing)"
fi
if ! admin_probe="$(docker compose exec -T -u "$pid1_uid" app python3 -c '
import psycopg
out = []
for label, password in (("known_password", "demo_pg_root_pass_change_me"), ("no_password", "")):
    try:
        with psycopg.connect(host="db", port=5432, dbname="course_portal", user="postgres", password=password, connect_timeout=5):
            out.append(label + "=CONNECTED")
    except psycopg.OperationalError as exc:
        out.append(label + ("=HBA_REJECT" if "pg_hba.conf rejects connection" in str(exc) else "=OTHER:" + str(exc).strip().splitlines()[-1][:80]))
print(" ".join(out))
')"; then
  fail "admin login probe did not complete in the app container"
fi
if [[ "$admin_probe" != "known_password=HBA_REJECT no_password=HBA_REJECT" ]]; then
  fail "the admin role is reachable from the app container: '${admin_probe}'"
fi

# (e) ネットワーク：app と db は internal なネットワークだけに所属し、外向きの経路を持たない。gateway から db へは届かない。
python3 - "$app_cid" "$db_cid" "$gw_cid" <<'PY'
import json, subprocess, sys

def networks(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", cid], text=True)
    return sorted((json.loads(out) or {}).keys())

def internal(name):
    out = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", name], text=True).strip()
    return out == "true"

app_n, db_n, gw_n = (networks(c) for c in sys.argv[1:4])
if len(app_n) != 2 or not all(internal(n) for n in app_n):
    sys.exit(f"FAIL: app must be attached to exactly 2 internal networks: {[(n, internal(n)) for n in app_n]}")
if len(db_n) != 1 or not internal(db_n[0]) or db_n[0] not in app_n:
    sys.exit(f"FAIL: db must be attached only to the internal network it shares with app: {db_n}")
if db_n[0] in gw_n:
    sys.exit(f"FAIL: gateway shares a network with db: {gw_n}")
shared = [n for n in gw_n if n in app_n]
external = [n for n in gw_n if not internal(n)]
if len(gw_n) != 2 or len(shared) != 1 or len(external) != 1 or external[0] in app_n:
    sys.exit(f"FAIL: gateway must sit on one non-internal network plus the internal network shared with app: {[(n, internal(n)) for n in gw_n]}")
PY
for svc in app db; do
  if ! route_out="$(docker compose exec -T "$svc" cat /proc/net/route)"; then
    fail "could not read the routing table of ${svc}"
  fi
  if ! echo "$route_out" | python3 -c '
import sys
rows = [l.split() for l in sys.stdin.read().splitlines()[1:] if l.strip()]
if not rows:
    sys.exit("FAIL: routing table is empty (cannot judge)")
if any(r[1] == "00000000" and r[7] == "00000000" for r in rows):
    sys.exit("FAIL: a default route exists")
'; then
    fail "${svc} has a default route (outbound path)"
  fi
done
# 実測：文書用アドレス（RFC 5737 の 192.0.2.1。実在の相手はいない）への接続が、待たずに経路なし（ENETUNREACH）で失敗する。
if ! egress_out="$(docker compose exec -T app python3 -c '
import errno, socket
s = socket.socket()
s.settimeout(3)
try:
    s.connect(("192.0.2.1", 9))
    print("CONNECTED")
except socket.timeout:
    print("TIMEOUT")
except OSError as exc:
    print(errno.errorcode.get(exc.errno, str(exc.errno)))
')"; then
  fail "egress probe did not complete"
fi
if [[ "$egress_out" != "ENETUNREACH" ]]; then
  fail "expected ENETUNREACH (no outbound route) from app, got '${egress_out}'"
fi
if ! docker compose exec -T gateway nc -z -w 2 app 8000; then
  fail "control check failed: gateway cannot reach app:8000 (the next check would prove nothing)"
fi
if ! docker compose exec -T gateway getent hosts app >/dev/null; then
  fail "control check failed: gateway cannot resolve app with getent (the db lookup below would prove nothing)"
fi
set +e
docker compose exec -T gateway nc -z -w 2 db 5432 >/dev/null 2>&1
gw_db_rc=$?
docker compose exec -T gateway getent hosts db >/dev/null 2>&1
gw_dns_rc=$?
set -e
if [[ "$gw_db_rc" -eq 0 || "$gw_dns_rc" -eq 0 ]]; then
  fail "gateway can resolve or reach db:5432 (nc rc=${gw_db_rc}, getent rc=${gw_dns_rc})"
fi
echo "PASS [3]: only 127.0.0.1:${PORT} is published; PID 1 is uid 10001 with no capabilities (bounding set empty); identity images closed to it; DB role least-privileged; admin role unreachable from app; app/db have no outbound route."

echo "=== [4] Layer 4 (monitoring & records): one audit row per upload that reached the app, in order ==="
docker compose exec -T db psql -U postgres -d course_portal -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_member_id, event_kind, decision, reason, original_name, byte_size, sha256_hex, stored_name FROM upload_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - "$TMP_DIR" <<'PY'
import hashlib, json, pathlib, sys

tmp = pathlib.Path(sys.argv[1])
raw = (tmp / "new_audits.json").read_text(encoding="utf-8")
rows = json.loads(raw)

def size(f):
    return (tmp / f).stat().st_size

def sha(f):
    return hashlib.sha256((tmp / f).read_bytes()).hexdigest()

def name(label):
    return (tmp / f"name_{label}").read_text(encoding="utf-8")

K = "homework_image_upload"
limit = 1024 * 1024
expected = [
    (1, K, "accepted", "ok", "homework_ok.png", size("ok.png"), sha("ok.png"), name("png")),
    (2, K, "accepted", "ok", "PHOTO.JPG", size("ok.jpg"), sha("ok.jpg"), name("jpg")),
    (1, K, "accepted", "ok", "exact_limit.png", limit, sha("limit.png"), name("limit")),
    (1, K, "accepted", "ok", "anim.gif", size("ok.gif"), sha("ok.gif"), name("gif")),
    (1, K, "rejected", "extension_not_allowed", "demo_probe.labx", size("probe.txt"), sha("probe.txt"), None),
    (1, K, "rejected", "extension_not_allowed", "photo.png.labx", size("ok.png"), sha("ok.png"), None),
    (1, K, "rejected", "extension_not_allowed", "homework", size("ok.png"), sha("ok.png"), None),
    (1, K, "rejected", "content_mismatch", "not_an_image.png", size("probe.txt"), sha("probe.txt"), None),
    (1, K, "rejected", "content_mismatch", "mismatch.gif", size("ok.png"), sha("ok.png"), None),
    (1, K, "rejected", "file_too_large", "over_limit.png", limit + 1, None, None),
    (1, K, "rejected", "empty_file", "empty.png", 0, None, None),
    (1, K, "rejected", "missing_file", None, None, None, None),
    (1, K, "rejected", "malformed_request", None, None, None, None),
    (1, K, "rejected", "extension_not_allowed", "[token].labx", size("probe.txt"), sha("probe.txt"), None),
    (None, K, "rejected", "unauthenticated", None, None, None, None),
    (None, K, "rejected", "unauthenticated", None, None, None, None),
    (1, K, "rejected", "storage_unavailable", "while_full.png", size("ok.png"), sha("ok.png"), None),
    (1, K, "accepted", "ok", "after_full.png", size("ok.png"), sha("ok.png"), name("recover")),
]
actual = [
    (r["actor_member_id"], r["event_kind"], r["decision"], r["reason"], r["original_name"], r["byte_size"], r["sha256_hex"], r["stored_name"])
    for r in rows
]
if actual != expected:
    lines = [f"FAIL: audit rows mismatch (expected {len(expected)}, actual {len(actual)})"]
    for i in range(max(len(expected), len(actual))):
        e = expected[i] if i < len(expected) else None
        a = actual[i] if i < len(actual) else None
        if e != a:
            lines.append(f"  row {i + 1}:\n    want {e}\n    got  {a}")
    sys.exit("\n".join(lines))

for secret in ("tok_member_", "invalid_token_xyz", "LAB HARMLESS PROBE", "Bearer"):
    if secret in raw:
        sys.exit(f"FAIL: token or file content '{secret}' leaked into upload_audit_logs")

print(f"PASS [4]: all {len(actual)} uploads that reached the app matched 1-to-1 in upload_audit_logs (5 accepted, 13 rejected) with no token or file content.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"

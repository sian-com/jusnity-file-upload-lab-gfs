"""教材用の最小会員ポータル（修正版 solution）。

main の4つの層を次のように直している。
- L1 受付      ：拡張子の許可一覧・中身（マジックバイト）・大きさの上限を検査し、保存名をアプリ側で振り直す。
- L2 保存・実行：プログラム領域の外の実行禁止領域（compose が noexec の tmpfs を重ねる）に保存し、
                 配信は固定の画像 Content-Type ＋ nosniff。拡張子でサーバー側の処理に回す経路は無い。
- L3 権限・構成：非 root で動き、DB は最小権限のロールで接続する（Dockerfile・db/init.sql・docker-compose.yml）。
- L4 監視・記録：受理と拒否の両方を、中身やトークンを含めずに upload_audit_logs へ記録する。

アップロードされたファイルの中身は解釈も実行もしない。
"""
import hashlib
import logging
import os
import pathlib
import re
import uuid
from typing import Optional

import psycopg
from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response

app = FastAPI(title="lab_course_portal (hardened)", docs_url=None, redoc_url=None, openapi_url=None)
logger = logging.getLogger("lab_course_portal")

SERVICE_ID = "jusnity-course-portal-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

# L2：保存先はプログラム領域（/app）の外。
UPLOAD_DIR = pathlib.Path("/srv/lab_uploads")

# L1：受け付ける拡張子と、その拡張子で始まっているべき中身（マジックバイト）。
ALLOWED_TYPES = {
    ".png": ("image/png", (b"\x89PNG\r\n\x1a\n",)),
    ".jpg": ("image/jpeg", (b"\xff\xd8\xff",)),
    ".jpeg": ("image/jpeg", (b"\xff\xd8\xff",)),
    ".gif": ("image/gif", (b"GIF87a", b"GIF89a")),
}
MAX_UPLOAD_BYTES = 1024 * 1024
STORED_NAME_RE = re.compile(r"^[0-9a-f]{32}\.(png|jpg|jpeg|gif)$")
EVENT_KIND = "homework_image_upload"


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


def get_conn() -> psycopg.Connection:
    return psycopg.connect(DATABASE_URL)


def current_member(request: Request):
    """固定デモトークンからログイン済みの会員を引く。無ければ None。"""
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("bearer "):
        return None
    token = auth[7:].strip()
    if not token or len(token) > 128:
        return None
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT m.member_id, m.member_code
                  FROM member_tokens t
                  JOIN members m ON m.member_id = t.member_id
                 WHERE t.token = %s AND m.member_status = 'active'
                """,
                (token,),
            )
            row = cur.fetchone()
    if row is None:
        return None
    return {"member_id": row[0], "member_code": row[1]}


def safe_original_name(raw: Optional[str]) -> str:
    """送られたファイル名を記録用に整える（パスを落とし、表示できない文字を除き、120字で切る）。"""
    name = os.path.basename((raw or "").replace("\\", "/"))
    name = "".join(ch for ch in name if ch.isprintable())
    return name[:120]


def insert_audit(
    cur: psycopg.Cursor,
    actor_member_id: Optional[int],
    decision: str,
    reason: str,
    original_name: Optional[str],
    byte_size: Optional[int],
    sha256_hex: Optional[str],
    stored_name: Optional[str],
) -> None:
    # L4：記録するのは「誰が・何を・どう判定されたか」だけ。ファイルの中身とトークンは入れない。
    cur.execute(
        """
        INSERT INTO upload_audit_logs
            (actor_member_id, event_kind, decision, reason, original_name, byte_size, sha256_hex, stored_name)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (actor_member_id, EVENT_KIND, decision, reason, original_name, byte_size, sha256_hex, stored_name),
    )


def reject(
    status_code: int,
    reason: str,
    actor_member_id: Optional[int] = None,
    original_name: Optional[str] = None,
    byte_size: Optional[int] = None,
    sha256_hex: Optional[str] = None,
) -> JSONResponse:
    """拒否を1行記録してから、決まった形のエラーを返す。"""
    with get_conn() as conn:
        with conn.cursor() as cur:
            insert_audit(cur, actor_member_id, "rejected", reason, original_name, byte_size, sha256_hex, None)
        conn.commit()
    detail = "authentication_required" if reason == "unauthenticated" else reason
    return JSONResponse(status_code=status_code, content={"detail": detail})


@app.get("/health")
def health():
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT}


@app.get("/ready")
def ready():
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM members")
                members = cur.fetchone()[0]
    except Exception:
        return JSONResponse(status_code=503, content={"status": "starting", "service": SERVICE_ID})
    return {"status": "ready", "service": SERVICE_ID, "variant": VARIANT, "members_seeded": members}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<h1>lab_course_portal</h1>"
        "<p>fictional online course member portal (local teaching lab, fictional data only).</p>"
    )


@app.post("/member/homework/image")
async def upload_homework_image(request: Request, file: UploadFile = File(...)):
    member = current_member(request)
    if member is None:
        return reject(401, "unauthenticated")
    actor = member["member_id"]
    original_name = safe_original_name(file.filename)

    # L1：大きさの上限。上限より1バイトだけ多く読み、超えていたらそこで拒否する。
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return reject(413, "file_too_large", actor, original_name, len(data))
    if len(data) == 0:
        return reject(400, "empty_file", actor, original_name, 0)
    digest = hashlib.sha256(data).hexdigest()

    # L1：拡張子は最後の1つだけを見て、許可一覧と照らす（photo.png.labx は .labx として拒否）。
    ext = pathlib.PurePosixPath(original_name).suffix.lower()
    if ext not in ALLOWED_TYPES:
        return reject(415, "extension_not_allowed", actor, original_name, len(data), digest)

    # L1：送られてきた Content-Type は信じず、中身の先頭（マジックバイト）が拡張子の種類と合うかを見る。
    _media_type, magics = ALLOWED_TYPES[ext]
    if not any(data.startswith(magic) for magic in magics):
        return reject(415, "content_mismatch", actor, original_name, len(data), digest)

    # L1：保存名はアプリが振り直す（送られた名前は記録にだけ残す）。
    stored_name = f"{uuid.uuid4().hex}{ext}"
    path = UPLOAD_DIR / stored_name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    try:
        # 提出の登録と L4 の記録を同じトランザクションで書く。どちらかが失敗したらファイルも残さない。
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO homework_submissions (member_id, stored_name, original_name, byte_size) VALUES (%s, %s, %s, %s)",
                    (actor, stored_name, original_name, len(data)),
                )
                insert_audit(cur, actor, "accepted", "ok", original_name, len(data), digest, stored_name)
            conn.commit()
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return {"status": "stored", "name": stored_name, "url": f"/uploads/{stored_name}"}


@app.get("/member/homework")
def list_my_homework(request: Request):
    member = current_member(request)
    if member is None:
        return JSONResponse(status_code=401, content={"detail": "authentication_required"})
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT submission_id, stored_name, byte_size FROM homework_submissions WHERE member_id = %s ORDER BY submission_id",
                (member["member_id"],),
            )
            items = [
                {"submission_id": r[0], "stored_name": r[1], "byte_size": r[2], "url": f"/uploads/{r[1]}"}
                for r in cur.fetchall()
            ]
    return {"member_code": member["member_code"], "items": items}


@app.get("/uploads/{name}")
def serve_upload(name: str):
    # L2：アプリが振った保存名の形だけを配信する。それ以外の名前（.labx など）は、
    # 保存先に実在していても 404。拡張子でサーバー側の処理に回す経路は無い。
    if not STORED_NAME_RE.fullmatch(name):
        return JSONResponse(status_code=404, content={"error": "not_found"})
    path = UPLOAD_DIR / name
    if not path.is_file():
        return JSONResponse(status_code=404, content={"error": "not_found"})
    media_type = ALLOWED_TYPES[pathlib.PurePosixPath(name).suffix][0]
    return Response(
        content=path.read_bytes(),
        media_type=media_type,
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Disposition": f'inline; filename="{name}"',
            "Cache-Control": "private, no-store",
        },
    )

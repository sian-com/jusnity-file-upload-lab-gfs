"""教材用の最小会員ポータル（脆弱版 main）。

公式発表にある「画像アップロード機能におけるプログラムの不具合を悪用され、外部から
不正なプログラムを設置・実行された」「サーバーのアクセス権限設定に不備があった」という
構造を、架空データだけのローカル環境で安全に再現するための最小アプリ。

実在のプログラムやウェブシェルは一切含まない。アップロードされたファイルの中身は
決して解釈・実行しない。〈サーバーに置けたファイルが処理対象になってしまう〉構造
だけを、固定の無害な目印（LAB-EXEC-MARKER）で示す。
"""
import hashlib
import os
import pathlib

import psycopg
from fastapi import FastAPI, File, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse

app = FastAPI(title="lab_course_portal (vulnerable)", docs_url=None, redoc_url=None, openapi_url=None)

SERVICE_ID = "jusnity-course-portal-lab"
VARIANT = "vulnerable-main"
BASE_DIR = pathlib.Path(__file__).resolve().parent
DATABASE_URL = os.environ["DATABASE_URL"]

# 脆弱性（L2 保存・実行層）：アップロード先が、アプリが配信する公開領域の中にあり、
# さらにプログラムと同じ /app の内側にある。
UPLOAD_DIR = BASE_DIR / "public" / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# サーバーが〈処理対象〉とみなす拡張子（教材用の目印。実在の言語処理系では実行しない）。
EXECUTABLE_SUFFIX = ".labx"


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


def run_server_side_marker(path: pathlib.Path) -> str:
    """教材用の無害な「実行」の目印。

    ファイルの中身は解釈しない。サーバー上の処理対象になったことを示すため、固定の
    文言・ファイルのバイト長・SHA-256・このプロセスの実行ユーザー番号だけを返す。
    OS コマンドの実行・eval・中身による分岐は一切しない。
    """
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    return f"LAB-EXEC-MARKER server-side-processed size={len(data)} sha256={digest} process_uid={os.getuid()}"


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
        return JSONResponse(status_code=401, content={"detail": "authentication_required"})
    # 脆弱性（L1 受付層）：拡張子・中身（マジックバイト）・大きさを一切検査せず、
    # 送られたファイル名のまま公開領域へ保存する。
    data = await file.read()
    name = os.path.basename(file.filename or "")
    if name in ("", ".", ".."):
        name = "upload.bin"
    (UPLOAD_DIR / name).write_bytes(data)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO homework_submissions (member_id, stored_name, original_name, byte_size) VALUES (%s, %s, %s, %s)",
                (member["member_id"], name, name, len(data)),
            )
        conn.commit()
    # 記録の欠落（L4 監視・記録層）：受付も拒否も upload_audit_logs に残さない。
    return {"status": "stored", "name": name, "url": f"/uploads/{name}"}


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
    # 脆弱性（L2 保存・実行層）：公開領域に置かれたファイルを配信するとき、処理対象の
    # 拡張子ならサーバー側の処理（教材用の無害な目印）を走らせてしまう。
    path = UPLOAD_DIR / os.path.basename(name)
    if not path.is_file():
        return JSONResponse(status_code=404, content={"error": "not_found"})
    if path.suffix == EXECUTABLE_SUFFIX:
        return PlainTextResponse(run_server_side_marker(path))
    return FileResponse(path)

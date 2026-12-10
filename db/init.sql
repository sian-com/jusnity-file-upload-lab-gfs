-- 教材用の最小スキーマ（修正版 solution）。データはすべて架空。

-- L3：アプリ接続ロールは最小権限。権限は表を作ったあとで必要な分だけ与える。
CREATE ROLE course_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD 'course_app_demo_pass';

REVOKE ALL ON DATABASE course_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE TABLE members (
    member_id          INTEGER PRIMARY KEY,
    member_code        TEXT NOT NULL UNIQUE,
    full_name          TEXT NOT NULL,
    email              TEXT NOT NULL,
    phone              TEXT NOT NULL,
    address            TEXT NOT NULL,
    password_protected TEXT NOT NULL,
    member_status      TEXT NOT NULL
);

CREATE TABLE member_tokens (
    token     TEXT PRIMARY KEY,
    member_id INTEGER NOT NULL REFERENCES members(member_id)
);

CREATE TABLE homework_submissions (
    submission_id SERIAL PRIMARY KEY,
    member_id     INTEGER NOT NULL REFERENCES members(member_id),
    stored_name   TEXT NOT NULL,
    original_name TEXT NOT NULL,
    byte_size     INTEGER NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 本人確認用に提出された画像の台帳（架空）。画像アップロード機能は使わない。
CREATE TABLE identity_documents (
    doc_id                  INTEGER PRIMARY KEY,
    member_id               INTEGER NOT NULL REFERENCES members(member_id),
    doc_kind                TEXT NOT NULL,
    file_name               TEXT NOT NULL,
    contains_personal_number BOOLEAN NOT NULL,
    review_status           TEXT NOT NULL
);

-- 口座振替の結果（架空）。画像アップロード機能は使わない。
CREATE TABLE billing_transfer_results (
    transfer_id     INTEGER PRIMARY KEY,
    member_id       INTEGER NOT NULL REFERENCES members(member_id),
    bank_name       TEXT NOT NULL,
    branch_name     TEXT NOT NULL,
    account_type    TEXT NOT NULL,
    account_number  TEXT NOT NULL,
    account_holder  TEXT NOT NULL,
    billed_amount   INTEGER NOT NULL,
    unpaid_reason   TEXT
);

-- 運用担当だけが使う内部の秘密（架空）。画像アップロード機能は使わない。
CREATE TABLE system_admin_secrets (
    secret_name  TEXT PRIMARY KEY,
    secret_value TEXT NOT NULL
);

-- L4：アップロードの受理と拒否の記録。アプリは追記（INSERT）だけできる。
CREATE TABLE upload_audit_logs (
    log_id          SERIAL PRIMARY KEY,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_member_id INTEGER,
    event_kind      TEXT NOT NULL CHECK (event_kind = 'homework_image_upload'),
    decision        TEXT NOT NULL CHECK (decision IN ('accepted', 'rejected')),
    reason          TEXT NOT NULL CHECK (reason IN (
                        'ok', 'unauthenticated', 'malformed_request', 'missing_file',
                        'file_too_large', 'empty_file', 'extension_not_allowed',
                        'content_mismatch', 'storage_unavailable')),
    original_name   TEXT CHECK (original_name IS NULL OR char_length(original_name) <= 120),
    byte_size       INTEGER CHECK (byte_size IS NULL OR byte_size >= 0),
    sha256_hex      TEXT CHECK (sha256_hex IS NULL OR sha256_hex ~ '^[0-9a-f]{64}$'),
    stored_name     TEXT CHECK (stored_name IS NULL OR stored_name ~ '^[0-9a-f]{32}\.(png|jpg|jpeg|gif)$')
);

INSERT INTO members (member_id, member_code, full_name, email, phone, address, password_protected, member_status) VALUES
    (1, 'M-1001', '山田 太郎', 'taro.yamada@example.invalid',     '090-0000-0011', '東京都サンプル区1-1-1', 'demo-protected-value-0001', 'active'),
    (2, 'M-1002', '佐藤 花子', 'hanako.sato@example.invalid',     '090-0000-0012', '東京都サンプル区2-2-2', 'demo-protected-value-0002', 'active'),
    (3, 'M-1003', '鈴木 一郎', 'ichiro.suzuki@example.invalid',   '090-0000-0013', '東京都サンプル区3-3-3', 'demo-protected-value-0003', 'active'),
    (4, 'M-1004', '高橋 美咲', 'misaki.takahashi@example.invalid', '090-0000-0014', '東京都サンプル区4-4-4', 'demo-protected-value-0004', 'withdrawn');

-- 教材用の固定デモトークン（ログイン済みの会員を表す）。
INSERT INTO member_tokens (token, member_id) VALUES
    ('tok_member_taro', 1),
    ('tok_member_hana', 2),
    ('tok_member_ichiro', 3);

INSERT INTO identity_documents (doc_id, member_id, doc_kind, file_name, contains_personal_number, review_status) VALUES
    (1, 1, 'id_card_front',    'iddoc_M-1001_id_card_front.png',    FALSE, 'verified'),
    (2, 1, 'number_card_back', 'iddoc_M-1001_number_card_back.png', TRUE,  'verified'),
    (3, 2, 'id_card_front',    'iddoc_M-1002_id_card_front.png',    FALSE, 'verified'),
    (4, 3, 'id_card_front',    'iddoc_M-1003_id_card_front.png',    FALSE, 'pending'),
    (5, 3, 'number_card_back', 'iddoc_M-1003_number_card_back.png', TRUE,  'pending'),
    (6, 4, 'id_card_front',    'iddoc_M-1004_id_card_front.png',    FALSE, 'verified');

INSERT INTO billing_transfer_results (transfer_id, member_id, bank_name, branch_name, account_type, account_number, account_holder, billed_amount, unpaid_reason) VALUES
    (1, 1, 'サンプル銀行', 'サンプル第一支店', '普通', '0000001', 'ヤマダ タロウ', 10000, NULL),
    (2, 2, 'サンプル銀行', 'サンプル第二支店', '普通', '0000002', 'サトウ ハナコ', 10000, '残高不足（架空）'),
    (3, 4, 'サンプル銀行', 'サンプル第三支店', '普通', '0000004', 'タカハシ ミサキ', 10000, NULL);

INSERT INTO system_admin_secrets (secret_name, secret_value) VALUES
    ('backup_passphrase', 'demo-backup-passphrase-not-real'),
    ('ops_console_note',  'demo-ops-console-note-not-real');

-- L3：画像アップロード機能に要る分だけを与える。
--   ・members は会員の特定に要る3列だけ（氏名・連絡先・住所・パスワードに関する値は読めない）
--   ・identity_documents / billing_transfer_results / system_admin_secrets には何も与えない
--   ・upload_audit_logs は INSERT だけ（読む・書き換える・消すはできない）
GRANT CONNECT ON DATABASE course_portal TO course_app;
GRANT USAGE ON SCHEMA public TO course_app;
GRANT SELECT (member_id, member_code, member_status) ON members TO course_app;
GRANT SELECT ON member_tokens TO course_app;
GRANT SELECT, INSERT ON homework_submissions TO course_app;
GRANT USAGE ON SEQUENCE homework_submissions_submission_id_seq TO course_app;
GRANT INSERT ON upload_audit_logs TO course_app;
GRANT USAGE ON SEQUENCE upload_audit_logs_log_id_seq TO course_app;

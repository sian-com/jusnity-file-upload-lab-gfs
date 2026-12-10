-- 教材用の最小スキーマ（脆弱版 main）。データはすべて架空。

-- 設定不備（L3）：アプリ接続ロールが SUPERUSER。画像アップロード機能に要らない表まで読める。
CREATE ROLE course_app LOGIN SUPERUSER PASSWORD 'course_app_demo_pass';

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

-- 記録の欠落（L4）：表はあるが、アプリは受付・拒否のどちらも書き込まない。
CREATE TABLE upload_audit_logs (
    log_id          SERIAL PRIMARY KEY,
    logged_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_member_id INTEGER,
    event_kind      TEXT NOT NULL,
    decision        TEXT NOT NULL,
    reason          TEXT NOT NULL,
    original_name   TEXT,
    byte_size       INTEGER,
    sha256_hex      TEXT,
    stored_name     TEXT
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

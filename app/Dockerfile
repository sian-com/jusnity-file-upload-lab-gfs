FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# L3：アプリの実行ユーザー（appuser）と、本人確認画像の持ち主（vaultuser）を分ける。
RUN groupadd -r -g 10001 appuser && useradd -r -u 10001 -g appuser -s /usr/sbin/nologin appuser \
    && groupadd -r -g 10002 vaultuser && useradd -r -u 10002 -g vaultuser -s /usr/sbin/nologin vaultuser

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 教材用の架空の本人確認画像。L3：持ち主だけが読める権限（置き場所 0700・ファイル 0600）にする。
COPY seed_private_files.py /opt/lab_seed/seed_private_files.py
RUN python /opt/lab_seed/seed_private_files.py /srv/lab_private/identity_docs \
    && rm -rf /opt/lab_seed \
    && chown -R vaultuser:vaultuser /srv/lab_private/identity_docs \
    && chmod 0755 /srv/lab_private \
    && chmod 0700 /srv/lab_private/identity_docs \
    && chmod 0600 /srv/lab_private/identity_docs/*

# L2：アップロードの保存先はプログラム領域（/app）の外。実行時は compose が noexec の tmpfs を重ねる。
RUN mkdir -p /srv/lab_uploads && chown appuser:appuser /srv/lab_uploads && chmod 0700 /srv/lab_uploads

# プログラムは root の持ち物のまま置き、実行ユーザーからは読むだけにする。
COPY main.py .
RUN chmod 0444 /app/main.py

USER appuser
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

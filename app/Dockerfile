FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 教材用の架空の本人確認画像を、アプリと同じサーバー（コンテナ）の中に置く。
# 設定不備（L3）：置き場所もファイルも誰でも読み書きできる権限（0777）のまま。
COPY seed_private_files.py /opt/lab_seed/seed_private_files.py
RUN python /opt/lab_seed/seed_private_files.py /srv/lab_private/identity_docs \
    && rm -rf /opt/lab_seed \
    && chmod -R 0777 /srv/lab_private

COPY main.py .

# 設定不備（L3）：実行ユーザーを指定していないので、アプリは root で動く。
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]

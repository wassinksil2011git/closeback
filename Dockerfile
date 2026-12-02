FROM python:3.12-slim

WORKDIR /app

COPY server.py .
COPY index.html admin.html invoices.html messages.html network.html profile.html connect.html closeback-app.html ./
COPY assets ./assets

RUN mkdir -p /data

ENV CLOSEBACK_HOST=0.0.0.0 \
    CLOSEBACK_PORT=8000 \
    CLOSEBACK_DB_PATH=/data/closeback.sqlite3

EXPOSE 8000

CMD ["python", "server.py"]

FROM python:3.11-slim

WORKDIR /app
COPY server/requirements.txt /app/server/requirements.txt
RUN pip install --no-cache-dir -r /app/server/requirements.txt

COPY common /app/common
COPY server /app/server
COPY dashboard /app/dashboard
COPY tests/data /app/tests/data

ENV PYTHONPATH=/app
ENV OGK_DATABASE_URL=sqlite:////data/ogk_server.db
EXPOSE 8443

CMD ["uvicorn", "server.app.main:app", "--host", "0.0.0.0", "--port", "8443", "--workers", "1"]

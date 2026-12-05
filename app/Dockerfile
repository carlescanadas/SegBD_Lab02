FROM python:3.11-slim-bookworm
WORKDIR /app
RUN pip install --no-cache-dir --upgrade pip
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/*.py ./
COPY init_postgres.sql init_postgres_vulnerable.sql init_mysql.sql /app/sql/
# Herramienta administrativa efímera; la cuenta SQL de aplicación usa DML mínimo.
# Los comentarios de Dockerfile deben ir en su propia línea.
USER 0:0
ENTRYPOINT ["python"]

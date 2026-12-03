# Disposable lab image for the Postgres reference application.
# Pinned to the project's own psycopg version (see requirements.lock).
FROM python:3.12-slim
# psycopg-binary 3.3.6 ships only the compiled extension and does NOT
# declare a dependency on the psycopg package itself, so both must be
# installed explicitly. The import check fails the build if the driver
# is ever incomplete again, instead of the container dying at startup.
RUN pip install --no-cache-dir psycopg==3.3.6 psycopg-binary==3.3.6 \
    && python -c "import psycopg; print(psycopg.__version__)"
COPY app.py /app/app.py
WORKDIR /app
EXPOSE 8000
CMD ["python", "app.py"]

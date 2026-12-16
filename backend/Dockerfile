FROM python:3.12-slim

# Non-privileged service account. The application source is owned by root and
# read-only for this user, so even if the app is compromised via RCE the code
# itself cannot be overwritten - only the runtime state below is writable.
RUN groupadd -g 1001 appuser \
    && useradd -u 1001 -g appuser -s /usr/sbin/nologin appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Make the whole tree read-only, then carve out the writable runtime state:
#   /app/instance -> SQLite database (Flask-SQLAlchemy instance path)
#   /app/uploads  -> user-uploaded files
RUN chmod -R a-w /app \
    && mkdir -p /app/instance /app/uploads \
    && chown -R appuser:appuser /app/instance /app/uploads \
    && chmod -R u+w /app/instance /app/uploads

# Source tree is read-only, so never try to write .pyc files
ENV PYTHONDONTWRITEBYTECODE=1

USER appuser

EXPOSE 5000

CMD ["python", "app.py"]
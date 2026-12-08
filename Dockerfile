FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    BFD_HOST=0.0.0.0 BFD_DATABASE=/data/security.db BFD_LOG_FILE=/data/security.log
WORKDIR /app
COPY monitor/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt waitress==3.0.2
COPY monitor/ .
RUN useradd --create-home --uid 10001 monitor && mkdir /data && chown monitor /data
USER monitor
VOLUME ["/data"]
EXPOSE 5000
# production WSGI server instead of Flask's development server
CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "app:app"]

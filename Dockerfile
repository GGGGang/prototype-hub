FROM python:3.11-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 TZ=Asia/Shanghai HUB_DATA_DIR=/app/data HUB_HOST=0.0.0.0 HUB_PORT=8800
COPY LICENSE /app/LICENSE
COPY server.py admin.html verify.html review.html /app/
COPY hub /app/hub
COPY vendor /app/vendor
RUN mkdir -p /app/data && chown 10001:10001 /app/data
USER 10001:10001
VOLUME ["/app/data"]
EXPOSE 8800
CMD ["python3", "/app/server.py"]

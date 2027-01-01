FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 SHOPEE_ENV=live
COPY server.py index.html callback.html ./
RUN python -m py_compile server.py
CMD ["python", "server.py"]

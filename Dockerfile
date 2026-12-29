FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001 /data
COPY app.py scoring.py profile.json index.html .
USER 10001:10001
ENV DATA=/data PYTHONDONTWRITEBYTECODE=1
EXPOSE 8098
CMD ["uvicorn","app:app","--host","0.0.0.0","--port","8098","--no-access-log"]

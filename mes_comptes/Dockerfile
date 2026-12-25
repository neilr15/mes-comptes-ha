FROM python:3.13-alpine
RUN apk add --no-cache openssl tzdata
ENV MC_INGRESS=1 MC_DATA=/data PYTHONUNBUFFERED=1
COPY server.py regles.py index.html /app/
CMD ["python3", "/app/server.py"]

FROM python:3.13-alpine
RUN apk add --no-cache openssh-client openssh-keygen
COPY app.py /app.py
CMD ["python3", "-u", "/app.py"]

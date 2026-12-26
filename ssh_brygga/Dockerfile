FROM python:3.13-alpine
RUN apk add --no-cache openssh-client openssh-keygen
COPY app.py /app.py
RUN printf '#!/bin/sh\nprintf "%%s\\n" "$BRYGGA_PW"\n' > /askpass && chmod 755 /askpass
CMD ["python3", "-u", "/app.py"]

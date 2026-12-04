FROM python:3.11-alpine
RUN apk add --no-cache arp-scan iproute2
WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .
CMD ["python", "-u", "main.py"]

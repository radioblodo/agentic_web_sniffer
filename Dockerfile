FROM python:3.11-slim

# install tshark non-interactively
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    tshark ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY run.py ./
RUN mkdir -p /data /artifacts

ENV PYTHONUNBUFFERED=1

# Expect OPENAI_API_KEY (or your model creds) at runtime
CMD ["python", "run.py", "data/sample.pcap"]

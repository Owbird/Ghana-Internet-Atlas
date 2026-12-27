FROM python:3.14-slim
LABEL org.opencontainers.image.source="https://github.com/Owbird/Ghana-Internet-Atlas" \
      datahub.collector="true" \
      datahub.project="ghana-internet-atlas" \
      datahub.role="collector"

WORKDIR /app
COPY requirements.txt ./
RUN apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir -r requirements.txt \
    && useradd --system --create-home --user-group atlas \
    && install -d -o atlas -g atlas /data
COPY atlas_db.py build_prefixes.py collect_cells.py scan.py schema.sql ./
COPY migrations/001_cellular.sql ./migrations/

WORKDIR /data
ENV OPENCELLID_DATA_DIR=/data/opencellid
USER atlas
ENTRYPOINT ["python", "-u"]
CMD ["/app/scan.py"]

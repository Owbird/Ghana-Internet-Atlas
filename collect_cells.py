#!/usr/bin/env python3
"""Download Ghana OpenCellID snapshots daily at 03:00 UTC."""
import csv
import gzip
import hashlib
import logging
import os
import pathlib
import shutil
import io
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

import psycopg

ROOT = pathlib.Path(__file__).resolve().parent
LOG = logging.getLogger(__name__)


def snapshot_directory():
    return pathlib.Path(os.environ.get('OPENCELLID_DATA_DIR') or ROOT / 'data' / 'opencellid')


def download(day):
    token = os.environ['OPENCELLID_API_KEY'].strip()
    if not token:
        raise ValueError('Empty OpenCellID token')
    directory = snapshot_directory()
    directory.mkdir(parents=True, exist_ok=True)
    dest = directory / f'620-{day}.csv.gz'
    def validate(path):
        with gzip.open(path, 'rt', newline='') as stream:
            count = 0
            for row in csv.reader(stream):
                if len(row) != 14 or row[1] != '620':
                    raise ValueError('Unexpected CSV record')
                count += 1
        if not count:
            raise ValueError('Empty dataset')
        return count
    if dest.exists():
        LOG.info('Already downloaded %s (%d rows)', dest.name, validate(dest))
        return dest
    tmp = dest.with_suffix('.part')
    headers = {'User-Agent': 'Mozilla/5.0', 'Referer': 'https://opencellid.org/downloads/'}
    try:
        form = urllib.parse.urlencode({'token': token}).encode()
        with urllib.request.urlopen(urllib.request.Request('https://opencellid.org/downloads.php', data=form, headers=headers), timeout=60) as response:
            if b'file=620.csv.gz' not in response.read():
                raise ValueError('Ghana export not listed')
        url = 'https://opencellid.org/ocid/downloads?' + urllib.parse.urlencode({'token': token, 'type': 'mcc', 'file': '620.csv.gz'})
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as response, tmp.open('wb') as stream:
            shutil.copyfileobj(response, stream)
        count = validate(tmp)
        digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
        tmp.replace(dest)
        LOG.info('Saved %s: %d rows, SHA256 %s', dest.name, count, digest)
    finally:
        tmp.unlink(missing_ok=True)
    return dest


def ingest(path, day):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    with gzip.open(path, 'rt', newline='') as stream:
        rows = list(csv.reader(stream))
    if not rows or any(len(r) != 14 or r[1] != '620' or r[10] not in ('0', '1') for r in rows):
        raise ValueError('Invalid Ghana snapshot')
    if len({tuple(r[:6]) for r in rows}) != len(rows):
        raise ValueError('Duplicate cell identity')
    buf = io.StringIO()
    csv.writer(buf, lineterminator='\n').writerows(rows)
    sql = f"""
INSERT INTO mobile_networks(mcc,mnc) SELECT DISTINCT mcc,mnc FROM cell_stage ON CONFLICT DO NOTHING;
INSERT INTO cell_snapshots(source,mcc,snapshot_date,sha256,row_count,source_url) VALUES ('OpenCellID',620,'{day}', '{digest}',{len(rows)},'https://opencellid.org/downloads/') ON CONFLICT DO NOTHING;
INSERT INTO cell_observations(snapshot_id,radio,mcc,mnc,area,cell,unit,lon,lat,range_m,samples,changeable,source_created_at,source_updated_at,average_signal)
SELECT s.id,t.radio,t.mcc,t.mnc,t.area,t.cell,t.unit,t.lon,t.lat,t.range_m,t.samples,t.changeable=1,to_timestamp(t.created_epoch),to_timestamp(t.updated_epoch),t.average_signal FROM cell_stage t JOIN cell_snapshots s ON s.source='OpenCellID' AND s.mcc=t.mcc AND s.snapshot_date='{day}' AND s.sha256='{digest}' ON CONFLICT DO NOTHING;
DO $$ BEGIN IF (SELECT count(*) FROM cell_observations o JOIN cell_snapshots s ON s.id=o.snapshot_id WHERE s.source='OpenCellID' AND s.mcc=620 AND s.snapshot_date='{day}' AND s.sha256='{digest}') <> {len(rows)} THEN RAISE EXCEPTION 'snapshot count mismatch'; END IF; END $$;
"""
    with psycopg.connect(os.environ['DATABASE_URL'], connect_timeout=5) as db, db.cursor() as cursor:
        cursor.execute("SET LOCAL statement_timeout = '300s'")
        cursor.execute("""
            CREATE TEMP TABLE cell_stage (
                radio text, mcc smallint, mnc smallint, area bigint, cell bigint,
                unit integer, lon double precision, lat double precision,
                range_m integer, samples integer, changeable integer,
                created_epoch bigint, updated_epoch bigint, average_signal integer
            ) ON COMMIT DROP
        """)
        with cursor.copy('COPY cell_stage FROM STDIN WITH (FORMAT csv)') as copy:
            copy.write(buf.getvalue())
        cursor.execute(sql)
    path.unlink()
    LOG.info('Imported %d cells for %s; deleted %s', len(rows), day, path.name)


def main():
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    while True:
        now = datetime.now(timezone.utc)
        target = now.replace(hour=3, minute=0, second=0, microsecond=0)
        if now >= target:
            target += timedelta(days=1)
        # Recover files retained after a failed import before scheduling another download.
        for pending in sorted(snapshot_directory().glob('620-*.csv.gz')):
            try:
                day = datetime.strptime(pending.name, '620-%Y-%m-%d.csv.gz').date()
                ingest(pending, day)
            except Exception as exc:
                LOG.error('Pending import failed: %s', type(exc).__name__)
        LOG.info('Next download: %s', target.isoformat())
        while (remaining := (target - datetime.now(timezone.utc)).total_seconds()) > 0:
            time.sleep(min(remaining, 60))
        try:
            ingest(download(target.date()), target.date())
        except Exception as exc:
            LOG.error('Download failed: %s (HTTP status %s); next attempt tomorrow', type(exc).__name__, getattr(exc, 'code', 'n/a'))


if __name__ == '__main__':
    main()

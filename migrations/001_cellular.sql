-- OpenCellID daily country snapshots; absence is not an outage.
CREATE TABLE IF NOT EXISTS mobile_networks (
 mcc smallint NOT NULL CHECK (mcc BETWEEN 100 AND 999),
 mnc smallint NOT NULL CHECK (mnc BETWEEN 0 AND 999),
 operator_name text,
 PRIMARY KEY (mcc,mnc)
);
CREATE TABLE IF NOT EXISTS mobile_network_asns (
 mcc smallint NOT NULL, mnc smallint NOT NULL,
 asn bigint NOT NULL CHECK (asn BETWEEN 1 AND 4294967295),
 confidence text NOT NULL CHECK (confidence IN ('confirmed','provisional')),
 evidence text NOT NULL,
 PRIMARY KEY (mcc,mnc,asn),
 FOREIGN KEY (mcc,mnc) REFERENCES mobile_networks(mcc,mnc)
);
CREATE TABLE IF NOT EXISTS cell_snapshots (
 id bigserial PRIMARY KEY,
 source text NOT NULL DEFAULT 'OpenCellID',
 mcc smallint NOT NULL CHECK (mcc BETWEEN 100 AND 999),
 snapshot_date date NOT NULL,
 fetched_at timestamptz NOT NULL DEFAULT now(),
 sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
 row_count bigint NOT NULL CHECK (row_count >= 0),
 source_url text NOT NULL,
 UNIQUE (source,mcc,snapshot_date,sha256), UNIQUE (id,mcc)
);
CREATE TABLE IF NOT EXISTS cell_observations (
 snapshot_id bigint NOT NULL,
 radio text NOT NULL CHECK (radio <> ''),
 mcc smallint NOT NULL, mnc smallint NOT NULL,
 area bigint NOT NULL, cell bigint NOT NULL, unit integer NOT NULL,
 lon double precision NOT NULL CHECK (lon BETWEEN -180 AND 180),
 lat double precision NOT NULL CHECK (lat BETWEEN -90 AND 90),
 range_m integer NOT NULL, samples integer NOT NULL,
 changeable boolean NOT NULL,
 source_created_at timestamptz NOT NULL, source_updated_at timestamptz NOT NULL,
 average_signal integer NOT NULL,
 PRIMARY KEY (snapshot_id,radio,mcc,mnc,area,cell,unit),
 FOREIGN KEY (snapshot_id,mcc) REFERENCES cell_snapshots(id,mcc) ON DELETE CASCADE,
 FOREIGN KEY (mcc,mnc) REFERENCES mobile_networks(mcc,mnc)
);
CREATE INDEX IF NOT EXISTS cell_observations_identity ON cell_observations(mcc,mnc,radio,area,cell,unit,snapshot_id);
CREATE INDEX IF NOT EXISTS cell_observations_coordinates ON cell_observations(snapshot_id,lat,lon);
CREATE INDEX IF NOT EXISTS cell_snapshots_latest ON cell_snapshots(source,mcc,snapshot_date DESC,fetched_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS mobile_network_asns_asn ON mobile_network_asns(asn);
CREATE OR REPLACE VIEW latest_cell_observations AS
 SELECT o.* FROM cell_observations o JOIN (
  SELECT DISTINCT ON (source,mcc) id FROM cell_snapshots
  ORDER BY source,mcc,snapshot_date DESC,fetched_at DESC,id DESC
 ) s ON s.id=o.snapshot_id;

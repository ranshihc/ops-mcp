-- Synthetic inventory for tests. Every name, address and key here is invented (example.local, RFC 5737 / private ranges).
CREATE SCHEMA inv;

CREATE TABLE inv.vm (
  vm_id text PRIMARY KEY, vm_name text NOT NULL, ip inet, power_state text, cluster text, cpu integer,
  last_seen timestamptz, scope text, secret_note text, uuid text
);
CREATE TABLE inv.host (
  host_id text PRIMARY KEY, hostname text NOT NULL, mgmt_ip inet, platform text, last_seen timestamptz, uuid text
);
CREATE TABLE inv.host_bmc (host_id text, hostname text, bmc_ip inet, PRIMARY KEY (host_id, bmc_ip));
CREATE TABLE inv.sync_status (scope text PRIMARY KEY, last_state text, last_complete_at timestamptz, active boolean);
CREATE TABLE inv.vm_host_history (
  vm_id text, vm_name text, vm_ip inet, host_id text, host_name text, first_seen_at timestamptz, last_seen_at timestamptz
);

INSERT INTO inv.vm VALUES
 ('vm-001', 'web-01', '192.0.2.11', 'on',  'cl-a', 4, now() - interval '1 hour', 'site-a', 'do not return', 'uuid-0001'),
 ('vm-002', 'web-02', '192.0.2.12', 'on',  'cl-a', 4, now() - interval '1 hour', 'site-a', 'do not return', 'uuid-0002'),
 ('vm-003', 'db-01',  '192.0.2.21', 'off', 'cl-b', 8, now() - interval '10 days', 'site-b', 'do not return', 'UUID-0003'),
 ('vm-004', 'dup',    '192.0.2.31', 'on',  'cl-b', 2, now() - interval '1 hour', 'site-b', 'do not return', 'uuid-0004'),
 ('vm-005', 'DUP',    '192.0.2.32', 'on',  'cl-b', 2, now() - interval '1 hour', 'site-b', 'do not return', 'uuid-0005'),
 ('vm-006', 'app-01.example.local', '192.0.2.41', 'on', 'cl-a', 2, now(), 'site-a', 'do not return', NULL);
INSERT INTO inv.vm SELECT 'vm-' || lpad(g::text, 4, '0'), 'bulk-' || g, NULL, 'on', 'cl-c', 1, now(), 'site-a', 'x', NULL FROM generate_series(1000, 1059) g;

-- h-3 shares a name with VM vm-001 but is another machine (different identity); h-4 is the same machine as VM vm-003
INSERT INTO inv.host VALUES
 ('h-1', 'esx-01.example.local', '198.51.100.1', 'esxi', now(), 'uuid-h1'),
 ('h-2', 'esx-02.example.local', '198.51.100.2', 'esxi', now(), 'uuid-h2'),
 ('h-3', 'web-01', '198.51.100.3', 'bare', now(), 'uuid-h3'),
 ('h-4', 'db-01', '198.51.100.4', 'bare', now(), 'uuid-0003');
INSERT INTO inv.host_bmc VALUES ('h-1', 'esx-01.example.local', '203.0.113.1'), ('h-2', 'esx-02.example.local', '203.0.113.2');
INSERT INTO inv.sync_status VALUES ('site-a', 'success', now() - interval '1 day', true), ('site-b', 'incomplete', now() - interval '2 days', true);
-- web-02 has a gap (Jan 8 to Jan 12); "reuse" names two different VMs at different times; vm-092 keeps the table
-- going until the end of February, so web-01 (last seen Jan 20) has no record after that while the history goes on
INSERT INTO inv.vm_host_history VALUES
 ('vm-001', 'web-01', '192.0.2.11', 'h-1', 'esx-01.example.local', '2026-01-01T00:00:00Z', '2026-01-10T00:00:00Z'),
 ('vm-001', 'web-01', '192.0.2.11', 'h-2', 'esx-02.example.local', '2026-01-10T00:00:00Z', '2026-01-20T00:00:00Z'),
 ('vm-002', 'web-02', '192.0.2.12', 'h-2', 'esx-02.example.local', '2026-01-05T00:00:00Z', '2026-01-08T00:00:00Z'),
 ('vm-002', 'web-02', '192.0.2.12', 'h-2', 'esx-02.example.local', '2026-01-12T00:00:00Z', '2026-01-20T00:00:00Z'),
 ('vm-090', 'reuse', '192.0.2.90', 'h-1', 'esx-01.example.local', '2026-01-01T00:00:00Z', '2026-01-05T00:00:00Z'),
 ('vm-091', 'reuse', '192.0.2.90', 'h-2', 'esx-02.example.local', '2026-01-08T00:00:00Z', '2026-01-20T00:00:00Z'),
 ('vm-092', 'late', '192.0.2.92', 'h-1', 'esx-01.example.local', '2026-01-01T00:00:00Z', '2026-02-28T00:00:00Z'),
 -- vm-093 was renamed (and got a new address) on Jan 10; vm-094 is another VM that took the old name in February
 ('vm-093', 'oldname', '192.0.2.93', 'h-1', 'esx-01.example.local', '2026-01-01T00:00:00Z', '2026-01-09T00:00:00Z'),
 ('vm-093', 'newname', '192.0.2.95', 'h-2', 'esx-02.example.local', '2026-01-10T00:00:00Z', '2026-01-20T00:00:00Z'),
 ('vm-094', 'oldname', '192.0.2.94', 'h-1', 'esx-01.example.local', '2026-02-01T00:00:00Z', '2026-02-10T00:00:00Z'),
 -- vm-096 had 192.0.2.80 in January and 192.0.2.81 from Feb 1; vm-097 took 192.0.2.81 later in February
 ('vm-096', 'ipmove', '192.0.2.80', 'h-1', 'esx-01.example.local', '2026-01-01T00:00:00Z', '2026-01-31T00:00:00Z'),
 ('vm-096', 'ipmove', '192.0.2.81', 'h-1', 'esx-01.example.local', '2026-02-01T00:00:00Z', '2026-02-10T00:00:00Z'),
 ('vm-097', 'ipnext', '192.0.2.81', 'h-1', 'esx-01.example.local', '2026-02-15T00:00:00Z', '2026-02-25T00:00:00Z'),
 -- host esx-03 carried a VM on Jan 1-2 and Jan 19-20 only: nothing says whether it was empty in between
 ('vm-098', 'gapvm', '192.0.2.98', 'h-3', 'esx-03.example.local', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z'),
 ('vm-098', 'gapvm', '192.0.2.98', 'h-3', 'esx-03.example.local', '2026-01-19T00:00:00Z', '2026-01-20T00:00:00Z'),
 -- vm-099 had 192.0.2.85 on Jan 1-2 and again on Jan 19-20, and 192.0.2.86 in between
 ('vm-099', 'twice', '192.0.2.85', 'h-1', 'esx-01.example.local', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z'),
 ('vm-099', 'twice', '192.0.2.86', 'h-1', 'esx-01.example.local', '2026-01-03T00:00:00Z', '2026-01-18T00:00:00Z'),
 ('vm-099', 'twice', '192.0.2.85', 'h-1', 'esx-01.example.local', '2026-01-19T00:00:00Z', '2026-01-20T00:00:00Z'),
 -- vm-100 had 192.0.2.83 on Jan 1, 192.0.2.84 on Jan 2 and 192.0.2.83 again on Jan 3: a break shorter than maxGapHours
 ('vm-100', 'short', '192.0.2.83', 'h-5', 'esx-05.example.local', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z'),
 ('vm-100', 'short', '192.0.2.84', 'h-5', 'esx-05.example.local', '2026-01-02T00:00:00Z', '2026-01-03T00:00:00Z'),
 ('vm-100', 'short', '192.0.2.83', 'h-5', 'esx-05.example.local', '2026-01-03T00:00:00Z', '2026-01-04T00:00:00Z');
-- vm-101 carried 192.0.2.89 for two hours every six hours from Jan 1 (210 records): the records nearest a window in
-- February come after the first 200 by time
INSERT INTO inv.vm_host_history
SELECT 'vm-101', 'many', '192.0.2.89', 'h-5', 'esx-05.example.local', t, t + interval '2 hours'
FROM generate_series(timestamptz '2026-01-01T00:00:00Z', timestamptz '2026-01-01T00:00:00Z' + interval '6 hours' * 209, interval '6 hours') t;

-- rc.17: a view with empty values of every type (NULL, and '' in text) and names close to each other; used only by the
-- rc.17 cases of pg.test.ts (the shared fixture config does not include it). note is a hidden name field
CREATE TABLE inv.box (box_id text PRIMARY KEY, box_name text, addr inet, serial text, slots integer, seen_at timestamptz, note text);
INSERT INTO inv.box VALUES
 ('b-1', 'srv-ab-001', '192.0.2.201', 'SN1', 2,    now(), 'x'),
 ('b-2', 'srv-ab-002', NULL,          '',    4,    NULL,  NULL),
 ('b-3', 'srv-ab-1',   NULL,          NULL,  NULL, now(), ''),
 ('b-4', 'storage-01', '192.0.2.204', 'SN4', NULL, NULL,  'secret-box-name');

CREATE VIEW inv.v_vms AS SELECT * FROM inv.vm;
CREATE VIEW inv.v_hosts AS SELECT * FROM inv.host;
CREATE VIEW inv.v_boxes AS SELECT * FROM inv.box;

-- the read-only role a deployer should create
CREATE ROLE ops_ro LOGIN PASSWORD 'test-only-ro';
GRANT USAGE ON SCHEMA inv TO ops_ro;
GRANT SELECT ON inv.v_vms, inv.v_hosts, inv.v_boxes, inv.host_bmc, inv.sync_status, inv.vm_host_history TO ops_ro;
-- an over-privileged role: may write everything; the server must still never write
CREATE ROLE ops_over LOGIN PASSWORD 'test-only-over';
GRANT USAGE, CREATE ON SCHEMA inv TO ops_over;
GRANT ALL ON ALL TABLES IN SCHEMA inv TO ops_over;

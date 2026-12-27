-- Lilith schema upgrade 20 -> 21: 64-bit flow counters, gid, and sample size
--
-- As integers these stopped at 2147483647, so a flow past 2 GiB in one
-- direction did not fit, and totalling the two directions of one alert could
-- overflow even when each did. Suricata's gid is an unsigned 32-bit number, so
-- half of its range did not fit either.
--
-- This rewrites both tables and rebuilds their indexes. Until it is done,
-- nothing can read or write them, and the old and new copies are both on disk.
-- Each table's columns are changed in the one statement so that it is only
-- rewritten once.

ALTER TABLE suricata_alerts
    ALTER COLUMN flow_pkts_toserver  TYPE bigint,
    ALTER COLUMN flow_bytes_toserver TYPE bigint,
    ALTER COLUMN flow_pkts_toclient  TYPE bigint,
    ALTER COLUMN flow_bytes_toclient TYPE bigint,
    ALTER COLUMN gid                 TYPE bigint;

ALTER TABLE cape_alerts
    ALTER COLUMN size TYPE bigint;

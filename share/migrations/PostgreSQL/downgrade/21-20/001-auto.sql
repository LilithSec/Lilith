-- Lilith schema downgrade 21 -> 20: back to 32-bit flow counters, gid, and
-- sample size
--
-- A value that does not fit becomes NULL, as it would otherwise fail the whole
-- downgrade. The raw column still has it. Rewrites and locks both tables, the
-- same as the upgrade.

ALTER TABLE suricata_alerts
    ALTER COLUMN flow_pkts_toserver  TYPE integer
        USING CASE WHEN flow_pkts_toserver  BETWEEN -2147483648 AND 2147483647 THEN flow_pkts_toserver  END,
    ALTER COLUMN flow_bytes_toserver TYPE integer
        USING CASE WHEN flow_bytes_toserver BETWEEN -2147483648 AND 2147483647 THEN flow_bytes_toserver END,
    ALTER COLUMN flow_pkts_toclient  TYPE integer
        USING CASE WHEN flow_pkts_toclient  BETWEEN -2147483648 AND 2147483647 THEN flow_pkts_toclient  END,
    ALTER COLUMN flow_bytes_toclient TYPE integer
        USING CASE WHEN flow_bytes_toclient BETWEEN -2147483648 AND 2147483647 THEN flow_bytes_toclient END,
    ALTER COLUMN gid                 TYPE integer
        USING CASE WHEN gid                 BETWEEN -2147483648 AND 2147483647 THEN gid                 END;

ALTER TABLE cape_alerts
    ALTER COLUMN size TYPE integer
        USING CASE WHEN size BETWEEN -2147483648 AND 2147483647 THEN size END;

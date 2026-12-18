-- +goose Up
CREATE TABLE sec_inventories (
    target_kind TEXT NOT NULL, target_id TEXT NOT NULL, version_id TEXT NOT NULL, origin TEXT NOT NULL,
    lockfiles_json TEXT NOT NULL, packages_json TEXT NOT NULL, package_count INTEGER NOT NULL,
    truncated INTEGER NOT NULL, created_at BIGINT NOT NULL, PRIMARY KEY (target_kind, version_id)
);
CREATE INDEX sec_inventories_target ON sec_inventories (target_kind, target_id, created_at);
CREATE TABLE sec_targets (
    target_kind TEXT NOT NULL, target_id TEXT NOT NULL, version_id TEXT NOT NULL, status TEXT NOT NULL,
    packages INTEGER NOT NULL, note TEXT NOT NULL, last_scan_at BIGINT NOT NULL, last_success_at BIGINT NOT NULL,
    next_scan_at BIGINT NOT NULL, failures INTEGER NOT NULL, last_error TEXT NOT NULL,
    PRIMARY KEY (target_kind, target_id)
);
CREATE TABLE sec_findings (
    id TEXT PRIMARY KEY, target_kind TEXT NOT NULL, target_id TEXT NOT NULL, ecosystem TEXT NOT NULL,
    package TEXT NOT NULL, vuln_id TEXT NOT NULL, versions_json TEXT NOT NULL, aliases_json TEXT NOT NULL,
    lockfiles_json TEXT NOT NULL, summary TEXT NOT NULL, severity TEXT NOT NULL, score DOUBLE PRECISION NOT NULL,
    fixed_version TEXT NOT NULL, malicious INTEGER NOT NULL, dev INTEGER NOT NULL, published_at BIGINT NOT NULL,
    first_seen_at BIGINT NOT NULL, last_seen_at BIGINT NOT NULL, resolved_at BIGINT NOT NULL,   -- 0 = open
    UNIQUE (target_kind, target_id, ecosystem, package, vuln_id)
);
CREATE INDEX sec_findings_open ON sec_findings (resolved_at, target_kind, target_id);
CREATE TABLE sec_vulns (id TEXT PRIMARY KEY, modified TEXT NOT NULL, data_json TEXT NOT NULL, fetched_at BIGINT NOT NULL);

-- +goose Down
DROP TABLE sec_vulns;
DROP TABLE sec_findings;
DROP TABLE sec_targets;
DROP TABLE sec_inventories;

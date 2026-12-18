-- +goose Up
ALTER TABLE git_sources ADD COLUMN submodules INTEGER NOT NULL DEFAULT 1;
ALTER TABLE git_sources ADD COLUMN lfs INTEGER NOT NULL DEFAULT 1;

-- +goose Down
ALTER TABLE git_sources DROP COLUMN lfs;
ALTER TABLE git_sources DROP COLUMN submodules;

-- 0017 shipped without a branch column on dm_deployments, which a real
-- rollback needs: cloning a repo without specifying a branch checks out its
-- default branch, not necessarily the one the deployed commit actually lives
-- on, and reverting a commit against the wrong branch can conflict outright
-- (a file the commit touched may not even exist on the wrong branch).
-- Fix forward rather than editing the shipped 0017 file (db/db.go's own
-- comment: "a published migration is never edited" -- its checksum is
-- re-verified on every boot).
ALTER TABLE dm_deployments ADD COLUMN IF NOT EXISTS branch TEXT NOT NULL DEFAULT 'main';

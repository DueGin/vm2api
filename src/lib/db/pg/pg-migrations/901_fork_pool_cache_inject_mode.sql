-- 901_fork_pool_cache_inject_mode — per-pool cache injection policy
--
-- cache_inject_mode controls whether the gateway injects cache_control markers
-- when the downstream request carries none:
--   'always'      (default) — current behaviour: inject officialSystemTemplate
--                             and officialMessageMarker even when the caller
--                             sent no cache_control fields.
--   'passthrough' — if the caller's body has no cache_control on any system
--                   block, tool, or message content block, skip injection and
--                   forward the body without adding markers.

ALTER TABLE scheduler_pools
  ADD COLUMN IF NOT EXISTS cache_inject_mode TEXT NOT NULL DEFAULT 'always';

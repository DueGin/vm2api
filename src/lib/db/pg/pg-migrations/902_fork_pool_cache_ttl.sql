-- 902_fork_pool_cache_ttl — per-pool default cache TTL
--
-- cache_ttl is the TTL given to cache_control markers that omit `ttl` on the
-- Anthropic Messages entrance (/v1/messages), replacing the global
-- compatibility.cache_ttl for requests routed through this pool:
--   'inherit_global' (default) — follow the global setting.
--   '5m' / '1h'                — use this TTL instead.
-- A request header (x-kin-cache-ttl) or an explicit ttl on any inbound marker
-- still wins over the pool default.

ALTER TABLE scheduler_pools
  ADD COLUMN IF NOT EXISTS cache_ttl TEXT NOT NULL DEFAULT 'inherit_global';

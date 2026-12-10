import test, { after, before, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import {
  DEFAULT_GEO_ENDPOINT,
  DEFAULT_GEO_V6_LOOKUP_ENDPOINT,
  normalizeGeoPayload,
} from '../../src/lib/vm/proxy-geo.mjs'
import { ProxyPool as StoreProxyPool, proxyGeoOf } from '../../src/lib/vm/proxy-pool.mjs'
import { openTestDatabase } from '../lib/pg-test-db.mjs'

// The pool has no SQLite store since v2.0.0: the pool here writes to a shared
// PG test schema, emptied before each test.
let testDb = null
before(async () => {
  testDb = await openTestDatabase({ prefix: 'proxy_geo_asn' })
})
after(async () => {
  await testDb?.close()
})
beforeEach(() => {
  testDb.db.exec("DELETE FROM proxies; DELETE FROM settings WHERE key = 'proxy_pool_config'")
})

class ProxyPool extends StoreProxyPool {
  constructor(opts = {}) {
    super({ ...opts, db: opts.db || testDb.db })
  }
}

function tmpDir(prefix = 'kin-geo-asn-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

test('an exit AS number is read from ip-api, ipinfo and explicit asn payloads', () => {
  // ip-api's `as`: "<AS><number> <holder>".
  const ipApi = normalizeGeoPayload({
    status: 'success',
    query: '212.111.221.6',
    country: 'United States',
    timezone: 'America/New_York',
    isp: 'URAN',
    as: 'AS7029 URAN Company',
  })
  assert.equal(ipApi.asn, 'AS7029')
  assert.equal(ipApi.isp, 'URAN', 'isp keeps the plain provider name')

  // Explicit `asn`, bare or prefixed, any case.
  assert.equal(normalizeGeoPayload({ query: '1.2.3.4', asn: 2914 }).asn, 'AS2914')
  assert.equal(normalizeGeoPayload({ query: '1.2.3.4', asn: 'as13335' }).asn, 'AS13335')

  // ipinfo's `org`: "<AS><number> <holder>".
  const ipinfo = normalizeGeoPayload({ ip: '8.8.8.8', org: 'AS15169 Google LLC', isp: 'Google LLC' })
  assert.equal(ipinfo.asn, 'AS15169')
  assert.equal(ipinfo.isp, 'Google LLC')

  // An operator name without an AS prefix is not an AS number.
  const plain = normalizeGeoPayload({ query: '198.51.100.4', org: 'Example ISP' })
  assert.equal(plain.asn, null)
  assert.equal(plain.isp, 'Example ISP')

  // Nothing to read: no invented AS.
  assert.equal(normalizeGeoPayload({ query: '203.0.113.9', isp: 'Some ISP' }).asn, null)
})

test('the built-in geo endpoints request the AS field', () => {
  assert.ok(DEFAULT_GEO_ENDPOINT.endsWith(',as'), DEFAULT_GEO_ENDPOINT)
  assert.ok(DEFAULT_GEO_V6_LOOKUP_ENDPOINT.endsWith(',as'), DEFAULT_GEO_V6_LOOKUP_ENDPOINT)
})

test('detectGeo persists the exit ASN and a reopened pool still reports it', async () => {
  const dataDir = tmpDir()
  const pool = new ProxyPool({
    dataDir,
    geoLookup: async () => ({
      ok: true,
      geo: { ip: '212.111.221.6', country: 'United States', isp: 'URAN', asn: 'AS7029', timezone: 'America/New_York' },
    }),
    geoV6Lookup: async () => ({ ok: false, error: 'offline' }),
  })
  pool.stopScheduler()
  const id = pool.importLines('1.2.3.4:1080').items[0].id

  const first = await pool.detectGeo(id)
  assert.equal(first.ok, true)
  assert.equal(first.geo.asn, 'AS7029')
  assert.equal(first.proxy.geo.asn, 'AS7029')
  await pool.flush()

  const row = pool.state.proxies.find((p) => p.id === id)
  assert.equal(row.geo_asn, 'AS7029')
  assert.equal(row.geo_isp, 'URAN')

  const back = new ProxyPool({ dataDir })
  back.stopScheduler()
  const reopened = back.state.proxies.find((p) => p.id === id)
  assert.equal(reopened.geo_asn, 'AS7029', 'geo_asn must be a persisted proxy column')
  assert.equal(proxyGeoOf(reopened).asn, 'AS7029')
  assert.equal(back.snapshot().proxies.find((p) => p.id === id).geo.asn, 'AS7029')
})

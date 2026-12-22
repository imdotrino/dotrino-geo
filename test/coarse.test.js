// La zona y no el punto: qué sale firmado cuando se publica con `coarse`.
import { test } from 'node:test'
import assert from 'node:assert'
import { createGeoClient, coarsePosition } from '../src/index.js'

/** Metros entre dos puntos cercanos. */
const meters = (a, b) => Math.hypot(
  (a.lat - b.lat) * 111320,
  (a.lng - b.lng) * 111320 * Math.cos(a.lat * Math.PI / 180))

const PLACES = [[-0.180653, -78.467834], [-2.170998, -79.922359], [40.416775, -3.70379], [64.146582, -21.942636], [-54.801912, -68.302951]]

test('mismo sitio, misma celda; y ajustar dos veces no la mueve', () => {
  for (const [lat, lng] of PLACES) {
    const c = coarsePosition(lat, lng)
    assert.deepStrictEqual(coarsePosition(lat, lng), c)
    assert.deepStrictEqual(coarsePosition(c.lat, c.lng), c)
  }
})

test('la celda mide cerca de 1 km a cualquier latitud: el punto queda a menos de 800 m del centro', () => {
  for (const [lat, lng] of PLACES) {
    for (let i = 0; i < 500; i++) {
      const p = { lat: lat + (i * 0.00137) % 0.05, lng: lng + (i * 0.00211) % 0.05 }
      assert.ok(meters(p, coarsePosition(p.lat, p.lng)) < 800)
    }
  }
})

test('cien publicaciones desde alrededor de casa dan las mismas pocas celdas, no una nube', () => {
  const c = coarsePosition(-0.180653, -78.467834)
  const seen = new Set()
  // El baile del GPS (±30 m) alrededor del centro de una celda.
  for (let i = 0; i < 100; i++) seen.add(JSON.stringify(coarsePosition(c.lat + Math.sin(i) * 0.00027, c.lng + Math.cos(i) * 0.00027)))
  assert.strictEqual(seen.size, 1)
})

test('los bordes del mapa no se salen', () => {
  for (const [lat, lng] of [[90, 180], [-90, -180], [89.9999, 0], [0, 180], [0, -180]]) {
    const c = coarsePosition(lat, lng)
    assert.ok(Math.abs(c.lat) <= 90 && Math.abs(c.lng) <= 180, JSON.stringify(c))
  }
  assert.throws(() => coarsePosition(91, 0))
  assert.throws(() => coarsePosition(NaN, 0))
})

test('publishPin({ coarse: true }) firma y manda la celda; sin la opción, nada cambia', async () => {
  const signed = []; const sent = []
  const client = createGeoClient({
    getPublicKeyJwk: async () => '{"kty":"EC"}',
    signData: async (d) => { signed.push(d); return { signature: 's' } },
    fetch: async (_u, o) => { sent.push(JSON.parse(o.body)); return { ok: true, status: 200, json: async () => ({ ok: true }) } }
  })
  const [lat, lng] = PLACES[0]
  await client.publishPin({ lat, lng, coarse: true })
  assert.deepStrictEqual({ lat: signed[0].lat, lng: signed[0].lng }, coarsePosition(lat, lng))
  assert.strictEqual(sent[0].data.geohash.length, 6)
  assert.ok(!JSON.stringify(sent[0]).includes('0.1806'))
  await client.publishPin({ lat, lng })
  assert.deepStrictEqual([sent[1].data.lat, sent[1].data.lng, sent[1].data.geohash.length], [lat, lng, 7])
})

// Los mismos valores están en las pruebas de eco y trueque, que llevan copia mientras no instalen
// la versión que trae esto: si alguna se separa, su prueba lo dice.
test('valores fijos de la cuadrícula', () => {
  assert.deepEqual(coarsePosition(-0.180653, -78.467834), { lat: -0.185, lng: -78.465 })
  assert.deepEqual(coarsePosition(40.416775, -3.70379), { lat: 40.415, lng: -3.703893 })
})

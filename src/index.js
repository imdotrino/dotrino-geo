/**
 * @dotrino/geo — cliente del índice geo `geo.dotrino.com`.
 *
 * Cuarto pilar del ecosistema: DESCUBRIMIENTO georreferenciado. Una identidad
 * publica un pin firmado (lat/lng + payload) con TTL corto; cualquiera puede
 * consultar pins dentro de un radio. PostGIS hace la query espacial.
 *
 * REGLAS DEL ECOSISTEMA QUE RESPETA:
 *  - Identidad = el vault (`id.dotrino.com`). Este cliente NO genera ni guarda
 *    claves: recibe `signData` y `getPublicKeyJwk` inyectados desde
 *    `@dotrino/identity` (única fuente de identidad). Mismo
 *    patrón de sobre firmado `{data, signature}` que el proxy-client.
 *  - Transporte = el proxy. Este índice es SOLO descubrimiento. Una vez que
 *    encontrás al peer cercano, el handshake y la ubicación en vivo van por
 *    `@dotrino/proxy-client` (sendByPubkey / canal / WebRTC).
 *    NO hagas streaming de posición a alta frecuencia contra este índice.
 *  - Privacidad: un pin por identidad (upsert: overwrite, sin historial), TTL
 *    corto, y geohash grueso para descubrimiento. Publicar es siempre opt-in.
 */

import { canonicalStringify } from './canonical.js'
import { normalizeTags } from './tags.js'
import { encodeGeohash } from './geohash.js'
import { coarsePosition } from './coarse.js'

export { encodeGeohash } from './geohash.js'
export { coarsePosition } from './coarse.js'

const DEFAULT_BASE = 'https://geo.dotrino.com'
const DEFAULT_TTL_MS = 10 * 60 * 1000 // 10 min: pins efímeros por diseño

/**
 * Crea un cliente del índice geo.
 *
 * @param {object} [opts]   `signData` y `getPublicKeyJwk` son obligatorias: se comprueba al crear.
 * @param {(data:object)=>Promise<string | {signature:string, publickey?:string, chain?:object[]}>} [opts.signData]
 *   Firma del vault. Devuelve el paquete: quién firmó y la cadena que lo prueba (un vault
 *   viejo, solo la firma).
 * @param {()=>Promise<string>} [opts.getPublicKeyJwk]
 *   MI IDENTIDAD (`profileId`), no la llave de este aparato: si pasas la del aparato,
 *   publicar desde el teléfono y desde el PC crea dos autores distintos.
 * @param {string} [opts.baseUrl]                           default https://geo.dotrino.com
 * @param {typeof fetch} [opts.fetch]                       fetch inyectable (tests/SSR)
 */
export function createGeoClient ({ signData, getPublicKeyJwk, baseUrl = DEFAULT_BASE, fetch: f } = {}) {
  if (typeof signData !== 'function' || typeof getPublicKeyJwk !== 'function') {
    throw new Error('dotrino-geo: signData and getPublicKeyJwk are required (inject them from the identity vault)')
  }
  const maybeFetch = f || (typeof fetch !== 'undefined' ? fetch.bind(globalThis) : null)
  if (!maybeFetch) throw new Error('dotrino-geo: no fetch available; inject it in opts.fetch')
  const doFetch = maybeFetch
  const base = baseUrl.replace(/\/+$/, '')
  // PARA QUIÉN va lo que firmamos. Sale del `baseUrl` y no de una constante: quien
  // autohospeda su índice tiene otro destinatario, y tenerlo fijo haría que un pin firmado
  // para el nuestro sirviera ante el suyo — que es justo lo que el destinatario evita.
  // Si el `baseUrl` no es una URL, revienta AQUÍ, al crear el cliente, y no al publicar.
  const aud = new URL(base).origin

  /**
   * Publica (o reemplaza) el pin de esta identidad.
   * Upsert por pubkey: SIEMPRE pisa el pin anterior — no se guarda historial.
   *
   * @param {object} p
   * @param {number} p.lat
   * @param {number} p.lng
   * @param {object} [p.payload]          datos de app (rol, capacidad, etc). Mantenelo chico.
   * @param {string[]} [p.tags]           etiquetas para búsqueda (máx 10, slug ≤32). Se buscan por overlap.
   * @param {number} [p.ttlMs]            vida del pin (default 10 min)
   * @param {number} [p.geohashPrecision] precisión del geohash público (default 7)
   * @param {boolean} [p.coarse]          publica la ZONA (~1 km, `coarsePosition`) y no el punto: lo
   *   que toca en toda app que publique dónde está una persona. Por defecto no, para no mover los
   *   pins de quien publica un sitio exacto a propósito
   * @param {number} [p.now]            reloj inyectable (pruebas)
   * @returns {Promise<{ok:true, expiresAt:number, geohash:string}>}
   */
  async function publishPin ({ lat, lng, payload = {}, tags, ttlMs = DEFAULT_TTL_MS, geohashPrecision = 7, coarse = false, now } = /** @type {{ lat: number, lng: number }} */ ({})) {
    assertLatLng(lat, lng)
    // Antes de firmar: lo exacto no sale de aquí, tampoco en el geohash.
    if (coarse) {
      ({ lat, lng } = coarsePosition(lat, lng))
      geohashPrecision = Math.min(geohashPrecision, 6)
    }
    // `publickey` ES LA IDENTIDAD, no la llave del aparato que firma. Antes se ponía la
    // del aparato, así que publicar desde el teléfono y desde el PC creaba dos «autores»
    // distintos para la misma persona — y quien mirara el mapa vería dos.
    const publickey = await /** @type {NonNullable<typeof getPublicKeyJwk>} */ (getPublicKeyJwk)()  // comprobada al crear
    const ts = now ?? Date.now()
    /** @type {Record<string, unknown>} */
    const data = {
      publickey,
      aud,
      lat: round(lat, 6),
      lng: round(lng, 6),
      geohash: encodeGeohash(lat, lng, geohashPrecision),
      payload,
      issuedAt: ts,
      expiresAt: ts + ttlMs
    }
    const cleanTags = normalizeTags(tags)
    if (cleanTags.length) data.tags = cleanTags
    return sendSigned('PUT', data)
  }

  /**
   * Consulta pins dentro de un radio. NO requiere firma (lectura pública).
   *
   * @param {object} q
   * @param {number} q.lat
   * @param {number} q.lng
   * @param {number} q.radiusMeters
   * @param {number} [q.limit]   default 50, máx 200
   * @param {string} [q.filter]  JSON string opcional para filtrar por payload (igualdad exacta de claves)
   * @param {string[]} [q.tags]  buscar pins que tengan ALGUNA de estas etiquetas (overlap)
   * @returns {Promise<{pins:Array<{publickey:string,lat:number,lng:number,geohash:string,payload:object,tags:string[],distanceMeters:number,expiresAt:number}>}>}
   */
  async function queryRadius ({ lat, lng, radiusMeters, limit = 50, filter, tags } = /** @type {{ lat: number, lng: number, radiusMeters: number }} */ ({})) {
    assertLatLng(lat, lng)
    if (!(radiusMeters > 0)) throw new Error('dotrino-geo: radiusMeters must be > 0')
    const params = new URLSearchParams({
      lat: String(lat), lng: String(lng), r: String(radiusMeters), limit: String(limit)
    })
    if (filter) params.set('filter', typeof filter === 'string' ? filter : JSON.stringify(filter))
    const cleanTags = normalizeTags(tags)
    if (cleanTags.length) params.set('tags', cleanTags.join(','))
    const res = await doFetch(`${base}/pins?${params.toString()}`)
    return handle(res)
  }

  /**
   * Retira el pin de esta identidad antes de que expire (firma un tombstone).
   * @param {{ now?: number }} [o]
   * @returns {Promise<{ok:true}>}
   */
  async function removePin ({ now } = {}) {
    const publickey = await /** @type {NonNullable<typeof getPublicKeyJwk>} */ (getPublicKeyJwk)()  // comprobada al crear
    const data = { publickey, aud, action: 'remove', issuedAt: now ?? Date.now() }
    // MANDABA EL PAQUETE ENTERO EN `signature`. `signData` devuelve `{signature, publickey,
    // chain}` desde hace versiones, y aquí se metía ese objeto donde el servidor espera la
    // firma en base64: retirar un pin antes de que expirara respondía 401 siempre. Y sin la
    // cadena tampoco se podía retirar el pin desde un aparato que no fuera el de la llave.
    return sendSigned('DELETE', data)
  }

  /**
   * Firma `data` y lo manda a /pins: el mismo sobre para publicar y para retirar.
   * @param {'PUT' | 'DELETE'} method
   * @param {object} data
   */
  async function sendSigned (method, data) {
    const sig = await /** @type {NonNullable<typeof signData>} */ (signData)(data)  // comprobada al crear
    // Un vault viejo devuelve solo la firma; uno nuevo, el paquete con quién firmó y la
    // cadena que prueba que ese firmante habla por esta identidad.
    const envelope = typeof sig === 'string'
      ? { data, signature: sig }
      : { data, signature: sig.signature, ...(sig.publickey ? { signer: sig.publickey } : {}), ...(sig.chain?.length ? { chain: sig.chain } : {}) }
    const res = await doFetch(`${base}/pins`, {
      method,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(envelope)
    })
    return handle(res)
  }

  return { publishPin, queryRadius, removePin }
}

// ----- helpers -----------------------------------------------------------

/** @param {unknown} lat @param {unknown} lng */
function assertLatLng (lat, lng) {
  if (typeof lat !== 'number' || lat < -90 || lat > 90) throw new Error('dotrino-geo: invalid lat')
  if (typeof lng !== 'number' || lng < -180 || lng > 180) throw new Error('dotrino-geo: invalid lng')
}

/** @param {number} n @param {number} decimals */
function round (n, decimals) {
  const f = Math.pow(10, decimals)
  return Math.round(n * f) / f
}

/** @param {Response} res @returns {Promise<any>} el JSON del índice; cada llamador documenta su forma */
async function handle (res) {
  /** @type {any} */
  let body = null
  try { body = await res.json() } catch (_) {}
  if (!res.ok) {
    const msg = (body && body.error) || `HTTP ${res.status}`
    throw new Error(`dotrino-geo: ${msg}`)
  }
  return body
}

export { canonicalStringify, normalizeTags }

/**
 * LA ZONA, NO EL PUNTO. Lleva una posición al centro de su celda de una cuadrícula fija de
 * ~1 km (0,01° de latitud = 1,11 km; en longitud, los grados que hagan falta para que mida lo
 * mismo a esa latitud).
 *
 * Es una cuadrícula y no ruido al azar a propósito: el mismo sitio da SIEMPRE la misma celda,
 * así que publicar cien veces desde casa no da cien puntos que se puedan promediar.
 */
const CELL_DEG = 0.01
const ROWS = 180 / CELL_DEG

/** @param {number} n */
const round6 = (n) => Math.round(n * 1e6) / 1e6

/**
 * @param {number} lat
 * @param {number} lng
 * @returns {{ lat: number, lng: number }} el centro de la celda
 */
export function coarsePosition (lat, lng) {
  if (!Number.isFinite(lat) || lat < -90 || lat > 90) throw new Error('coarsePosition: invalid lat')
  if (!Number.isFinite(lng) || lng < -180 || lng > 180) throw new Error('coarsePosition: invalid lng')
  const row = Math.min(ROWS - 1, Math.floor((lat + 90) / CELL_DEG))
  const cellLat = -90 + (row + 0.5) * CELL_DEG
  const cols = Math.max(1, Math.round(360 * Math.cos(cellLat * Math.PI / 180) / CELL_DEG))
  const col = Math.min(cols - 1, Math.floor((lng + 180) / 360 * cols))
  return { lat: round6(cellLat), lng: round6(-180 + (col + 0.5) * 360 / cols) }
}

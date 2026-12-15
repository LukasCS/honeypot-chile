// Draws the land of the world once into docs/land.js, so the map page needs no map server.
// Data: Natural Earth 1:110m land (public domain), through the world-atlas package (ISC).
// Run: cd tools && npm install && node make_land.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { feature } from 'topojson-client';

const require = createRequire(import.meta.url);
const topo = JSON.parse(readFileSync(require.resolve('world-atlas/land-110m.json'), 'utf8'));
const land = feature(topo, topo.objects.land);
const W = 1000, H = 500; // equirectangular: x from longitude, y from latitude
const x = (lon) => ((lon + 180) / 360) * W;
const y = (lat) => ((90 - lat) / 180) * H;
const ring = (points) => 'M' + points.map(([lon, lat]) => `${x(lon).toFixed(1)},${y(lat).toFixed(1)}`).join('L') + 'Z';
const parts = [];
for (const geometry of land.features.map((f) => f.geometry)) {
  const polygons = geometry.type === 'Polygon' ? [geometry.coordinates] : geometry.coordinates;
  for (const polygon of polygons) for (const r of polygon) parts.push(ring(r));
}
const path = parts.join('');
writeFileSync(new URL('../docs/land.js', import.meta.url),
  `// Land of the world, Natural Earth 1:110m (public domain) via world-atlas; made by tools/make_land.mjs\nwindow.LAND = ${JSON.stringify(path)};\n`);
console.log(parts.length, 'rings,', path.length, 'characters');

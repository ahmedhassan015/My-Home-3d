// Interactive 3D Apartment — static, browser-only (Three.js r170, MIT).
// No backend: state lives in localStorage and in the share-link hash.
import * as THREE from 'three';
import { GLTFLoader } from './vendor/jsm/loaders/GLTFLoader.js';
import { DRACOLoader } from './vendor/jsm/loaders/DRACOLoader.js';
import { OrbitControls } from './vendor/jsm/controls/OrbitControls.js';
import { RoomEnvironment } from './vendor/jsm/environments/RoomEnvironment.js';
import { EffectComposer } from './vendor/jsm/postprocessing/EffectComposer.js';
import { RenderPass } from './vendor/jsm/postprocessing/RenderPass.js';
import { UnrealBloomPass } from './vendor/jsm/postprocessing/UnrealBloomPass.js';
import { OutputPass } from './vendor/jsm/postprocessing/OutputPass.js';

const $ = (s) => document.querySelector(s);
const isTouch = matchMedia('(pointer:coarse)').matches;
if (isTouch) document.body.classList.add('touch');
const STORE = 'apt3d:v1';

/* ------------------------------------------------------------------ state */
const DEF = {
  paint: '#ece3d2', floorMain: 'beige', floorRoom: 'oak', bath: 'trav', counter: 'white',
  kLower: 'fluted', kUpper: '#ece7de', wood: 'walnut', uph: 'orig', uphTex: 'jacquard',
  accent: 'orig', bed: 'orig', metal: 'gold', el: {},
  light: { preset: 'evening', interior: 1, temp: 3000, exposure: 1, sun: true, coves: true, spots: true, chand: true },
  view: { quality: isTouch ? 'low' : 'high', cut: 2.45, plan: !isTouch },
};
const clone = (o) => JSON.parse(JSON.stringify(o));
function loadState() {
  let s = clone(DEF);
  try { const ls = JSON.parse(localStorage.getItem(STORE) || 'null'); if (ls) s = merge(s, ls); } catch (e) {}
  const h = location.hash.match(/s=([^&]+)/);
  if (h) { try { s = merge(clone(DEF), JSON.parse(decodeURIComponent(escape(atob(h[1]))))); } catch (e) {} }
  return s;
}
function merge(a, b) { for (const k in b) { if (b[k] && typeof b[k] === 'object' && !Array.isArray(b[k])) a[k] = merge(a[k] || {}, b[k]); else a[k] = b[k]; } return a; }
const S = loadState();
let saveT;
function save() { clearTimeout(saveT); saveT = setTimeout(() => { try { localStorage.setItem(STORE, JSON.stringify(S)); } catch (e) {} }, 250); }

/* --------------------------------------------------------------- renderer */
const canvas = $('#c');
const renderer = new THREE.WebGLRenderer({ canvas, antialias: S.view.quality === 'high', powerPreference: 'high-performance' });
renderer.setPixelRatio(Math.min(devicePixelRatio, S.view.quality === 'high' ? 2 : 1.25));
renderer.setSize(innerWidth, innerHeight);
renderer.toneMapping = THREE.AgXToneMapping;
renderer.shadowMap.enabled = S.view.quality === 'high';
renderer.shadowMap.type = THREE.PCFSoftShadowMap;
const scene = new THREE.Scene();
const camera = new THREE.PerspectiveCamera(50, innerWidth / innerHeight, 0.05, 200);
const pmrem = new THREE.PMREMGenerator(renderer);
scene.environment = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;

let composer = null, bloom = null;
if (S.view.quality === 'high') {
  composer = new EffectComposer(renderer);
  composer.addPass(new RenderPass(scene, camera));
  bloom = new UnrealBloomPass(new THREE.Vector2(innerWidth, innerHeight), 0.22, 0.4, 1.6);
  composer.addPass(bloom);
  composer.addPass(new OutputPass());
}

/* ---------------------------------------------------------------- loading */
const manager = new THREE.LoadingManager();
manager.onProgress = (u, a, b) => { $('#ldbar').style.width = Math.round(60 + (a / b) * 40) + '%'; };
const texInit = new THREE.TextureLoader(manager);
const texLazy = new THREE.TextureLoader();
let ready = false;
const texCache = {};
function loadTex(name, flipY = true) {
  const key = name + '|' + flipY;
  if (!texCache[key]) {
    const e = (texCache[key] = {});
    e.p = (ready ? texLazy : texInit).loadAsync(`textures/${name}.webp`).then((t) => {
      t.wrapS = t.wrapT = THREE.RepeatWrapping; t.colorSpace = THREE.SRGBColorSpace; t.flipY = flipY;
      t.anisotropy = Math.min(8, renderer.capabilities.getMaxAnisotropy()); t.needsUpdate = true;
      e.t = t; return t;
    }).catch(() => null);
  }
  return texCache[key].p;
}
const preload = (names, flipY = true) => Promise.all(names.filter(Boolean).map((n) => loadTex(n, flipY)));
function tex(name, rx = 1, ry = rx, flipY = true) {
  const e = texCache[name + '|' + flipY];
  if (!e || !e.t) { console.warn('texture not preloaded:', name); return null; }
  const c = e.t.clone(); c.repeat.set(rx, ry); c.needsUpdate = true;
  return c;
}

// ---- password gate: the model and plan are AES-GCM encrypted (key = PBKDF2-SHA256 of the password)
async function fetchBin(url, part) {
  const r = await fetch(url); const total = +r.headers.get('content-length') || 0;
  if (!r.body || !total) return new Uint8Array(await r.arrayBuffer());
  const rd = r.body.getReader(), chunks = []; let got = 0;
  for (;;) { const { done, value } = await rd.read(); if (done) break; chunks.push(value); got += value.length; $('#ldbar').style.width = Math.round(part[0] + (got / total) * part[1]) + '%'; }
  const out = new Uint8Array(got); let o = 0; for (const c of chunks) { out.set(c, o); o += c.length; } return out;
}
const keyCache = {};
async function decrypt(u, pw) {
  const salt = u.slice(4, 20), iv = u.slice(20, 32), id = pw + '|' + Array.from(salt).join(',');
  if (!keyCache[id]) {
    const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
    keyCache[id] = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  }
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, keyCache[id], u.slice(32));
}
$('#ldmsg').textContent = 'بيحمّل…';
const [encScene, encModel] = await Promise.all([fetchBin('data/scene.bin', [0, 5]), fetchBin('models/apartment.bin', [5, 55])]);
let DATA, modelBuf;
async function tryPw(pw) {
  try { DATA = JSON.parse(new TextDecoder().decode(await decrypt(encScene, pw))); modelBuf = await decrypt(encModel, pw); return true; } catch (e) { return false; }
}
let pw0 = sessionStorage.getItem('apt3d:pw');
if (!(pw0 && await tryPw(pw0))) {
  await new Promise((resolve) => {
    $('#lock').hidden = false; $('#ldmsg').textContent = 'الموقع ده خاص · This site is private'; const inp = $('#pw'); inp.focus();
    $('#lockForm').onsubmit = async (e) => {
      e.preventDefault(); $('#lockErr').textContent = 'بيتأكد…';
      if (await tryPw(inp.value)) { sessionStorage.setItem('apt3d:pw', inp.value); $('#lock').hidden = true; resolve(); }
      else { $('#lockErr').textContent = 'الباسورد غلط · Wrong password'; inp.select(); }
    };
  });
}
$('#ldmsg').textContent = 'بيجهّز الشقة…';
const draco = new DRACOLoader(manager).setDecoderPath('js/vendor/draco/');
const gltf = await new GLTFLoader(manager).setDRACOLoader(draco).parseAsync(modelBuf, '');

/* --------------------------------------------------------------- materials */
const linColor = (c) => new THREE.Color().setRGB(c[0], c[1], c[2], THREE.LinearSRGBColorSpace);
const DARK_WALNUT = new Set(['3a2a1f', '553925', '563b2b', '5e3f29']);
const IMG = {   // Blender image -> web texture + tile size (m) or projection scale
  'floor_tile.png': { t: 'floor_beige_marble', size: [1.2, 1.2] },
  'bed_parquet_plank.png': { t: 'parquet_oak', size: [1.0, 1.2] },
  'bath_floor_tile.png': { t: 'floor_travertine', size: [1.2, 1.2] },
  'bath_wall_tile.png': { t: 'wall_travertine', size: [1.2, 0.6] },
  'wall_tile.png': { t: 'wall_kitchen_tile', size: [1.2, 0.6] },
  'walnut.png': { t: 'wood_walnut' }, 'bed_walnut.png': { t: 'wood_walnut_bed' },
  'kit_fluted_walnut.png': { t: 'wood_fluted_walnut' }, 'vanity_fluted_wood.png': { t: 'wood_fluted_vanity' },
  'kit_white_marble.png': { t: 'stone_white_marble' }, 'black_marble.png': { t: 'stone_black_marble' },
  'chair_fabric.png': { t: 'fabric_jacquard', k: 1.2 }, 'bed_fabric2.png': { t: 'fabric_soft', k: 1.1 },
  'bed_headboard_fabric.png': { t: 'fabric_linen', k: 1.1 }, 'bed_rug.png': { t: 'rug_leaf' },
};
function imgTex(img) {
  if (img === 'Image_4') return 'rug_circles';
  if (img === 'Image_3') return 'art_abstract_a';
  if (img === 'Image_11') return 'art_abstract_b';
  return 'art_leaf';
}
const ORIG_UV = (info) => info.img && info.img.startsWith('Image_');

function category(n, info) {
  if (/^M_f2ece1/.test(n)) return 'paint';
  if (/^M_ffffff_tex_r16/.test(n) || n === 'Kitchen_FloorTile') return 'floorMain';
  if (/^M_ffffff_tex_r85/.test(n)) return 'floorRoom';
  if (/^M_c9a47a/.test(n)) return 'skirtRoom';
  if (/^M_ffffff_tex_r70_m0\.00[23]$/.test(n) || /^M_ece3d2_r70/.test(n)) return 'bathFloor';
  if (/^M_ffffff_tex_r70_m0\.004$/.test(n)) return 'bathWall';
  if (n === 'Vanity_Top_Marble') return 'bathTop';
  if (n === 'Kitchen_WhiteMarble') return 'counter';
  if (n === 'Kitchen_WallTile') return 'kWall';
  if (/^M_fb(f9f5|f8f2|f8f1)/.test(n)) return 'ceiling';
  if (n === 'Kitchen_FlutedWalnut') return 'kLower';
  if (/^M_f1eadf/.test(n)) return 'kUpper';
  if (/^Fabric_Chair_(c9bcaa|d6cbbb|cfc3b3|d9cdbd|cdbfac|f4efe6)/.test(n)) return 'uphMain';
  if (/^Fabric_Chair_/.test(n)) return 'uphAccent';
  if (/^Fabric_Bed_(cdbfac|e3d9cb)/.test(n)) return 'bedMain';
  if (/^M_c9a96e/.test(n)) return 'metal';
  if (info.img === 'walnut.png' || info.img === 'bed_walnut.png') return 'wood';
  if (/^Emissive(\.|$)/.test(n) || n === 'LED_Diffuser') return 'eCove';
  if (n === 'Spot_Lens') return 'eSpot';
  if (/^(Infinity_LED|EmissiveSoft)/.test(n)) return 'eChand';
  return null;
}

const REG = [];   // {name, info, cat, mat, base}
function buildMat(name) {
  const info = DATA.materials[name] || {};
  const hx = (name.match(/^M_([0-9a-f]{6})/) || [])[1];
  let color = info.c ? linColor(info.c) : hx ? new THREE.Color('#' + hx) : new THREE.Color(0xdddddd);
  const rough = info.r ?? 0.6, metal = info.m ?? 0;
  let m;
  if (name === 'WindowGlass') m = new THREE.MeshStandardMaterial({ color: 0xeef6f8, roughness: 0.02, metalness: 0, transparent: true, opacity: 0.1, depthWrite: false });
  else if (name === 'FrostedGlass') m = new THREE.MeshStandardMaterial({ color: 0xf2f3f1, roughness: 0.55, transparent: true, opacity: 0.62, depthWrite: false });
  else if (/^GlassMisc/.test(name)) m = new THREE.MeshStandardMaterial({ color, roughness: 0.08, transparent: true, opacity: info.a ?? 0.4, depthWrite: false });
  else if (name === 'Mirror') m = new THREE.MeshStandardMaterial({ color: 0xf1f2f2, roughness: 0.02, metalness: 1 });
  else if (/^Fabric_/.test(name)) m = new THREE.MeshPhysicalMaterial({ color, roughness: 0.9, sheen: 0.5, sheenRoughness: 0.5, sheenColor: 0xffffff });
  else if (info.coat || /Marble|tex_r16|FloorTile/.test(name)) m = new THREE.MeshPhysicalMaterial({ color, roughness: rough, metalness: metal, clearcoat: info.coat ?? 0.3, clearcoatRoughness: 0.08 });
  else m = new THREE.MeshStandardMaterial({ color, roughness: rough, metalness: metal });
  m.name = name;
  if (info.es) { m.emissive = info.ec ? linColor(info.ec) : new THREE.Color(1, 0.95, 0.85); m.userData.es = info.es; }
  if (info.img) {
    if (ORIG_UV(info)) { m.map = tex(imgTex(info.img), 1, 1, false); m.color.set(0xffffff); }
    else {
      const d = IMG[info.img];
      if (d) {
        const [rx, ry] = d.size ? [1 / d.size[0], 1 / d.size[1]] : [info.s || 2, info.s || 2];
        m.map = tex(d.t, rx, ry);
        if (info.db) m.color = linColor(info.db).multiplyScalar(d.k || 1);
        else if (hx && DARK_WALNUT.has(hx)) m.color.setScalar(0.72);
        else m.color.set(0xffffff);
        if (/^Fabric_|headboard/.test(name) || d.k) { m.bumpMap = m.map; m.bumpScale = 0.6; }
      }
    }
  }
  const cat = category(name, info);
  REG.push({ name, info, cat, mat: m, base: { color: m.color.clone(), rough: m.roughness, metal: m.metalness, map: m.map, repeat: m.map ? m.map.repeat.clone() : null } });
  return m;
}

/* ------------------------------------------------------------ options */
const FLOORS = {
  beige: { ar: 'رخام بيج لامع 60×60', t: 'floor_beige_marble', size: [1.2, 1.2], r: 0.14 },
  white: { ar: 'رخام أبيض 60×60', t: 'floor_white_marble', size: [1.2, 1.2], r: 0.12 },
  trav: { ar: 'ترافرتين مطفي 60×60', t: 'floor_travertine', size: [1.2, 1.2], r: 0.45 },
  black: { ar: 'رخام أسود 60×60', t: 'floor_black_marble', size: [1.2, 1.2], r: 0.12 },
  oak: { ar: 'سيراميك باركيه أوك 25×60', t: 'parquet_oak', size: [1.0, 1.2], r: 0.5 },
  honey: { ar: 'باركيه عسلي 25×60', t: 'parquet_honey', size: [1.0, 1.2], r: 0.5 },
  greige: { ar: 'باركيه رمادي دافي 25×60', t: 'parquet_greige', size: [1.0, 1.2], r: 0.5 },
};
const BATH = {
  trav: { ar: 'ترافرتين عاجي (الأصلي)', floor: 'floor_travertine', wall: 'wall_travertine', wsize: [1.2, 0.6], top: 'stone_travertine', r: 0.35 },
  white: { ar: 'رخام أبيض', floor: 'floor_white_marble', wall: 'wall_white_marble', wsize: [1.2, 0.6], top: 'stone_white_marble', r: 0.15 },
  beige: { ar: 'رخام بيج', floor: 'floor_beige_marble', wall: 'floor_beige_marble', wsize: [1.2, 1.2], top: 'floor_beige_marble', r: 0.15 },
  black: { ar: 'رخام أسود', floor: 'floor_black_marble', wall: 'floor_black_marble', wsize: [1.2, 1.2], top: 'stone_black_marble', r: 0.15 },
};
const STONE = {
  white: { ar: 'رخام أبيض بعروق دهبي', t: 'stone_white_marble', s: 0.8 },
  black: { ar: 'رخام أسود بعروق دهبي', t: 'stone_black_marble', s: 0.8 },
  trav: { ar: 'ترافرتين', t: 'stone_travertine', s: 1.6 },
};
const WOOD = {
  walnut: { ar: 'جوز طبيعي', t: 'wood_walnut', k: 1 },
  dark: { ar: 'جوز غامق', t: 'wood_walnut', k: 0.55 },
  oak: { ar: 'أوك', t: 'wood_oak', k: 1 },
  white: { ar: 'أوك فاتح', t: 'wood_oak', k: 1.25 },
  ebony: { ar: 'إيبوني أسود', t: 'wood_walnut', k: 0.2 },
};
const KLOWER = {
  fluted: { ar: 'جوز مضلع (الأصلي)', t: 'wood_fluted_walnut', s: 2.5 },
  walnut: { ar: 'جوز سادة', t: 'wood_walnut', s: 2.4 },
  oak: { ar: 'أوك', t: 'wood_oak', s: 3 },
  offwhite: { ar: 'أوف وايت', c: '#ece7de' },
  sage: { ar: 'أخضر سيج', c: '#9aa38c' },
  charcoal: { ar: 'فحمي', c: '#2f2e2c' },
};
const FAB = { jacquard: { ar: 'جاكار بنقشة (الأصلي)', t: 'fabric_jacquard', k: 1.2, s: 3.2 }, soft: { ar: 'قطيفة ناعمة', t: 'fabric_soft', k: 1.1, s: 4 }, linen: { ar: 'كتان', t: 'fabric_linen', k: 1.1, s: 5 } };
const METAL = {
  gold: { ar: 'دهبي شامبين', c: '#d8b781', m: 1, r: 0.25 }, brass: { ar: 'نحاسي مطفي', c: '#c39b55', m: 1, r: 0.4 },
  rose: { ar: 'روز جولد', c: '#d6a48c', m: 1, r: 0.25 }, nickel: { ar: 'نيكل مطفي', c: '#c6c8ca', m: 1, r: 0.3 },
  black: { ar: 'أسود مطفي', c: '#1e1e1e', m: 0.4, r: 0.45 },
};
const PAINTS = [['#ece3d2', 'Warm Ivory (الأصلي)'], ['#efe9dc', 'Creamy White · RAL 9001'], ['#f3f0ea', 'Pure White'], ['#ddd3c4', 'Greige'], ['#d6dacb', 'Soft Sage'], ['#dcdcd8', 'Light Grey'], ['#ead9cf', 'Blush'], ['#cdbba3', 'Sand']];
const FABCOL = [['orig', 'الألوان الأصلية'], ['#e9e1d2', 'Ivory'], ['#d6c8b2', 'Beige'], ['#a89582', 'Taupe'], ['#9fa58c', 'Sage'], ['#b9b6b0', 'Grey'], ['#46536a', 'Navy'], ['#b8735a', 'Terracotta']];
const UPPER = [['#ece7de', 'أوف وايت (الأصلي)'], ['#f4f1ea', 'أبيض'], ['#d6cdbd', 'Greige'], ['#9aa38c', 'سيج'], ['#2f2e2c', 'فحمي']];

const texNames = (o) => [o.t, o.floor, o.wall, o.top];
// library used by the per-element editor (size = tile size in m, s = projection scale)
const LIB = {
  paint: { ar: 'دهان / لون سادة', g: 'plain' },
  m_beige: { ar: 'رخام بيج 60×60', g: 'stone', t: 'floor_beige_marble', size: [1.2, 1.2], r: 0.14 },
  m_white: { ar: 'رخام أبيض 60×60', g: 'stone', t: 'floor_white_marble', size: [1.2, 1.2], r: 0.12 },
  m_black: { ar: 'رخام أسود 60×60', g: 'stone', t: 'floor_black_marble', size: [1.2, 1.2], r: 0.12 },
  m_trav: { ar: 'ترافرتين 60×60', g: 'stone', t: 'floor_travertine', size: [1.2, 1.2], r: 0.4 },
  w_trav: { ar: 'ترافرتين حوائط 30×60', g: 'stone', t: 'wall_travertine', size: [1.2, 0.6], r: 0.35 },
  w_kit: { ar: 'سيراميك حوائط كريمي 30×60', g: 'stone', t: 'wall_kitchen_tile', size: [1.2, 0.6], r: 0.3 },
  w_white: { ar: 'رخام أبيض حوائط 30×60', g: 'stone', t: 'wall_white_marble', size: [1.2, 0.6], r: 0.15 },
  s_white: { ar: 'رخام أبيض بعروق دهبي (لوح)', g: 'stone', t: 'stone_white_marble', s: 0.8, r: 0.12 },
  s_black: { ar: 'رخام أسود بعروق دهبي (لوح)', g: 'stone', t: 'stone_black_marble', s: 0.8, r: 0.12 },
  s_trav: { ar: 'ترافرتين (لوح)', g: 'stone', t: 'stone_travertine', s: 1.6, r: 0.3 },
  p_oak: { ar: 'باركيه أوك 25×60', g: 'wood', t: 'parquet_oak', size: [1.0, 1.2], r: 0.5 },
  p_honey: { ar: 'باركيه عسلي 25×60', g: 'wood', t: 'parquet_honey', size: [1.0, 1.2], r: 0.5 },
  p_greige: { ar: 'باركيه رمادي دافي', g: 'wood', t: 'parquet_greige', size: [1.0, 1.2], r: 0.5 },
  wd_walnut: { ar: 'خشب جوز', g: 'wood', t: 'wood_walnut', s: 2.4, r: 0.45 },
  wd_oak: { ar: 'خشب أوك', g: 'wood', t: 'wood_oak', s: 3, r: 0.5 },
  wd_fluted: { ar: 'جوز مضلع', g: 'wood', t: 'wood_fluted_walnut', s: 2.5, r: 0.45 },
  wd_vanity: { ar: 'خشب مضلع فاتح', g: 'wood', t: 'wood_fluted_vanity', s: 5, r: 0.5 },
  f_jacq: { ar: 'قماش جاكار', g: 'fabric', t: 'fabric_jacquard', s: 3.2, k: 1.2, r: 0.9, fab: 1 },
  f_soft: { ar: 'قطيفة ناعمة', g: 'fabric', t: 'fabric_soft', s: 4, k: 1.1, r: 0.9, fab: 1 },
  f_linen: { ar: 'كتان', g: 'fabric', t: 'fabric_linen', s: 5, k: 1.1, r: 0.9, fab: 1 },
};
const LIB_G = [['plain', 'لون سادة'], ['stone', 'سيراميك ورخام'], ['wood', 'خشب وباركيه'], ['fabric', 'أقمشة']];
const PALETTE = ['#ffffff', '#f3f0ea', '#ece3d2', '#ddd3c4', '#cdbba3', '#a89582', '#7a5c46', '#4a3122', '#d6dacb', '#9aa38c', '#b9b6b0', '#5f6266', '#46536a', '#b8735a', '#d8b781', '#1e1e1e'];
await preload([...Object.values(IMG).map((d) => d.t)]);
await preload(['art_leaf', 'art_abstract_a', 'art_abstract_b', 'rug_circles'], false);
await preload(Object.values(S.el || {}).map((v) => LIB[v.t] && LIB[v.t].t));
await preload([FLOORS[S.floorMain], FLOORS[S.floorRoom], BATH[S.bath], STONE[S.counter], KLOWER[S.kLower], WOOD[S.wood], FAB[S.uphTex]].filter(Boolean).flatMap(texNames));

/* ------------------- geometry: bake, split by room, merge by material+room */
const ROOMS = [...DATA.rooms, { id: 'kitchen', rect: [-2.854, 0.31, -1.154, 1.06] }];
const ROOM_AR = Object.fromEntries(DATA.rooms.map((r) => [r.id, r.ar])); ROOM_AR.hall = 'الطرقة'; ROOM_AR.out = 'الواجهة الخارجية';
function roomAt(x, z) {
  for (const r of ROOMS) if (x >= r.rect[0] && x <= r.rect[2] && z >= r.rect[1] && z <= r.rect[3]) return r.id;
  return x > -9.7 && x < 9.7 && z > -4.15 && z < 4.15 ? 'hall' : 'out';
}
const ARCH = new Set(['paint', 'ceiling', 'floorMain', 'floorRoom', 'bathFloor', 'bathWall', 'kWall', 'skirtRoom']);
scene.add(gltf.scene); gltf.scene.updateMatrixWorld(true);
const buckets = new Map(); const colliders = []; const pendantCenters = [];
const tmpV = new THREE.Vector3(), tmpN = new THREE.Vector3();
let objId = 0;
gltf.scene.traverse((o) => {
  if (!o.isMesh) return;
  const obj = objId++;
  const name = o.material.name || 'default';
  const info = DATA.materials[name] || {};
  const g = o.geometry, P = g.attributes.position, N = g.attributes.normal, U = g.attributes.uv, I = g.index;
  const n = I ? I.count : P.count;
  const pos = new Float32Array(n * 3), nor = new Float32Array(n * 3), uv = new Float32Array(n * 2);
  const mw = o.matrixWorld, nm = new THREE.Matrix3().getNormalMatrix(mw), flip = mw.determinant() < 0;
  const keep = ORIG_UV(info) && U;
  for (let k = 0; k < n; k++) {
    let kk = k;
    if (flip) { const r = k % 3; kk = r === 1 ? k + 1 : r === 2 ? k - 1 : k; }
    const i = I ? I.getX(kk) : kk;
    tmpV.fromBufferAttribute(P, i).applyMatrix4(mw);
    if (N) tmpN.fromBufferAttribute(N, i).applyMatrix3(nm).normalize(); else tmpN.set(0, 1, 0);
    pos[k * 3] = tmpV.x; pos[k * 3 + 1] = tmpV.y; pos[k * 3 + 2] = tmpV.z;
    nor[k * 3] = tmpN.x; nor[k * 3 + 1] = tmpN.y; nor[k * 3 + 2] = tmpN.z;
    if (keep) { uv[k * 2] = U.getX(i); uv[k * 2 + 1] = U.getY(i); }
    else {
      const ax = Math.abs(tmpN.x), ay = Math.abs(tmpN.y), az = Math.abs(tmpN.z);
      if (ay >= ax && ay >= az) { uv[k * 2] = tmpV.x; uv[k * 2 + 1] = -tmpV.z; }
      else if (ax >= az) { uv[k * 2] = tmpV.z * Math.sign(tmpN.x || 1); uv[k * 2 + 1] = tmpV.y; }
      else { uv[k * 2] = -tmpV.x * Math.sign(tmpN.z || 1); uv[k * 2 + 1] = tmpV.y; }
    }
  }
  const bb = new THREE.Box3().setFromObject(o), h = bb.max.y - bb.min.y;
  const add = (room, p, q, u) => {
    const key = name + '|' + room;
    if (!buckets.has(key)) buckets.set(key, { name, room, parts: [], noNormals: false });
    const b = buckets.get(key); b.parts.push({ pos: p, nor: q, uv: u, obj }); if (!N) b.noNormals = true;
  };
  if (ARCH.has(category(name, info))) {
    // walls/floors/ceilings: every triangle goes to the room it faces
    const per = new Map(), e1 = new THREE.Vector3(), e2 = new THREE.Vector3(), c = new THREE.Vector3(), a = new THREE.Vector3(), b2 = new THREE.Vector3(), d = new THREE.Vector3();
    for (let t = 0; t < n; t += 3) {
      a.fromArray(pos, t * 3); b2.fromArray(pos, t * 3 + 3); d.fromArray(pos, t * 3 + 6);
      e1.subVectors(b2, a); e2.subVectors(d, a); const fn = e1.cross(e2).normalize();
      c.copy(a).add(b2).add(d).multiplyScalar(1 / 3).addScaledVector(fn, 0.12);
      const r = roomAt(c.x, c.z);
      if (!per.has(r)) per.set(r, []); per.get(r).push(t);
    }
    for (const [r, tris] of per) {
      const p = new Float32Array(tris.length * 9), q = new Float32Array(tris.length * 9), u = new Float32Array(tris.length * 6);
      tris.forEach((t, j) => { p.set(pos.subarray(t * 3, t * 3 + 9), j * 9); q.set(nor.subarray(t * 3, t * 3 + 9), j * 9); u.set(uv.subarray(t * 2, t * 2 + 6), j * 6); });
      add(r, p, q, u);
    }
  } else {
    const c = bb.getCenter(new THREE.Vector3()); add(roomAt(c.x, c.z), pos, nor, uv);
  }
  // collision boxes for furniture (walls/windows come from the 2D plan)
  const fx = bb.max.x - bb.min.x, fz = bb.max.z - bb.min.z;
  if (bb.min.y < 0.6 && h > 0.35 && bb.max.y < 2.75 && fx < 3.5 && fz < 3.5 && !/^M_(9c8068|cfc1ad)|WindowGlass|tex_r100/.test(name))
    colliders.push([bb.min.x, bb.min.z, bb.max.x, bb.max.z]);
  if (/^Pendant_|^Infinity_.*Ring1/.test(o.name)) pendantCenters.push({ name: o.name, c: bb.getCenter(new THREE.Vector3()) });
});
scene.remove(gltf.scene);
gltf.scene.traverse((o) => { if (o.isMesh) o.geometry.dispose(); });
const model = new THREE.Group(); scene.add(model);
for (const [key, b] of buckets) {
  const tot = b.parts.reduce((a, p) => a + p.pos.length, 0);
  const pos = new Float32Array(tot), nor = new Float32Array(tot), uv = new Float32Array((tot / 3) * 2);
  let o3 = 0, o2 = 0; const ranges = [];
  for (const p of b.parts) {
    const last = ranges[ranges.length - 1];
    if (last && last.obj === p.obj) last.count += p.pos.length / 3; else ranges.push({ obj: p.obj, start: o3 / 3, count: p.pos.length / 3 });
    pos.set(p.pos, o3); nor.set(p.nor, o3); uv.set(p.uv, o2); o3 += p.pos.length; o2 += p.uv.length;
  }
  const g = new THREE.BufferGeometry();
  g.setAttribute('position', new THREE.BufferAttribute(pos, 3));
  g.setAttribute('normal', new THREE.BufferAttribute(nor, 3));
  g.setAttribute('uv', new THREE.BufferAttribute(uv, 2));
  if (b.noNormals) g.computeVertexNormals();
  g.computeBoundingSphere(); g.computeBoundingBox();
  g.addGroup(0, tot / 3, 0);
  const m = buildMat(b.name);
  const reg = REG[REG.length - 1]; reg.room = b.room;
  const mesh = new THREE.Mesh(g, [m]);
  mesh.name = key;
  mesh.userData = { key, name: b.name, room: b.room, cat: reg.cat, ranges, reg };
  const em = !!m.userData.es, glass = m.transparent;
  mesh.castShadow = !em && !glass; mesh.receiveShadow = !em;
  if (glass) mesh.renderOrder = 2;
  model.add(mesh);
}
const ground = new THREE.Mesh(new THREE.CircleGeometry(40, 48).rotateX(-Math.PI / 2), new THREE.MeshStandardMaterial({ color: 0x3a332b, roughness: 1 }));
ground.position.y = -0.03; ground.receiveShadow = true; scene.add(ground);

/* ------------------------------------------------------------ customization */
const each = (cat, fn) => REG.filter((r) => r.cat === cat).forEach(fn);
function setTex(r, t, rx, ry, color, rough) {
  if (r.mat.map) r.mat.map.dispose();
  r.mat.map = t ? tex(t, rx, ry) : null;
  if (r.mat.bumpMap && !t) r.mat.bumpMap = null;
  if (color) r.mat.color.copy(color);
  if (rough !== undefined) r.mat.roughness = rough;
  r.mat.needsUpdate = true;
}
function applyMaterials() {
  each('paint', (r) => { r.mat.color.set(S.paint); });
  const fm = FLOORS[S.floorMain] || FLOORS.beige;
  each('floorMain', (r) => setTex(r, fm.t, 1 / fm.size[0], 1 / fm.size[1], new THREE.Color(1, 1, 1), fm.r));
  const fr = FLOORS[S.floorRoom] || FLOORS.oak;
  each('floorRoom', (r) => setTex(r, fr.t, 1 / fr.size[0], 1 / fr.size[1], new THREE.Color(1, 1, 1), fr.r));
  each('skirtRoom', (r) => setTex(r, fr.t, 1 / fr.size[0], 1 / fr.size[1], new THREE.Color(0.95, 0.95, 0.95), fr.r));
  const b = BATH[S.bath] || BATH.trav;
  each('bathFloor', (r) => setTex(r, b.floor, 1 / 1.2, 1 / 1.2, new THREE.Color(1, 1, 1), b.r));
  each('bathWall', (r) => setTex(r, b.wall, 1 / b.wsize[0], 1 / b.wsize[1], new THREE.Color(1, 1, 1), b.r));
  each('bathTop', (r) => setTex(r, b.top, 1.6, 1.6, new THREE.Color(1, 1, 1), 0.2));
  const st = STONE[S.counter] || STONE.white;
  each('counter', (r) => setTex(r, st.t, st.s, st.s, new THREE.Color(1, 1, 1), 0.12));
  const kl = KLOWER[S.kLower] || KLOWER.fluted;
  each('kLower', (r) => kl.t ? setTex(r, kl.t, kl.s, kl.s, new THREE.Color(1, 1, 1), 0.45) : setTex(r, null, 1, 1, new THREE.Color(kl.c), 0.5));
  each('kUpper', (r) => r.mat.color.set(S.kUpper));
  const w = WOOD[S.wood] || WOOD.walnut;
  each('wood', (r) => {
    const hx = (r.name.match(/^M_([0-9a-f]{6})/) || [])[1];
    const k = w.k * (hx && DARK_WALNUT.has(hx) ? 0.72 : 1);
    setTex(r, w.t, r.base.repeat ? r.base.repeat.x : 2.4, r.base.repeat ? r.base.repeat.y : 2.4, new THREE.Color(k, k, k));
  });
  const f = FAB[S.uphTex] || FAB.jacquard;
  const fabCol = (r, val) => (val === 'orig' ? linColor(r.info.db || [0.6, 0.55, 0.47]) : new THREE.Color(val)).multiplyScalar(f.k);
  each('uphMain', (r) => { setTex(r, f.t, f.s, f.s, fabCol(r, S.uph)); r.mat.bumpMap = r.mat.map; });
  each('uphAccent', (r) => { setTex(r, f.t, f.s, f.s, fabCol(r, S.accent)); r.mat.bumpMap = r.mat.map; });
  each('bedMain', (r) => { r.mat.color.copy(S.bed === 'orig' ? r.base.color : new THREE.Color(S.bed).multiplyScalar(1.1)); });
  const mt = METAL[S.metal] || METAL.gold;
  each('metal', (r) => { r.mat.color.set(mt.c); r.mat.metalness = mt.m; r.mat.roughness = mt.r; });
  applyOverrides();
  save();
}

/* ---------------------------------------------- per-element overrides */
function makeOverride(base, sp, name) {
  const m = base.clone(); m.userData = { ...base.userData, own: false };
  const L = sp.t ? LIB[sp.t] : null;
  if (sp.t === 'paint') { m.map = null; m.bumpMap = null; m.color.set(0xffffff); m.roughness = 0.75; }
  else if (L) {
    const [rx, ry] = L.size ? [1 / L.size[0], 1 / L.size[1]] : [L.s, L.s];
    m.map = tex(L.t, rx, ry); m.userData.own = true; m.bumpMap = L.fab ? m.map : null; if (L.fab) m.bumpScale = 0.6;
    m.color.setScalar(L.k || 1); if (L.r !== undefined) m.roughness = L.r; m.metalness = 0;
  }
  if (sp.c) { const k = L ? (L.k || 1) : (/^Fabric_/.test(name) && !sp.t ? 1.15 : 1); m.color.set(sp.c).multiplyScalar(k); }
  if (sp.r !== undefined) m.roughness = sp.r;
  m.needsUpdate = true;
  return m;
}
function applyOverrides() {
  const EL = S.el || {};
  for (const mesh of model.children) {
    const u = mesh.userData; if (!u.ranges) continue;
    mesh.material.slice(1).forEach((m) => { if (m.userData.own && m.map) m.map.dispose(); m.dispose(); });
    const mats = [mesh.material[0]], idx = new Array(u.ranges.length).fill(0);
    if (EL[u.key]) { mats.push(makeOverride(mats[0], EL[u.key], u.name)); idx.fill(1); }
    u.ranges.forEach((r, i) => { const sp = EL[u.key + '|' + r.obj]; if (sp) { mats.push(makeOverride(mats[0], sp, u.name)); idx[i] = mats.length - 1; } });
    mesh.material = mats;
    const gr = [];
    u.ranges.forEach((r, i) => { const l = gr[gr.length - 1]; if (l && l.materialIndex === idx[i] && l.start + l.count === r.start) l.count += r.count; else gr.push({ start: r.start, count: r.count, materialIndex: idx[i] }); });
    mesh.geometry.groups = gr;
  }
}

/* ---------------------------------------------------------------- lighting */
const K = { area: 0.1, spot: 0.32, point: 0.3, pend: 9 };
const LG = { amb: [], spots: [], chand: [] };
for (const L of DATA.lights) {
  const p = new THREE.Vector3(...L.pos);
  if (L.type === 'AREA' && !/^(LED_|WallLight_)/.test(L.name)) {
    const l = new THREE.PointLight(0xffffff, 0, 7.5, 2); l.position.copy(p).add(new THREE.Vector3(0, -0.3, 0));
    l.userData.base = L.energy * K.area; LG.amb.push(l); scene.add(l);
  } else if (L.type === 'SPOT' && S.view.quality === 'high') {
    const l = new THREE.SpotLight(0xffffff, 0, 5, (L.spot || 1.2) / 2, 0.6, 2); l.position.copy(p);
    l.target.position.copy(p).add(new THREE.Vector3(0, -1, 0)); scene.add(l.target);
    l.userData.base = L.energy * K.spot; LG.spots.push(l); scene.add(l);
  } else if (L.type === 'POINT') {
    const l = new THREE.PointLight(0xffffff, 0, 6, 2); l.position.copy(p); l.userData.base = L.energy * K.point; LG.chand.push(l); scene.add(l);
  }
}
const seenP = new Set();
for (const pc of pendantCenters) {   // ribbon + round pendants in the reception
  const key = pc.name.split('_').slice(0, 2).join('_'); if (seenP.has(key) || /^Infinity/.test(pc.name)) continue; seenP.add(key);
  const l = new THREE.PointLight(0xffffff, 0, 6, 2); l.position.copy(pc.c); l.userData.base = K.pend; LG.chand.push(l); scene.add(l);
}
const sun = new THREE.DirectionalLight(0xffffff, 0);
sun.position.set(-14, 9, -6); sun.target.position.set(0, 0, 0); scene.add(sun, sun.target);
sun.castShadow = S.view.quality === 'high';
sun.shadow.mapSize.set(2048, 2048);
Object.assign(sun.shadow.camera, { left: -12, right: 12, top: 8, bottom: -8, near: 1, far: 40 });
sun.shadow.bias = -0.0004; sun.shadow.normalBias = 0.02;
const hemi = new THREE.HemisphereLight(0xfff6ea, 0x3a332b, 0); scene.add(hemi);

const PRESETS = {
  day: { ar: 'نهار', sky: '#cfe1f0', sun: 3.2, sunC: '#fff4e2', sunPos: [-12, 14, -5], env: 0.85, hemi: 0.25, interior: 0.35, ground: '#6d6a5e' },
  golden: { ar: 'غروب', sky: '#efc49a', sun: 2.4, sunC: '#ffb779', sunPos: [-16, 5, -4], env: 0.55, hemi: 0.15, interior: 0.75, ground: '#5d5040' },
  evening: { ar: 'مساء', sky: '#3c4660', sun: 0, sunC: '#ffffff', sunPos: [-12, 14, -5], env: 0.26, hemi: 0.08, interior: 1, ground: '#2b2722' },
  night: { ar: 'ليل', sky: '#111722', sun: 0, sunC: '#ffffff', sunPos: [-12, 14, -5], env: 0.16, hemi: 0.03, interior: 1.15, ground: '#18161a' },
};
function kelvin(k) {   // Tanner Helland approximation
  const t = k / 100; let r, g, b;
  r = t <= 66 ? 255 : 329.698727446 * Math.pow(t - 60, -0.1332047592);
  g = t <= 66 ? 99.4708025861 * Math.log(t) - 161.1195681661 : 288.1221695283 * Math.pow(t - 60, -0.0755148492);
  b = t >= 66 ? 255 : t <= 19 ? 0 : 138.5177312231 * Math.log(t - 10) - 305.0447927307;
  const c = (v) => Math.min(255, Math.max(0, v)) / 255;
  return new THREE.Color().setRGB(c(r), c(g), c(b), THREE.SRGBColorSpace);
}
function applyLight() {
  const L = S.light, P = PRESETS[L.preset] || PRESETS.evening;
  scene.background = new THREE.Color(P.sky);
  scene.environmentIntensity = P.env;
  hemi.intensity = P.hemi;
  ground.material.color.set(P.ground);
  sun.intensity = L.sun ? P.sun : 0; sun.color.set(P.sunC); sun.position.set(...P.sunPos);
  const kc = kelvin(L.temp), I = L.interior;
  LG.amb.forEach((l) => { l.color.copy(kc); l.intensity = L.coves ? l.userData.base * I : 0; });
  LG.spots.forEach((l) => { l.color.copy(kc); l.intensity = L.spots ? l.userData.base * I : 0; });
  LG.chand.forEach((l) => { l.color.copy(kc); l.intensity = L.chand ? l.userData.base * I : 0; });
  const on = { eCove: L.coves, eSpot: L.spots, eChand: L.chand };
  REG.forEach((r) => {
    if (!r.mat.userData.es) return;
    const g = on[r.cat] ?? true;
    r.mat.emissive.copy(kc);
    r.mat.emissiveIntensity = g ? Math.min(6, 0.35 * r.mat.userData.es) * Math.max(0.15, I) : 0;
  });
  renderer.toneMappingExposure = L.exposure;
  save();
}

/* ------------------------------------------------------------- navigation */
const orbit = new OrbitControls(camera, canvas);
orbit.enableDamping = true; orbit.dampingFactor = 0.08; orbit.maxPolarAngle = Math.PI * 0.47; orbit.minDistance = 2; orbit.maxDistance = 34;
orbit.target.set(0, 0, 0);
const clipPlane = new THREE.Plane(new THREE.Vector3(0, -1, 0), S.view.cut);
let mode = 'orbit';
const walk = { yaw: 0, pitch: 0, pos: new THREE.Vector3(), keys: {}, joy: new THREE.Vector2(), eye: 1.6 };
let fly = null;

// 2D collision world (plan coordinates == three x / z)
const segs = [];
const addPoly = (p) => { for (let i = 0; i < p.length - 1; i++) segs.push([p[i][0], p[i][1], p[i + 1][0], p[i + 1][1]]); };
DATA.walls.forEach(addPoly); DATA.low.forEach(addPoly); DATA.shafts.forEach(addPoly);
DATA.windows.forEach((w) => { if (w.sill > 0.05) addPoly(w.p); });
function collide(p, r = 0.22) {
  for (let it = 0; it < 3; it++) {
    for (const s of segs) {
      const dx = s[2] - s[0], dz = s[3] - s[1], L2 = dx * dx + dz * dz || 1e-9;
      let t = ((p.x - s[0]) * dx + (p.z - s[1]) * dz) / L2; t = Math.max(0, Math.min(1, t));
      const cx = s[0] + t * dx, cz = s[1] + t * dz, ex = p.x - cx, ez = p.z - cz, d = Math.hypot(ex, ez);
      if (d < r && d > 1e-6) { p.x = cx + (ex / d) * r; p.z = cz + (ez / d) * r; }
    }
    for (const b of colliders) {
      const cx = Math.max(b[0], Math.min(p.x, b[2])), cz = Math.max(b[1], Math.min(p.z, b[3]));
      const ex = p.x - cx, ez = p.z - cz, d = Math.hypot(ex, ez);
      if (d < 1e-6) {  // inside: push out through nearest side
        const opts = [[p.x - b[0], -1, 0], [b[2] - p.x, 1, 0], [p.z - b[1], 0, -1], [b[3] - p.z, 0, 1]].sort((a, c) => a[0] - c[0])[0];
        p.x += opts[1] * (opts[0] + r); p.z += opts[2] * (opts[0] + r);
      } else if (d < r) { p.x = cx + (ex / d) * r; p.z = cz + (ez / d) * r; }
    }
  }
  return p;
}
function setMode(m, opts = {}) {
  mode = m;
  document.body.classList.toggle('walk', m === 'walk');
  document.querySelectorAll('.modes button').forEach((b) => b.classList.toggle('on', b.dataset.mode === m));
  orbit.enabled = m === 'orbit';
  renderer.clippingPlanes = m === 'orbit' ? [clipPlane] : [];
  if (m === 'walk') {
    const cam = opts.cam || DATA.cameras.find((c) => c.name === '03_Reception_Wide');
    const from = new THREE.Vector3(...cam.pos), to = new THREE.Vector3(...cam.target);
    const p = opts.at ? new THREE.Vector3(opts.at.x, walk.eye, opts.at.z) : new THREE.Vector3(from.x, walk.eye, from.z);
    const dir = to.clone().sub(from);
    const yaw = opts.at ? walk.yaw : Math.atan2(-dir.x, -dir.z);
    collide(p);
    flyTo(p, yaw, opts.at ? walk.pitch : -0.08, 900);
    camera.fov = 68;
  } else {
    camera.fov = 45;
    const portrait = innerWidth / innerHeight < 0.9;
    flyOrbit(portrait ? new THREE.Vector3(19, 27, 1.5) : new THREE.Vector3(1.5, 15, 11.5), new THREE.Vector3(0, 0, portrait ? 0 : 0.3), 1100);
  }
  camera.updateProjectionMatrix();
  hint();
}
function flyTo(p, yaw, pitch, ms) {
  const q0 = camera.quaternion.clone(), p0 = camera.position.clone();
  const q1 = new THREE.Quaternion().setFromEuler(new THREE.Euler(pitch, yaw, 0, 'YXZ'));
  fly = { t0: performance.now(), ms, update: (k) => { camera.position.lerpVectors(p0, p, k); camera.quaternion.slerpQuaternions(q0, q1, k); }, done: () => { walk.pos.copy(p); walk.yaw = yaw; walk.pitch = pitch; } };
}
function flyOrbit(p, target, ms) {
  const p0 = camera.position.clone(), t0 = orbit.target.clone();
  fly = { t0: performance.now(), ms, update: (k) => { camera.position.lerpVectors(p0, p, k); orbit.target.lerpVectors(t0, target, k); camera.lookAt(orbit.target); }, done: () => {} };
}

// input: mouse/touch look + keys + joystick
let drag = null;
canvas.addEventListener('pointerdown', (e) => { if (mode !== 'walk') return; drag = { x: e.clientX, y: e.clientY, id: e.pointerId }; canvas.setPointerCapture(e.pointerId); });
canvas.addEventListener('pointermove', (e) => {
  if (!drag || e.pointerId !== drag.id) return;
  const s = isTouch ? 0.006 : 0.004;
  walk.yaw -= (e.clientX - drag.x) * s; walk.pitch -= (e.clientY - drag.y) * s;
  walk.pitch = Math.max(-1.2, Math.min(1.2, walk.pitch)); drag.x = e.clientX; drag.y = e.clientY;
});
const endDrag = () => { drag = null; };
canvas.addEventListener('pointerup', endDrag); canvas.addEventListener('pointercancel', endDrag);
addEventListener('keydown', (e) => { if (e.target.tagName === 'INPUT') return; walk.keys[e.code] = true; });
addEventListener('keyup', (e) => { walk.keys[e.code] = false; });
const joy = $('#joy'), knob = joy.querySelector('i');
let jid = null;
joy.addEventListener('pointerdown', (e) => { jid = e.pointerId; joy.setPointerCapture(jid); moveJoy(e); });
joy.addEventListener('pointermove', (e) => { if (e.pointerId === jid) moveJoy(e); });
const endJoy = () => { jid = null; walk.joy.set(0, 0); knob.style.transform = ''; };
joy.addEventListener('pointerup', endJoy); joy.addEventListener('pointercancel', endJoy);
function moveJoy(e) {
  const r = joy.getBoundingClientRect(); let x = (e.clientX - r.left - r.width / 2) / (r.width / 2), y = (e.clientY - r.top - r.height / 2) / (r.height / 2);
  const l = Math.hypot(x, y); if (l > 1) { x /= l; y /= l; }
  walk.joy.set(x, y); knob.style.transform = `translate(${x * 32}px,${y * 32}px)`;
}
// double click / double tap on the floor -> walk there
const ray = new THREE.Raycaster();
canvas.addEventListener('dblclick', (e) => {
  clearTimeout(clickT);
  ray.setFromCamera(new THREE.Vector2((e.clientX / innerWidth) * 2 - 1, -(e.clientY / innerHeight) * 2 + 1), camera);
  const hits = ray.intersectObjects(model.children, false).filter((h) => h.face && h.face.normal.y > 0.7 && h.point.y < 0.3);
  if (!hits.length) return;
  const at = hits[0].point;
  if (mode === 'orbit') { walk.yaw = Math.atan2(camera.position.x - at.x, camera.position.z - at.z); walk.pitch = -0.05; setMode('walk', { at }); }
  else { const p = collide(new THREE.Vector3(at.x, walk.eye, at.z)); flyTo(p, walk.yaw, walk.pitch, 700); }
});

/* -------------------------------------------------------------- floor plan */
const svg = $('#planSvg');
const B = { x0: -9.9, x1: 9.9, z0: -4.45, z1: 4.45 };
svg.setAttribute('viewBox', `${B.x0} ${B.z0} ${B.x1 - B.x0} ${B.z1 - B.z0}`);
const NS = 'http://www.w3.org/2000/svg';
const el = (t, a, parent = svg) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); parent.appendChild(e); return e; };
const ptsStr = (p) => p.map((q) => q.join(',')).join(' ');
const roomEls = {};
for (const r of DATA.rooms) {
  const [x0, z0, x1, z1] = r.rect;
  roomEls[r.id] = el('rect', { x: x0, y: z0, width: x1 - x0, height: z1 - z0, class: 'rm' });
}
DATA.walls.forEach((p) => el('polygon', { points: ptsStr(p), class: 'wall' }));
DATA.low.forEach((p) => el('polygon', { points: ptsStr(p), class: 'wall' }));
DATA.windows.forEach((w) => el('polygon', { points: ptsStr(w.p), class: 'win' }));
DATA.shafts.forEach((p) => el('polygon', { points: ptsStr(p), class: 'shaft' }));
for (const r of DATA.rooms) { const [x0, z0, x1, z1] = r.rect; const t = el('text', { x: (x0 + x1) / 2, y: (z0 + z1) / 2 + 0.12 }); t.textContent = r.ar; if (x1 - x0 < 1.5) t.setAttribute('font-size', '.24'); }
const fov = el('path', { class: 'fov' }), me = el('circle', { r: 0.18, class: 'me' });
svg.addEventListener('click', (e) => {
  const pt = svg.createSVGPoint(); pt.x = e.clientX; pt.y = e.clientY;
  const p = pt.matrixTransform(svg.getScreenCTM().inverse());
  const room = DATA.rooms.find((r) => p.x >= r.rect[0] && p.x <= r.rect[2] && p.y >= r.rect[1] && p.y <= r.rect[3]);
  if (!room) return;
  if (mode === 'walk') { const q = collide(new THREE.Vector3(p.x, walk.eye, p.y)); flyTo(q, walk.yaw, walk.pitch, 800); }
  else setMode('walk', { cam: DATA.cameras.find((c) => c.name === room.cam) });
});
let curRoom = null, roomT;
function updatePlan() {
  const x = camera.position.x, z = camera.position.z;
  if (mode === 'walk') {
    me.setAttribute('cx', x); me.setAttribute('cy', z); me.style.display = '';
    const d = new THREE.Vector3(); camera.getWorldDirection(d); const a = Math.atan2(d.z, d.x), s = 0.55, L = 1.6;
    fov.setAttribute('d', `M${x},${z} L${x + L * Math.cos(a - s)},${z + L * Math.sin(a - s)} A${L},${L} 0 0 1 ${x + L * Math.cos(a + s)},${z + L * Math.sin(a + s)} Z`); fov.style.display = '';
  } else { me.style.display = 'none'; fov.style.display = 'none'; }
  const r = mode === 'walk' ? DATA.rooms.find((q) => x >= q.rect[0] && x <= q.rect[2] && z >= q.rect[1] && z <= q.rect[3]) : null;
  if (r !== curRoom) {
    curRoom = r; Object.values(roomEls).forEach((e) => e.classList.remove('cur'));
    if (r) { roomEls[r.id].classList.add('cur'); $('#room').textContent = r.ar + ' · ' + r.en; $('#room').classList.add('on'); clearTimeout(roomT); roomT = setTimeout(() => $('#room').classList.remove('on'), 2500); }
  }
}

/* ---------------------------------------------------------------------- UI */
function hint() {
  const h = $('#hint');
  h.textContent = mode === 'orbit'
    ? 'اضغط على أي حاجة علشان تغيّرها لوحدها · اسحب للّف · العجلة للزووم · دبل كليك على الأرض علشان تدخل'
    : (isTouch ? 'اضغط على أي حاجة علشان تغيّرها · الدايرة للمشي · اسحب بصباعك للتلفّت' : 'اضغط على أي حاجة علشان تغيّرها لوحدها · W A S D للمشي · اسحب للتلفّت · دبل كليك على الأرض للتنقّل');
}
function toast(t) { const e = $('#toast'); e.textContent = t; e.classList.add('on'); setTimeout(() => e.classList.remove('on'), 1800); }
function grp(parent, title, sub) { const g = document.createElement('div'); g.className = 'grp'; g.innerHTML = `<h4>${title}${sub ? `<small>${sub}</small>` : ''}</h4>`; parent.appendChild(g); return g; }
function texSwatches(parent, title, opts, key, thumb) {
  const g = grp(parent, title), w = document.createElement('div'); w.className = 'sw'; g.appendChild(w);
  const nm = document.createElement('div'); nm.className = 'nm'; g.appendChild(nm);
  const sync = () => { w.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === S[key])); nm.textContent = opts[S[key]]?.ar || ''; };
  for (const id in opts) {
    const o = opts[id], b = document.createElement('button'); b.dataset.v = id; b.title = o.ar;
    const t = thumb(o); if (t.startsWith('#')) b.style.background = t; else b.style.backgroundImage = `url(textures/sw/${t}.webp)`;
    b.onclick = async () => { b.style.opacity = .5; await preload(texNames(o)); b.style.opacity = ''; S[key] = id; applyMaterials(); sync(); };
    w.appendChild(b);
  }
  sync();
}
function colorSwatches(parent, title, list, key, apply) {
  const g = grp(parent, title), w = document.createElement('div'); w.className = 'sw'; g.appendChild(w);
  const nm = document.createElement('div'); nm.className = 'nm'; g.appendChild(nm);
  const sync = () => { w.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.v === S[key])); const f = list.find((x) => x[0] === S[key]); nm.textContent = f ? f[1] : S[key]; };
  for (const [v, label] of list) {
    const b = document.createElement('button'); b.className = 'c'; b.dataset.v = v; b.title = label;
    b.style.background = v === 'orig' ? 'linear-gradient(135deg,#e6dccb 50%,#8f7764 50%)' : v;
    b.onclick = () => { S[key] = v; apply(); sync(); }; w.appendChild(b);
  }
  const pk = document.createElement('label'); pk.className = 'pick'; pk.title = 'لون تاني';
  const inp = document.createElement('input'); inp.type = 'color'; inp.value = /^#/.test(S[key]) ? S[key] : '#d6c8b2';
  inp.oninput = () => { S[key] = inp.value; apply(); sync(); }; pk.appendChild(inp); w.appendChild(pk);
  sync();
}
function buildMatUI() {
  const t = $('#tab-mat'); t.innerHTML = '';
  colorSwatches(t, 'دهان الحوائط', PAINTS, 'paint', applyMaterials);
  texSwatches(t, 'أرضية الريسبشن والليفينج والمطبخ', FLOORS, 'floorMain', (o) => o.t);
  texSwatches(t, 'أرضية أوضة النوم والأطفال', FLOORS, 'floorRoom', (o) => o.t);
  texSwatches(t, 'خشب الأثاث والأبواب', WOOD, 'wood', (o) => (o.k === 1 ? o.t : o.k < 1 ? (o.k < 0.4 ? '#2a211b' : '#4a3122') : '#d9c4a3'));
  texSwatches(t, 'نوع قماش الكنب والكراسي', FAB, 'uphTex', (o) => o.t);
  colorSwatches(t, 'لون قماش الكنب والكراسي', FABCOL, 'uph', applyMaterials);
  colorSwatches(t, 'لون المخدات', FABCOL, 'accent', applyMaterials);
  colorSwatches(t, 'قماش السرير والهيدبورد', FABCOL, 'bed', applyMaterials);
  texSwatches(t, 'رخامة وباك سبلاش المطبخ', STONE, 'counter', (o) => o.t);
  texSwatches(t, 'وحدات المطبخ التحتانية', KLOWER, 'kLower', (o) => o.t || o.c);
  colorSwatches(t, 'وحدات المطبخ العلوية', UPPER, 'kUpper', applyMaterials);
  texSwatches(t, 'سيراميك الحمامات', BATH, 'bath', (o) => o.floor);
  texSwatches(t, 'المعادن والمقابض والإكسسوارات', METAL, 'metal', (o) => o.c);
}
function slider(parent, label, min, max, step, get, set, fmt) {
  const r = document.createElement('div'); r.className = 'row';
  r.innerHTML = `<span>${label}</span><input type="range" min="${min}" max="${max}" step="${step}"><output></output>`;
  const i = r.querySelector('input'), o = r.querySelector('output'); i.value = get(); o.textContent = fmt(get());
  i.oninput = () => { set(+i.value); o.textContent = fmt(+i.value); }; parent.appendChild(r); return i;
}
function toggle(parent, label, get, set) {
  const r = document.createElement('div'); r.className = 'row'; r.innerHTML = `<span>${label}</span><button class="tg"></button>`;
  const b = r.querySelector('button'); b.classList.toggle('on', get()); b.onclick = () => { set(!get()); b.classList.toggle('on', get()); }; parent.appendChild(r);
}
function buildLightUI() {
  const t = $('#tab-light'); t.innerHTML = '';
  const g = grp(t, 'وقت اليوم'); const seg = document.createElement('div'); seg.className = 'seg'; g.appendChild(seg);
  for (const id in PRESETS) {
    const b = document.createElement('button'); b.textContent = PRESETS[id].ar; b.classList.toggle('on', S.light.preset === id);
    b.onclick = () => { S.light.preset = id; S.light.interior = PRESETS[id].interior; applyLight(); buildLightUI(); };
    seg.appendChild(b);
  }
  const g2 = grp(t, 'الإضاءة الداخلية');
  slider(g2, 'الشدة', 0, 2, 0.05, () => S.light.interior, (v) => { S.light.interior = v; applyLight(); }, (v) => Math.round(v * 100) + '%');
  slider(g2, 'درجة اللون', 2200, 6500, 100, () => S.light.temp, (v) => { S.light.temp = v; applyLight(); }, (v) => v + 'K');
  slider(g2, 'التعريض', 0.4, 2, 0.05, () => S.light.exposure, (v) => { S.light.exposure = v; applyLight(); }, (v) => v.toFixed(2));
  const g3 = grp(t, 'مجموعات الإضاءة');
  toggle(g3, 'بيت النور واللِد والإضاءة العامة', () => S.light.coves, (v) => { S.light.coves = v; applyLight(); });
  toggle(g3, 'السبوتات', () => S.light.spots, (v) => { S.light.spots = v; applyLight(); });
  toggle(g3, 'النجف والأباليك', () => S.light.chand, (v) => { S.light.chand = v; applyLight(); });
  toggle(g3, 'نور الشمس', () => S.light.sun, (v) => { S.light.sun = v; applyLight(); });
  const n = document.createElement('p'); n.className = 'note';
  n.textContent = S.view.quality === 'high' ? 'كل سبوت ليه نور حقيقي في الجودة العالية.' : 'في الجودة الخفيفة السبوتات بتنوّر كشكل بس، علشان الموبايل يفضل سريع.';
  g3.appendChild(n);
}
function buildViewUI() {
  const t = $('#tab-view'); t.innerHTML = '';
  const g = grp(t, 'الجودة'); const seg = document.createElement('div'); seg.className = 'seg'; g.appendChild(seg);
  for (const [id, ar] of [['high', 'عالية (كمبيوتر)'], ['low', 'خفيفة (موبايل)']]) {
    const b = document.createElement('button'); b.textContent = ar; b.classList.toggle('on', S.view.quality === id);
    b.onclick = () => { if (S.view.quality === id) return; S.view.quality = id; localStorage.setItem(STORE, JSON.stringify(S)); location.reload(); };
    seg.appendChild(b);
  }
  const n = document.createElement('p'); n.className = 'note'; n.textContent = 'العالية فيها ظلال الشمس ونور السبوتات الحقيقي وتوهج اللِد. الصفحة هتعيد التحميل لما تغيّرها.'; g.appendChild(n);
  const g2 = grp(t, 'النظرة العامة');
  slider(g2, 'ارتفاع قطع الحيطان', 1, 3, 0.05, () => S.view.cut, (v) => { S.view.cut = v; clipPlane.constant = v; save(); }, (v) => v.toFixed(2) + ' م');
  const g3 = grp(t, 'مشاهد جاهزة'); const seg2 = document.createElement('div'); seg2.className = 'seg'; g3.appendChild(seg2);
  for (const c of DATA.cameras.filter((c) => !/Top/.test(c.name))) {
    const b = document.createElement('button'); b.textContent = c.name.replace(/^\d+_/, '').replace(/_/g, ' ');
    b.onclick = () => setMode('walk', { cam: c }); seg2.appendChild(b);
  }
  const g4 = grp(t, 'عن الصفحة');
  const p = document.createElement('p'); p.className = 'note';
  p.innerHTML = 'كل اختياراتك بتتحفظ على جهازك بس (localStorage) ومفيش أي بيانات بتتبعت لسيرفر. اتعملت بـ Blender و Three.js (MIT) وبتشتغل كموقع ثابت.';
  g4.appendChild(p);
}
document.querySelectorAll('.tabs button').forEach((b) => b.onclick = () => {
  document.querySelectorAll('.tabs button').forEach((x) => x.classList.toggle('on', x === b));
  document.querySelectorAll('.tab').forEach((x) => x.classList.toggle('on', x.id === 'tab-' + b.dataset.tab));
});
document.querySelectorAll('.modes button').forEach((b) => b.onclick = () => setMode(b.dataset.mode));
const panel = $('#panel'), plan = $('#plan');
panel.classList.add('hide');
plan.classList.toggle('hide', !S.view.plan); $('#bPlan').classList.toggle('on', S.view.plan);
$('#bPanel').onclick = () => { closeEl(); panel.classList.toggle('hide'); $('#bPanel').classList.toggle('on', !panel.classList.contains('hide')); if (isTouch && !panel.classList.contains('hide')) { plan.classList.add('hide'); $('#bPlan').classList.remove('on'); } };
$('#bPlan').onclick = () => { S.view.plan = plan.classList.contains('hide'); plan.classList.toggle('hide', !S.view.plan); $('#bPlan').classList.toggle('on', S.view.plan); save(); if (isTouch && S.view.plan) { panel.classList.add('hide'); $('#bPanel').classList.remove('on'); } };
$('#bReset').onclick = async () => { const q = S.view.quality; Object.assign(S, clone(DEF)); S.view.quality = q; await preload([FLOORS.beige, FLOORS.oak, BATH.trav, STONE.white, KLOWER.fluted, WOOD.walnut, FAB.jacquard].flatMap(texNames)); history.replaceState(null, '', location.pathname); applyMaterials(); applyLight(); buildMatUI(); buildLightUI(); buildViewUI(); toast('رجعنا للتشطيب الأصلي'); };
$('#bShare').onclick = async () => {
  const s = clone(S); delete s.view;
  const url = location.origin + location.pathname + '#s=' + btoa(unescape(encodeURIComponent(JSON.stringify(s))));
  try { await navigator.clipboard.writeText(url); toast('اللينك اتنسخ'); } catch (e) { prompt('انسخ اللينك:', url); }
};


/* ------------------------------------------------- click any element to edit it */
const CAT_AR = { paint: 'الحيطان', ceiling: 'السقف', floorMain: 'الأرضية', floorRoom: 'الأرضية', bathFloor: 'الأرضية', bathWall: 'سيراميك الحيطان', kWall: 'سيراميك الحيطان', skirtRoom: 'الوزرة', counter: 'الرخامة والباك سبلاش', kLower: 'الوحدات التحتانية', kUpper: 'الوحدات العلوية', wood: 'الخشب', uphMain: 'القماش', uphAccent: 'المخدات', bedMain: 'قماش السرير', metal: 'المعادن والمقابض', bathTop: 'رخامة الحوض', eCove: 'الإضاءة', eSpot: 'السبوت', eChand: 'النجفة' };
function elLabel(u) {
  if (CAT_AR[u.cat]) return CAT_AR[u.cat];
  const n = u.name;
  return /Vanity_Flut/.test(n) ? 'وحدة الحوض' : n === 'Mirror' ? 'المراية' : /^M_(9c8068|cfc1ad)/.test(n) ? 'الستارة' : n === 'Bath_Cabinet_CreamBeige' ? 'وحدة التخزين'
    : n === 'Basin_Ceramic' ? 'الحوض' : /tex_r100/.test(n) ? 'السجادة' : /tex_r90/.test(n) ? 'اللوحة' : /^Fabric_/.test(n) ? 'القماش' : 'العنصر ده';
}
let sel = null;
const hlGeo = new THREE.BufferGeometry();
const hl = new THREE.Mesh(hlGeo, new THREE.MeshBasicMaterial({ color: 0xd8b781, transparent: true, opacity: 0, depthWrite: false, polygonOffset: true, polygonOffsetFactor: -2, polygonOffsetUnits: -2 }));
hl.renderOrder = 5; hl.visible = false; scene.add(hl);
let hlT = 0;
function flash() {
  if (!sel) return;
  const u = sel.mesh.userData, r = u.ranges[sel.ri];
  hl.geometry = new THREE.BufferGeometry(); hl.geometry.setAttribute('position', sel.mesh.geometry.attributes.position);
  if (sel.scope === 'piece') hl.geometry.setDrawRange(r.start, r.count);
  hl.visible = true; hlT = performance.now();
}
const elId = () => { const u = sel.mesh.userData; return sel.scope === 'room' ? u.key : u.key + '|' + u.ranges[sel.ri].obj; };
let down = null, clickT = null;
canvas.addEventListener('pointerdown', (e) => { down = { x: e.clientX, y: e.clientY, t: performance.now(), b: e.button }; });
canvas.addEventListener('pointerup', (e) => {
  if (!down) return; const d = Math.hypot(e.clientX - down.x, e.clientY - down.y), dt = performance.now() - down.t, b = down.b; down = null;
  if (d > 6 || dt > 450 || b > 0) return;
  clearTimeout(clickT); const x = e.clientX, y = e.clientY; clickT = setTimeout(() => pick(x, y), 270);
});
function pick(x, y) {
  ray.setFromCamera(new THREE.Vector2((x / innerWidth) * 2 - 1, -(y / innerHeight) * 2 + 1), camera);
  const hits = ray.intersectObjects(model.children, false).filter((h) => h.object.userData.ranges && !(mode === 'orbit' && h.point.y > S.view.cut) && !h.object.material[0].transparent);
  if (!hits.length) { closeEl(); return; }
  const h = hits[0], u = h.object.userData, v = h.faceIndex * 3;
  const ri = Math.max(0, u.ranges.findIndex((r) => v >= r.start && v < r.start + r.count));
  sel = { mesh: h.object, ri, scope: ARCH.has(u.cat) || u.ranges.length === 1 ? 'room' : 'piece' };
  openEl();
}
function closeEl() { sel = null; hl.visible = false; $('#elPanel').classList.add('hide'); }
$('#elClose').onclick = closeEl;
function setSpec(fn) {
  const id = elId(), sp = { ...(S.el[id] || {}) }; fn(sp);
  for (const k in sp) if (sp[k] === undefined) delete sp[k];
  if (Object.keys(sp).length) S.el[id] = sp; else delete S.el[id];
  applyOverrides(); save(); renderEl();
}
$('#elReset').onclick = () => { if (sel) { delete S.el[elId()]; applyOverrides(); save(); renderEl(); toast('العنصر رجع للأصلي'); } };
function openEl() {
  panel.classList.add('hide'); $('#bPanel').classList.remove('on');
  if (isTouch) { plan.classList.add('hide'); $('#bPlan').classList.remove('on'); }
  $('#elPanel').classList.remove('hide'); renderEl(); flash();
}
function renderEl() {
  if (!sel) return;
  const u = sel.mesh.userData, lab = elLabel(u), room = ROOM_AR[u.room] || '';
  const sp = S.el[elId()] || {};
  $('#elTitle').textContent = `${lab}${room ? ' · ' + room : ''}`;
  $('#elSub').textContent = sel.scope === 'piece' ? 'التعديل على القطعة دي بس' : `التعديل على كل ${lab} في ${room || 'المكان ده'} مع بعض`;
  const sc = $('#elScope'); sc.innerHTML = '';
  if (u.ranges.length > 1) {
    for (const [v, t] of [['piece', 'القطعة دي بس'], ['room', `كل ${lab} في ${room || 'المكان'}`]]) {
      const b = document.createElement('button'); b.textContent = t; b.classList.toggle('on', sel.scope === v);
      b.onclick = () => { sel.scope = v; renderEl(); flash(); }; sc.appendChild(b);
    }
  }
  const body = $('#elBody'); body.innerHTML = '';
  if (!ORIG_UV(u.reg.info)) {
    const g = grp(body, 'الخامة', sp.t ? (sp.t === 'paint' ? 'لون سادة' : LIB[sp.t].ar) : 'الأصلية');
    const w = document.createElement('div'); w.className = 'sw'; g.appendChild(w);
    const ob = document.createElement('button'); ob.className = 'lib'; ob.title = 'الأصلية'; ob.classList.toggle('on', !sp.t);
    ob.style.background = 'linear-gradient(135deg,#e6dccb 50%,#7a5c46 50%)'; ob.innerHTML = '<span>الأصلية</span>';
    ob.onclick = () => setSpec((x) => { x.t = undefined; }); w.appendChild(ob);
    for (const [gid] of LIB_G) for (const id in LIB) {
      const L = LIB[id]; if (L.g !== gid) continue;
      const b = document.createElement('button'); b.className = 'lib'; b.title = L.ar; b.classList.toggle('on', sp.t === id);
      if (L.t) b.style.backgroundImage = `url(textures/sw/${L.t}.webp)`; else b.style.background = '#ece3d2';
      b.innerHTML = `<span>${L.ar}</span>`;
      b.onclick = async () => { b.style.opacity = 0.5; if (L.t) await preload([L.t]); b.style.opacity = ''; setSpec((x) => { x.t = id; x.c = undefined; x.r = undefined; }); };
      w.appendChild(b);
    }
  }
  const g2 = grp(body, 'اللون', sp.t && sp.t !== 'paint' ? 'بيتضرب في الخامة (الأبيض = لونها الطبيعي)' : '');
  const w2 = document.createElement('div'); w2.className = 'sw'; g2.appendChild(w2);
  const none = document.createElement('button'); none.className = 'c'; none.title = 'اللون الأصلي'; none.style.background = 'linear-gradient(135deg,#fff 45%,#c44 45%,#c44 55%,#fff 55%)';
  none.classList.toggle('on', !sp.c); none.onclick = () => setSpec((x) => { x.c = undefined; }); w2.appendChild(none);
  for (const c of PALETTE) {
    const b = document.createElement('button'); b.className = 'c'; b.style.background = c; b.title = c; b.classList.toggle('on', sp.c === c);
    b.onclick = () => setSpec((x) => { x.c = c; }); w2.appendChild(b);
  }
  const pk = document.createElement('label'); pk.className = 'pick'; pk.title = 'لون تاني';
  const inp = document.createElement('input'); inp.type = 'color'; inp.value = sp.c || '#d6c8b2';
  inp.oninput = () => { const id = elId(); S.el[id] = { ...(S.el[id] || {}), c: inp.value }; applyOverrides(); save(); };
  inp.onchange = () => renderEl(); pk.appendChild(inp); w2.appendChild(pk);
  const g3 = grp(body, 'اللمعة');
  const base = sel.mesh.material[0];
  slider(g3, 'مطفي ← لامع', 0, 0.95, 0.05, () => 1 - (sp.r ?? (sp.t && LIB[sp.t] && LIB[sp.t].r) ?? base.roughness),
    (v) => { const id = elId(); S.el[id] = { ...(S.el[id] || {}), r: +(1 - v).toFixed(2) }; applyOverrides(); save(); }, (v) => Math.round(v * 100) + '%');
}


/* ------------------------------------------------------------- saved versions */
const VSTORE = 'apt3d:versions';
const loadVers = () => { try { return JSON.parse(localStorage.getItem(VSTORE) || '[]'); } catch (e) { return []; } };
function saveVers(v) { try { localStorage.setItem(VSTORE, JSON.stringify(v)); return true; } catch (e) { toast('مساحة المتصفح خلصت · نزّل نسخ قديمة وامسحها'); return false; } }
const snapState = () => { const s = clone(S); delete s.view; return s; };
function capture(w = 960) {
  const v = hl.visible; hl.visible = false;
  if (composer) composer.render(); else renderer.render(scene, camera);
  const src = renderer.domElement, c = document.createElement('canvas');
  c.width = w; c.height = Math.round((w * src.height) / src.width);
  c.getContext('2d').drawImage(src, 0, 0, c.width, c.height); hl.visible = v;
  return c.toDataURL('image/jpeg', 0.8);
}
const texFor = (n) => [FLOORS[n.floorMain], FLOORS[n.floorRoom], BATH[n.bath], STONE[n.counter], KLOWER[n.kLower], WOOD[n.wood], FAB[n.uphTex]].filter(Boolean).flatMap(texNames)
  .concat(Object.values(n.el || {}).map((v) => LIB[v.t] && LIB[v.t].t));
async function applyState(st) {
  const n = merge(clone(DEF), clone(st)); n.view = S.view;
  await preload(texFor(n));
  Object.keys(S).forEach((k) => delete S[k]); Object.assign(S, n);
  closeEl(); applyMaterials(); applyLight(); buildMatUI(); buildLightUI();
}
const fmtDate = (t) => new Date(t).toLocaleString('ar-EG', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
function addVersion(name, state, thumb, date = Date.now()) {
  const v = loadVers(); v.unshift({ id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6), name, date, state, thumb });
  if (saveVers(v)) { buildVerUI(); return true; } return false;
}
function download(ver) {
  const blob = new Blob([JSON.stringify({ app: 'apt3d', v: 1, name: ver.name, date: ver.date, state: ver.state, thumb: ver.thumb })], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = 'Home3D_' + ver.name.replace(/[^\p{L}\p{N}_-]+/gu, '_').slice(0, 40) + '.json';
  document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
$('#verFile').onchange = async (e) => {
  const f = e.target.files[0]; e.target.value = ''; if (!f) return;
  try {
    const d = JSON.parse(await f.text()); if (d.app !== 'apt3d' || !d.state) throw 0;
    addVersion(d.name || f.name.replace(/\.json$/, ''), d.state, d.thumb || '', d.date || Date.now());
    toast('النسخة اتضافت للّيستة');
  } catch (err) { toast('الملف ده مش نسخة من الموقع'); }
};
// human-readable differences between two states
function diffStates(a, b, na, nb) {
  const nm = (tbl, k) => (tbl[k] ? tbl[k].ar : k), col = (k) => (k === 'orig' ? 'الأصلي' : k);
  const rows = [
    ['دهان الحوائط', a.paint, b.paint, (x) => (PAINTS.find((p) => p[0] === x) || [0, x])[1]],
    ['أرضية الريسبشن والليفينج والمطبخ', a.floorMain, b.floorMain, (x) => nm(FLOORS, x)],
    ['أرضية النوم والأطفال', a.floorRoom, b.floorRoom, (x) => nm(FLOORS, x)],
    ['خشب الأثاث', a.wood, b.wood, (x) => nm(WOOD, x)],
    ['نوع القماش', a.uphTex, b.uphTex, (x) => nm(FAB, x)],
    ['لون القماش', a.uph, b.uph, col], ['لون المخدات', a.accent, b.accent, col], ['قماش السرير', a.bed, b.bed, col],
    ['رخامة المطبخ', a.counter, b.counter, (x) => nm(STONE, x)], ['وحدات المطبخ التحتانية', a.kLower, b.kLower, (x) => nm(KLOWER, x)],
    ['وحدات المطبخ العلوية', a.kUpper, b.kUpper, col], ['سيراميك الحمامات', a.bath, b.bath, (x) => nm(BATH, x)],
    ['المعادن', a.metal, b.metal, (x) => nm(METAL, x)],
    ['الإضاءة', a.light && a.light.preset, b.light && b.light.preset, (x) => nm(PRESETS, x)],
  ];
  const out = rows.filter((r) => r[1] !== r[2]).map((r) => `<li><b>${r[0]}:</b> «${na}» ${r[3](r[1])} · «${nb}» ${r[3](r[2])}</li>`);
  const ea = a.el || {}, eb = b.el || {}, keys = new Set([...Object.keys(ea), ...Object.keys(eb)]);
  let ne = 0; keys.forEach((k) => { if (JSON.stringify(ea[k]) !== JSON.stringify(eb[k])) ne++; });
  if (ne) out.push(`<li><b>عناصر متعدّلة لوحدها:</b> ${ne} عنصر مختلف بين النسختين</li>`);
  return out.length ? out.join('') : '<li>النسختين متطابقين في التشطيب.</li>';
}
async function compare(A, B) {   // A, B: {name, state}
  toast('بيجهّز المقارنة…');
  const cur = snapState();
  await applyState(A.state); await new Promise((r) => setTimeout(r, 120)); const ia = capture(1100);
  await applyState(B.state); await new Promise((r) => setTimeout(r, 120)); const ib = capture(1100);
  await applyState(cur);
  $('#cmpA').src = ia; $('#cmpB').src = ib; $('#cmpAn').textContent = A.name; $('#cmpBn').textContent = B.name;
  $('#cmpDiff').innerHTML = diffStates(merge(clone(DEF), clone(A.state)), merge(clone(DEF), clone(B.state)), A.name, B.name);
  $('#cmp').hidden = false;
}
$('#cmpClose').onclick = () => { $('#cmp').hidden = true; };
$('#cmp').onclick = (e) => { if (e.target.id === 'cmp') $('#cmp').hidden = true; };
const picked = new Set();
function buildVerUI() {
  const t = $('#tab-ver'); t.innerHTML = '';
  const g = grp(t, 'احفظ التشطيب الحالي كنسخة');
  const f = document.createElement('div'); f.className = 'ver-new';
  f.innerHTML = '<input id="verName" maxlength="40" placeholder="اسم النسخة · مثلاً: مطبخ أسود"><button id="verSave">احفظ نسخة</button>';
  g.appendChild(f);
  const tools = document.createElement('div'); tools.className = 'ver-tools';
  tools.innerHTML = '<button id="verCmp">قارن المختارين</button><button id="verImport">افتح ملف نسخة</button>';
  g.appendChild(tools);
  const n = document.createElement('p'); n.className = 'note';
  n.textContent = 'علّم على نسختين وقارن بينهم، أو علّم على واحدة علشان تقارنها بالتشطيب الحالي. النسخ بتتحفظ على الجهاز ده، ونزّلها كملف علشان تفتحها من أي جهاز.';
  g.appendChild(n);
  f.querySelector('#verSave').onclick = () => {
    const inp = f.querySelector('#verName'); const name = inp.value.trim() || 'نسخة ' + fmtDate(Date.now());
    if (addVersion(name, snapState(), capture(320))) toast('النسخة اتحفظت');
  };
  f.querySelector('#verName').onkeydown = (e) => { if (e.key === 'Enter') f.querySelector('#verSave').click(); };
  tools.querySelector('#verImport').onclick = () => $('#verFile').click();
  const vers = loadVers();
  [...picked].forEach((id) => { if (!vers.find((v) => v.id === id)) picked.delete(id); });
  const cb = tools.querySelector('#verCmp'); cb.disabled = picked.size < 1 || picked.size > 2;
  cb.onclick = () => {
    const sel2 = vers.filter((v) => picked.has(v.id));
    if (sel2.length === 2) compare(sel2[1], sel2[0]); else if (sel2.length === 1) compare(sel2[0], { name: 'التشطيب الحالي', state: snapState() });
  };
  const g2 = grp(t, 'النسخ المحفوظة', vers.length ? vers.length + ' نسخة' : '');
  if (!vers.length) { const p = document.createElement('p'); p.className = 'note'; p.textContent = 'لسه مفيش نسخ محفوظة.'; g2.appendChild(p); }
  for (const v of vers) {
    const row = document.createElement('div'); row.className = 'ver';
    row.innerHTML = `<input type="checkbox" title="اختار للمقارنة"><img alt=""><div class="vi"><b></b><small>${fmtDate(v.date)}</small><div class="va"><button class="go">افتح</button><button data-a="dl">نزّل ملف</button><button data-a="rn">غيّر الاسم</button><button data-a="rm">امسح</button></div></div>`;
    row.querySelector('b').textContent = v.name; row.querySelector('img').src = v.thumb || '';
    const ck = row.querySelector('input'); ck.checked = picked.has(v.id);
    ck.onchange = () => { if (ck.checked) picked.add(v.id); else picked.delete(v.id); cb.disabled = picked.size < 1 || picked.size > 2; cb.textContent = picked.size === 1 ? 'قارن بالحالي' : 'قارن المختارين'; };
    const open = async () => { await applyState(v.state); toast('فتحنا نسخة: ' + v.name); };
    row.querySelector('.go').onclick = open; row.querySelector('img').onclick = open;
    row.querySelector('[data-a=dl]').onclick = () => download(v);
    row.querySelector('[data-a=rn]').onclick = () => { const nn = prompt('الاسم الجديد:', v.name); if (nn && nn.trim()) { const all = loadVers(); const x = all.find((q) => q.id === v.id); if (x) { x.name = nn.trim().slice(0, 40); saveVers(all); buildVerUI(); } } };
    row.querySelector('[data-a=rm]').onclick = () => { if (confirm('تمسح نسخة "' + v.name + '"؟')) { saveVers(loadVers().filter((q) => q.id !== v.id)); picked.delete(v.id); buildVerUI(); } };
    g2.appendChild(row);
  }
  cb.textContent = picked.size === 1 ? 'قارن بالحالي' : 'قارن المختارين';
}

/* -------------------------------------------------------------------- loop */
applyMaterials(); applyLight(); buildMatUI(); buildLightUI(); buildViewUI(); buildVerUI();
camera.position.set(14, 22, 20); camera.lookAt(0, 0, 0);
renderer.clippingPlanes = [clipPlane];
setMode('orbit');
ready = true;
$('#loader').classList.add('hide');
addEventListener('resize', () => {
  camera.aspect = innerWidth / innerHeight; camera.updateProjectionMatrix(); renderer.setSize(innerWidth, innerHeight);
  if (composer) { composer.setSize(innerWidth, innerHeight); bloom.setSize(innerWidth, innerHeight); }
});
const clock = new THREE.Clock();
const fwd = new THREE.Vector3(), right = new THREE.Vector3();
let frame = 0;
renderer.setAnimationLoop(() => {
  const dt = Math.min(clock.getDelta(), 0.05);
  if (fly) {
    const k = Math.min(1, (performance.now() - fly.t0) / fly.ms), e = k < 0.5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
    fly.update(e); if (k >= 1) { fly.done(); fly = null; }
  } else if (mode === 'walk') {
    const kk = walk.keys, run = kk.ShiftLeft || kk.ShiftRight ? 2.2 : 1;
    let f = (kk.KeyW || kk.ArrowUp ? 1 : 0) - (kk.KeyS || kk.ArrowDown ? 1 : 0) - walk.joy.y;
    let s = (kk.KeyD ? 1 : 0) - (kk.KeyA ? 1 : 0) + walk.joy.x;
    if (kk.ArrowLeft) walk.yaw += 1.6 * dt; if (kk.ArrowRight) walk.yaw -= 1.6 * dt;
    if (f || s) {
      fwd.set(-Math.sin(walk.yaw), 0, -Math.cos(walk.yaw)); right.set(Math.cos(walk.yaw), 0, -Math.sin(walk.yaw));
      const v = 1.5 * run * dt; walk.pos.addScaledVector(fwd, f * v).addScaledVector(right, s * v); collide(walk.pos);
    }
    camera.position.copy(walk.pos);
    camera.quaternion.setFromEuler(new THREE.Euler(walk.pitch, walk.yaw, 0, 'YXZ'));
  } else orbit.update();
  if (hl.visible) { const k = (performance.now() - hlT) / 1400; hl.material.opacity = k >= 1 ? 0 : 0.45 * Math.sin(k * Math.PI); if (k >= 1) hl.visible = false; }
  if ((frame++ & 3) === 0) updatePlan();
  if (composer) composer.render(); else renderer.render(scene, camera);
});
window.__app = { pick, openEl, get sel() { return sel; }, THREE, scene, camera, renderer, S, setMode, applyLight, applyMaterials, REG, model, DATA, colliders, collide, walk };

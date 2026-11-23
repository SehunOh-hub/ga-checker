// GA 이벤트 점검 API (Vercel 서버 기능)
// 사용법: /api/check?url=https://www.example.com
// 입력한 URL의 HTML과 GTM 설정 파일을 가져와
// GA4 설치 상태와 이벤트·매개변수 이름을 찾아냅니다.

const dns = require('dns').promises;
const net = require('net');

const MAX_BYTES = 3 * 1024 * 1024; // 최대 3MB까지만 읽기
const TIMEOUT_MS = 10000;          // 요청당 10초 제한
const MAX_REDIRECTS = 5;
const MAX_GTM = 3;                 // GTM 컨테이너는 최대 3개까지 분석

// ---------- 공통 ----------

function userError(message, status = 400) {
  const err = new Error(message);
  err.userMessage = message;
  err.status = status;
  return err;
}

function decodeEntities(s) {
  return String(s || '')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)));
}

// ---------- 안전장치: 내부망 주소 차단 ----------

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const p = ip.split('.').map(Number);
    if (p[0] === 0 || p[0] === 10 || p[0] === 127) return true;
    if (p[0] === 169 && p[1] === 254) return true;
    if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
    if (p[0] === 192 && p[1] === 168) return true;
    if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
    if (p[0] >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    if (v === '::' || v === '::1') return true;
    if (/^f[cd]/.test(v)) return true;          // fc00::/7
    if (/^fe[89ab]/.test(v)) return true;       // fe80::/10
    const mapped = v.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIp(mapped[1]);
    return false;
  }
  return true;
}

async function assertPublicUrl(u) {
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw userError('http 또는 https 주소만 점검할 수 있어요.');
  }
  if (u.port && u.port !== '80' && u.port !== '443') {
    throw userError('기본 포트(80, 443)가 아닌 주소는 점검할 수 없어요.');
  }
  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || /\.(localhost|local|internal|lan)$/.test(host)) {
    throw userError('내부망 주소는 점검할 수 없어요.');
  }
  let addrs;
  if (net.isIP(host)) {
    addrs = [{ address: host }];
  } else {
    try {
      addrs = await dns.lookup(host, { all: true });
    } catch (e) {
      throw userError('주소를 찾을 수 없어요. URL을 다시 확인해 주세요.');
    }
  }
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
    throw userError('내부망이나 사설 주소는 점검할 수 없어요.');
  }
}

// ---------- 페이지 가져오기 ----------

async function readCapped(res) {
  if (!res.body) return Buffer.alloc(0);
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    const buf = Buffer.from(value);
    if (total + buf.length > MAX_BYTES) {
      chunks.push(buf.subarray(0, MAX_BYTES - total));
      try { await reader.cancel(); } catch (e) {}
      break;
    }
    chunks.push(buf);
    total += buf.length;
  }
  return Buffer.concat(chunks);
}

function detectCharset(contentType, buf) {
  const m = /charset=["']?([\w-]+)/i.exec(contentType || '');
  if (m) return m[1].toLowerCase();
  const head = buf.subarray(0, 4096).toString('latin1');
  const m2 = /<meta[^>]+charset=["']?([\w-]+)/i.exec(head);
  if (m2) return m2[1].toLowerCase();
  return 'utf-8';
}

function decodeBody(buf, charset) {
  try {
    return new TextDecoder(charset).decode(buf);
  } catch (e) {
    return buf.toString('utf8');
  }
}

async function fetchPage(startUrl) {
  let current = new URL(startUrl);
  const redirects = [];

  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    await assertPublicUrl(current);

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    let res;
    try {
      res = await fetch(current.toString(), {
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Mozilla/5.0 (compatible; GA-Checker/1.0)',
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
          'Accept-Language': 'ko,en;q=0.8',
        },
      });
    } catch (e) {
      clearTimeout(timer);
      if (e.name === 'AbortError') throw userError('사이트 응답이 너무 늦어요(10초 초과).', 504);
      throw userError('사이트에 접속하지 못했어요. 주소가 맞는지 확인해 주세요.', 502);
    }

    const location = res.headers.get('location');
    if (res.status >= 300 && res.status < 400 && location) {
      clearTimeout(timer);
      try { if (res.body) await res.body.cancel(); } catch (e) {}
      redirects.push({ from: current.toString(), status: res.status });
      current = new URL(location, current);
      continue;
    }

    try {
      const contentType = res.headers.get('content-type') || '';
      const buf = await readCapped(res);
      const html = decodeBody(buf, detectCharset(contentType, buf));
      return { finalUrl: current.toString(), status: res.status, contentType, html, redirects };
    } catch (e) {
      if (e.name === 'AbortError') throw userError('사이트 응답이 너무 늦어요(10초 초과).', 504);
      throw userError('페이지 내용을 읽지 못했어요.', 502);
    } finally {
      clearTimeout(timer);
    }
  }
  throw userError('페이지 이동(리디렉션)이 너무 많아요.');
}

// ---------- 코드 해석 도우미 ----------

// text[openIdx]의 { 또는 [ 와 짝이 맞는 닫는 괄호 위치를 찾습니다.
function findMatching(text, openIdx, maxLen) {
  const limit = Math.min(text.length, openIdx + (maxLen || text.length));
  let depth = 0;
  let quote = null;
  for (let i = openIdx; i < limit; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
    if (ch === '{' || ch === '[') depth++;
    else if (ch === '}' || ch === ']') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

// 객체 리터럴 { ... } 의 가장 바깥 키 목록을 돌려줍니다.
function topLevelKeys(objText) {
  const keys = [];
  const keyRe = /\s*(?:"([^"\\]+)"|'([^'\\]+)'|([A-Za-z_$][\w$]*))\s*:/y;
  let depth = 0;
  let quote = null;
  for (let i = 0; i < objText.length; i++) {
    const ch = objText[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '{' || ch === '[' || ch === '(') depth++;
    else if (ch === '}' || ch === ']' || ch === ')') depth--;

    if ((ch === '{' && depth === 1) || (ch === ',' && depth === 1)) {
      keyRe.lastIndex = i + 1;
      const m = keyRe.exec(objText);
      if (m) {
        keys.push({ key: m[1] || m[2] || m[3], valueStart: keyRe.lastIndex });
        i = keyRe.lastIndex - 1;
      }
    }
  }
  return keys;
}

// idx 위치(공백 건너뜀)의 값을 읽습니다: 문자열 / 객체 / 그 외(변수 등)
function readValue(text, idx) {
  let i = idx;
  while (i < text.length && /\s/.test(text[i])) i++;
  const ch = text[i];
  if (ch === '"' || ch === "'") {
    let out = '';
    for (let j = i + 1; j < text.length; j++) {
      if (text[j] === '\\') { out += text[j + 1] || ''; j++; continue; }
      if (text[j] === ch) return { type: 'string', value: out, end: j + 1 };
      out += text[j];
    }
    return { type: 'other', end: i };
  }
  if (ch === '{') {
    const end = findMatching(text, i, 50000);
    if (end === -1) return { type: 'other', end: i };
    return { type: 'object', text: text.slice(i, end + 1), end: end + 1 };
  }
  const m = /^[A-Za-z_$][\w$.]*/.exec(text.slice(i, i + 200));
  return { type: 'other', name: m ? m[0] : '', end: i + (m ? m[0].length : 0) };
}

// ---------- 이벤트 모음 ----------

function createEventStore() {
  const map = new Map();
  return {
    add(name, params, source, variable) {
      if (!name) return;
      if (!map.has(name)) map.set(name, { name, params: [], sources: [], variable: !!variable });
      const ev = map.get(name);
      (params || []).forEach((p) => { if (p && !ev.params.includes(p)) ev.params.push(p); });
      const key = source.type + '|' + (source.id || '') + '|' + (source.via || '');
      if (!ev.sources.some((s) => s.type + '|' + (s.id || '') + '|' + (s.via || '') === key)) {
        ev.sources.push(source);
      }
    },
    list() { return [...map.values()]; },
  };
}

const IGNORE_DL_KEYS = new Set(['event', 'eventCallback', 'eventTimeout', 'ecommerce']);

// 1) 페이지 코드(인라인 스크립트)에서 이벤트 찾기
function extractPageEvents(scriptText, store) {
  // gtag('event', '이벤트명', { 매개변수 })
  const gtagRe = /gtag\(\s*(['"])event\1\s*,/g;
  let m;
  while ((m = gtagRe.exec(scriptText))) {
    const nameVal = readValue(scriptText, gtagRe.lastIndex);
    let name;
    let variable = false;
    if (nameVal.type === 'string') name = nameVal.value;
    else if (nameVal.name) { name = '{{' + nameVal.name + '}}'; variable = true; }
    else continue;

    let params = [];
    let k = nameVal.end;
    while (k < scriptText.length && /\s/.test(scriptText[k])) k++;
    if (scriptText[k] === ',') {
      const obj = readValue(scriptText, k + 1);
      if (obj.type === 'object') params = topLevelKeys(obj.text).map((x) => x.key);
    }
    store.add(name, params, { type: 'page', via: 'gtag' }, variable);
  }

  // dataLayer.push({ event: '이벤트명', ... })
  const dlRe = /dataLayer\s*\.push\(\s*\{/g;
  while ((m = dlRe.exec(scriptText))) {
    const openIdx = dlRe.lastIndex - 1;
    const end = findMatching(scriptText, openIdx, 50000);
    if (end === -1) continue;
    const objText = scriptText.slice(openIdx, end + 1);
    const keys = topLevelKeys(objText);
    const evKey = keys.find((x) => x.key === 'event');
    if (!evKey) continue;
    const nameVal = readValue(objText, evKey.valueStart);
    if (nameVal.type !== 'string') continue;
    const name = nameVal.value;
    if (!name || /^gtm\./.test(name)) continue;

    const params = [];
    keys.forEach((x) => {
      if (x.key === 'ecommerce') {
        const eco = readValue(objText, x.valueStart);
        if (eco.type === 'object') topLevelKeys(eco.text).forEach((y) => params.push('ecommerce.' + y.key));
      } else if (!IGNORE_DL_KEYS.has(x.key) && !/^gtm\./.test(x.key)) {
        params.push(x.key);
      }
    });
    store.add(name, params, { type: 'page', via: 'dataLayer' }, false);
  }
}

// 2) GTM 설정 파일에서 GA4 이벤트 태그 찾기
function macroName(macros, index) {
  const mac = macros[index];
  if (!mac) return { name: '{{변수}}', variable: true };
  switch (mac.function) {
    case '__c':
      return { name: String(mac.vtp_value), variable: false };
    case '__e':
      return { name: '{{Event}}', variable: true };
    case '__v':
      return { name: '{{DLV - ' + (mac.vtp_name || '변수') + '}}', variable: true };
    case '__jsm':
      return { name: '{{맞춤 JavaScript 변수}}', variable: true };
    case '__smm':
    case '__remm':
      return { name: '{{조회 테이블 변수}}', variable: true };
    default:
      return { name: '{{변수}}', variable: true };
  }
}

function resolveGtmValue(v, macros) {
  if (typeof v === 'string') return { name: v, variable: false };
  if (typeof v === 'number' || typeof v === 'boolean') return { name: String(v), variable: false };
  if (Array.isArray(v)) {
    if (v[0] === 'macro') return macroName(macros, v[1]);
    if (v[0] === 'escape') return resolveGtmValue(v[1], macros);
    if (v[0] === 'template') {
      let name = '';
      let variable = false;
      v.slice(1).forEach((part) => {
        const r = resolveGtmValue(part, macros);
        name += r.name;
        if (r.variable) variable = true;
      });
      return { name, variable };
    }
  }
  return { name: '{{변수}}', variable: true };
}

function collectGtmParams(node, macros, out, visited) {
  if (Array.isArray(node)) {
    if (node[0] === 'map') {
      for (let i = 1; i < node.length; i += 2) {
        if (node[i] === 'parameter' && typeof node[i + 1] === 'string') out.add(node[i + 1]);
        collectGtmParams(node[i + 1], macros, out, visited);
      }
      return;
    }
    if (node[0] === 'macro' && typeof node[1] === 'number') {
      const mac = macros[node[1]];
      // 'Google 태그: 이벤트 설정' 변수에 들어 있는 매개변수도 포함
      if (mac && mac.function === '__gtes' && !visited.has(node[1])) {
        visited.add(node[1]);
        collectGtmParams(mac, macros, out, visited);
      }
      return;
    }
    node.forEach((x) => collectGtmParams(x, macros, out, visited));
    return;
  }
  if (node && typeof node === 'object') {
    Object.keys(node).forEach((k) => collectGtmParams(node[k], macros, out, visited));
  }
}

function parseGtmResource(js) {
  const idx = js.indexOf('"resource"');
  if (idx === -1) return null;
  const braceIdx = js.indexOf('{', idx);
  if (braceIdx === -1) return null;
  const end = findMatching(js, braceIdx);
  if (end === -1) return null;
  const text = js.slice(braceIdx, end + 1).replace(/\\x([0-9a-fA-F]{2})/g, '\\u00$1');
  try {
    return { resource: JSON.parse(text) };
  } catch (e) {
    return { raw: text };
  }
}

function extractGtmEvents(js, gtmId, store) {
  const parsed = parseGtmResource(js);
  if (!parsed) return { ok: false, tagCount: 0, ga4Ids: [] };
  const source = { type: 'gtm', id: gtmId };
  let tagCount = 0;

  // GTM 설정 안에 들어 있는 GA4 측정 ID
  const resourceText = parsed.raw || JSON.stringify(parsed.resource);
  const ga4Ids = [...new Set(resourceText.match(/\bG-[A-Z0-9]{8,12}\b/g) || [])];

  if (parsed.resource) {
    const macros = parsed.resource.macros || [];
    const tags = parsed.resource.tags || [];
    tags.forEach((tag) => {
      // GA4 이벤트 태그(__gaawe)만 봅니다. 다른 업체 템플릿 태그는 제외해요.
      if (!tag || tag.function !== '__gaawe') return;
      tagCount++;
      const nm = resolveGtmValue(tag.vtp_eventName, macros);
      const params = new Set();
      collectGtmParams(tag, macros, params, new Set());
      store.add(nm.name, [...params], source, nm.variable);
    });
    return { ok: true, tagCount, ga4Ids };
  }

  // 해석에 실패하면 글자 패턴으로 최대한 찾기
  const chunks = parsed.raw.split('{"function":"__gaawe"').slice(1);
  chunks.forEach((chunk) => {
    const body = chunk.split('{"function":"')[0];
    tagCount++;
    const nm = /"vtp_eventName":"((?:[^"\\]|\\.)*)"/.exec(body);
    const name = nm ? nm[1] : '{{변수}}';
    const params = [];
    const pRe = /"parameter","((?:[^"\\]|\\.)*)"/g;
    let p;
    while ((p = pRe.exec(body))) params.push(p[1]);
    store.add(name, params, source, !nm);
  });
  return { ok: true, tagCount, ga4Ids };
}

async function analyzeGtmContainers(gtmIds, store) {
  const ids = gtmIds.slice(0, MAX_GTM);
  return Promise.all(ids.map(async (id) => {
    try {
      const page = await fetchPage('https://www.googletagmanager.com/gtm.js?id=' + encodeURIComponent(id));
      if (page.status !== 200) return { id, ok: false, tagCount: 0, ga4Ids: [] };
      const r = extractGtmEvents(page.html, id, store);
      return { id, ok: r.ok, tagCount: r.tagCount, ga4Ids: r.ga4Ids || [] };
    } catch (e) {
      return { id, ok: false, tagCount: 0, ga4Ids: [] };
    }
  }));
}

// ---------- HTML 분석 ----------

function analyzeHtml(html, store) {
  const headEnd = html.search(/<\/head\s*>/i);

  const scripts = [];
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let m;
  while ((m = scriptRe.exec(html))) {
    const attrs = m[1] || '';
    const srcM = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
    const src = srcM ? decodeEntities(srcM[1] || srcM[2] || srcM[3] || '') : '';
    scripts.push({ src, content: m[2] || '', inHead: headEnd !== -1 && m.index < headEnd });
  }

  const ids = { ga4: new Set(), googleTag: new Set(), gtm: new Set(), ads: new Set() };
  const gtagLoads = [];
  const gtmLoads = [];
  const configCounts = {};
  let consent = false;

  const classify = (rawId) => {
    const id = String(rawId || '').toUpperCase();
    if (/^G-[A-Z0-9]{4,}$/.test(id)) ids.ga4.add(id);
    else if (/^GT-[A-Z0-9]{4,}$/.test(id)) ids.googleTag.add(id);
    else if (/^GTM-[A-Z0-9]{4,}$/.test(id)) ids.gtm.add(id);
    else if (/^AW-\d{5,}$/.test(id)) ids.ads.add(id);
    return id;
  };
  const idFromSrc = (src) => ((/[?&]id=([A-Za-z0-9-]+)/.exec(src) || [])[1] || '').toUpperCase();

  for (const s of scripts) {
    const { src, content: c, inHead } = s;

    if (/googletagmanager\.com\/gtag\/js/i.test(src)) gtagLoads.push({ id: classify(idFromSrc(src)), inHead });
    if (/googletagmanager\.com\/gtm\.js/i.test(src)) gtmLoads.push({ id: classify(idFromSrc(src)), inHead });

    if (!c) continue;

    if (/googletagmanager\.com\/gtm\.js/i.test(c)) {
      const found = c.match(/GTM-[A-Z0-9]{4,12}/gi) || [];
      found.forEach(classify);
      gtmLoads.push({ id: found[0] ? found[0].toUpperCase() : '', inHead });
    }

    const cfgRe = /gtag\(\s*['"]config['"]\s*,\s*['"]([A-Za-z]{1,3}-[A-Za-z0-9-]+)['"]/g;
    let cm;
    while ((cm = cfgRe.exec(c))) {
      const id = classify(cm[1]);
      configCounts[id] = (configCounts[id] || 0) + 1;
    }

    if (/['"]consent['"]\s*,\s*['"]default['"]/i.test(c)) consent = true;

    if (/googletagmanager|gtag\(|dataLayer/i.test(c)) {
      (c.match(/\bG-[A-Z0-9]{6,12}\b/g) || []).forEach(classify);
    }

    if (/gtag\(|dataLayer/.test(c)) extractPageEvents(c, store);
  }

  const nsRe = /googletagmanager\.com\/ns\.html\?id=(GTM-[A-Z0-9]+)/gi;
  while ((m = nsRe.exec(html))) classify(m[1]);

  // Next.js 같은 사이트는 GTM ID가 페이지 데이터 안에만 들어 있어요 (예: "gtmId":"GTM-XXXX")
  (html.match(/\bGTM-[A-Z0-9]{4,12}\b/g) || []).forEach(classify);

  const toolPatterns = [
    ['네이버 애널리틱스', /wcs\.naver\.net\/wcslog\.js|wcs_add\s*\[/i],
    ['카카오 픽셀', /t1\.daumcdn\.net\/kas\/static\/kp\.js|kakaoPixel\(/i],
    ['메타(페이스북) 픽셀', /connect\.facebook\.net\/[^"']*fbevents\.js|fbq\(\s*['"]init/i],
    ['Microsoft Clarity', /clarity\.ms\/tag/i],
    ['Hotjar', /static\.hotjar\.com/i],
  ];
  const others = toolPatterns.filter(([, re]) => re.test(html)).map(([name]) => name);
  if (ids.ads.size) others.push('Google Ads 전환 태그');

  const bodyText = html
    .replace(/<script[\s\S]*?<\/script\s*>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style\s*>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();

  return {
    headFound: headEnd !== -1,
    scriptCount: scripts.length,
    textLength: bodyText.length,
    ids: { ga4: [...ids.ga4], googleTag: [...ids.googleTag], gtm: [...ids.gtm], ads: [...ids.ads] },
    gtagLoads,
    gtmLoads,
    configCounts,
    consent,
    others,
  };
}

// ---------- 점검 결과 만들기 ----------

function countBy(list) {
  const out = {};
  list.forEach((x) => { const k = x.id || '(ID 없음)'; out[k] = (out[k] || 0) + 1; });
  return out;
}

function buildChecks(a, page, events, gtmResults) {
  const checks = [];
  const add = (status, title, detail) => checks.push({ status, title, detail });
  events = events || [];
  gtmResults = gtmResults || [];

  // 페이지 접속
  if (page.status >= 200 && page.status < 300) {
    add('pass', '페이지 접속', `정상적으로 응답했어요 (${page.status}).`);
  } else {
    add('fail', '페이지 접속', `사이트가 ${page.status} 코드로 응답했어요. 자동 접속(봇)을 막은 사이트일 수 있어서 결과가 정확하지 않을 수 있어요.`);
  }

  // HTTPS
  if (page.finalUrl.startsWith('https://')) add('pass', '보안 연결(HTTPS)', 'HTTPS로 연결되어 있어요.');
  else add('warn', '보안 연결(HTTPS)', 'HTTPS가 아니에요. 보안과 데이터 정확도를 위해 HTTPS 사용을 권장해요.');

  const gtmGa4 = [...new Set(gtmResults.flatMap((r) => r.ga4Ids || []))].filter((id) => !a.ids.ga4.includes(id));
  const hasGa4 = a.ids.ga4.length > 0;
  const hasGtm = a.ids.gtm.length > 0 || a.gtmLoads.length > 0;
  const hasGT = a.ids.googleTag.length > 0;
  const anyTag = hasGa4 || hasGtm || hasGT || a.gtagLoads.length > 0;

  // GA4 설치
  if (hasGa4) {
    const extra = gtmGa4.length ? ` (GTM 설정 안에서도 ${gtmGa4.join(', ')}를 찾았어요)` : '';
    add('pass', 'GA4 설치', `GA4 측정 ID를 찾았어요: ${a.ids.ga4.join(', ')}${extra}`);
  } else if (gtmGa4.length) {
    add('pass', 'GA4 설치', `GTM 설정 안에서 GA4 측정 ID를 찾았어요: ${gtmGa4.join(', ')}`);
  } else if (hasGT) {
    add('warn', 'GA4 설치', `GA4 측정 ID(G-)는 없지만 Google 태그(${a.ids.googleTag.join(', ')})가 있어요. GA4가 이 태그에 연결되어 있을 수 있어요.`);
  } else if (hasGtm) {
    add('warn', 'GA4 설치', '페이지 코드에서 GA4 ID는 보이지 않지만 GTM이 설치되어 있어요. GA4가 GTM 안에서 설정되어 있을 수 있어요.');
  } else {
    add('fail', 'GA4 설치', 'GA4 설치 흔적을 찾지 못했어요.');
  }

  // GTM 설정 분석
  gtmResults.forEach((r) => {
    if (r.ok) {
      add('pass', `GTM 설정 분석 (${r.id})`, r.tagCount
        ? `GA4 이벤트 태그 ${r.tagCount}개를 확인했어요.`
        : 'GTM 설정은 읽었지만 GA4 이벤트 태그는 없었어요.');
    } else {
      add('info', `GTM 설정 분석 (${r.id})`, 'GTM 설정 파일을 불러오지 못했어요. GTM에 설정된 이벤트는 표에 빠져 있을 수 있어요.');
    }
  });

  // 중복 설치
  if (anyTag) {
    const problems = [];
    Object.entries(countBy(a.gtagLoads)).forEach(([id, n]) => { if (n > 1) problems.push(`gtag.js(${id})가 ${n}번 로드돼요`); });
    Object.entries(countBy(a.gtmLoads)).forEach(([id, n]) => { if (n > 1) problems.push(`GTM(${id})이 ${n}번 로드돼요`); });
    Object.entries(a.configCounts).forEach(([id, n]) => { if (n > 1) problems.push(`${id} 설정(config)이 ${n}번 있어요`); });

    // 같은 이벤트를 페이지 코드(gtag)와 GTM이 모두 GA4로 보내는 경우
    const dupEvents = events
      .filter((ev) => ev.sources.some((s) => s.type === 'page' && s.via === 'gtag') && ev.sources.some((s) => s.type === 'gtm'))
      .map((ev) => ev.name);

    if (problems.length) {
      add('warn', '중복 설치', `${problems.join(' / ')}. 페이지뷰가 두 번 집계될 수 있어요.`);
    } else if (dupEvents.length) {
      add('warn', '중복 설치', `${dupEvents.join(', ')} 이벤트가 페이지 코드와 GTM에서 모두 전송될 수 있어요. 두 번 집계되는지 확인해 보세요.`);
    } else if (hasGtm && a.gtagLoads.some((l) => /^G-/.test(l.id))) {
      add('info', '중복 설치', 'GTM과 직접 설치한 GA4 코드가 함께 있어요. GTM 안에도 같은 GA4가 설정되어 있다면 중복 집계될 수 있으니 확인해 보세요.');
    } else {
      add('pass', '중복 설치', '같은 태그가 여러 번 설치된 흔적은 없어요.');
    }
  }

  // 설치 위치
  const loaders = [...a.gtagLoads, ...a.gtmLoads];
  if (loaders.length) {
    if (!a.headFound) {
      add('info', '설치 위치', '<head> 영역을 찾을 수 없어 설치 위치를 판단하지 못했어요.');
    } else if (loaders.every((l) => l.inHead)) {
      add('pass', '설치 위치', '태그가 <head> 안에 있어요. 권장 위치예요.');
    } else {
      add('warn', '설치 위치', '일부 태그가 <head> 밖(본문)에 있어요. 페이지를 빨리 떠난 방문자가 누락될 수 있어서 <head> 안쪽 위에 두는 것을 권장해요.');
    }
  }

  // 동의 모드
  if (anyTag) {
    if (a.consent) {
      add('pass', '동의 모드(Consent Mode)', '동의 모드 기본 설정을 찾았어요.');
    } else {
      add('info', '동의 모드(Consent Mode)', '페이지 코드에서 동의 모드 설정은 보이지 않아요. GTM이나 쿠키 동의 도구로 설정했을 수도 있어요.');
    }
  }

  // 자바스크립트로 그리는 사이트
  if (a.textLength < 200 && a.scriptCount > 0) {
    add('info', '화면 구성 방식', '페이지 대부분을 자바스크립트로 그리는 사이트로 보여요. 이런 사이트는 이벤트 코드가 별도 파일에 있어서 일부를 놓칠 수 있어요.');
  }

  return checks;
}

function extractTitle(html) {
  const m = /<title[^>]*>([\s\S]*?)<\/title\s*>/i.exec(html);
  if (!m) return '';
  return decodeEntities(m[1]).replace(/\s+/g, ' ').trim().slice(0, 150);
}

function normalizeInput(raw) {
  let s = String(raw || '').trim();
  if (!s) throw userError('점검할 URL을 입력해 주세요.');
  if (s.length > 2048) throw userError('URL이 너무 길어요.');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  try {
    return new URL(s).toString();
  } catch (e) {
    throw userError('올바른 URL 형식이 아니에요. 예: https://www.example.com');
  }
}

// ---------- Vercel 핸들러 ----------

async function handler(req, res) {
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method !== 'GET') {
    res.status(405).json({ error: 'GET 요청만 사용할 수 있어요.' });
    return;
  }

  try {
    const input = normalizeInput(req.query && req.query.url);
    const page = await fetchPage(input);

    const store = createEventStore();
    const analysis = analyzeHtml(page.html, store);
    const gtmResults = await analyzeGtmContainers(analysis.ids.gtm, store);
    const events = store.list();
    const checks = buildChecks(analysis, page, events, gtmResults);

    // 화면의 '발견한 태그 ID'에는 GTM 안에서 찾은 GA4 ID도 함께 보여 줍니다.
    const ids = { ...analysis.ids, ga4: [...new Set([...analysis.ids.ga4, ...gtmResults.flatMap((r) => r.ga4Ids || [])])] };

    res.status(200).json({
      input,
      finalUrl: page.finalUrl,
      status: page.status,
      title: extractTitle(page.html),
      redirects: page.redirects,
      ids,
      others: analysis.others,
      events,
      gtm: gtmResults,
      checks,
      checkedAt: new Date().toISOString(),
    });
  } catch (e) {
    if (e.userMessage) {
      res.status(e.status || 400).json({ error: e.userMessage });
    } else {
      console.error(e);
      res.status(500).json({ error: '점검 중 알 수 없는 오류가 발생했어요. 잠시 후 다시 시도해 주세요.' });
    }
  }
}

module.exports = handler;
module.exports.analyzeHtml = analyzeHtml;
module.exports.buildChecks = buildChecks;
module.exports.extractGtmEvents = extractGtmEvents;
module.exports.createEventStore = createEventStore;
module.exports.normalizeInput = normalizeInput;

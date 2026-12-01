/******************************************************************************/
/* httpRender.js -- render a captured plain text HTTP response in a browser tab
 *
 * Copyright Yahoo Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The page that the server sent is rebuilt from the pcap. Stylesheets,
 * images and fonts it references are looked up in the same session and in
 * other captured sessions and inlined as data: URIs, so the rendered page
 * never makes a single network request.
 *
 * Captured traffic is hostile input, so no JavaScript may ever run. That is
 * enforced in three independent layers:
 *   1. An allow list HTML sanitizer drops scripts, event handlers, frames,
 *      plugins, meta refresh, base, forms targets and every URL we did not
 *      rewrite ourselves.
 *   2. The response carries a Content-Security-Policy with "sandbox" (no
 *      allow-scripts, which also gives the page an opaque origin so it can't
 *      touch Arkime cookies or APIs) and script-src 'none'. These headers are
 *      set before a request is proxied to another node.
 *   3. The same policy (minus sandbox) is repeated as the first element of
 *      the document in a meta tag.
 */
'use strict';

const cryptoLib = require('crypto');
const util = require('util');
const zlib = require('zlib');
const sanitizeHtml = require('sanitize-html');
const Config = require('./config.js');
const Db = require('./db.js');
const decode = require('./decode.js');
const ArkimeUtil = require('../common/arkimeUtil');
const BuildQuery = require('./buildQuery');
const ViewerUtils = require('./viewerUtils');

// apiSessions requires this file, so load it lazily
let SessionAPIs;
function sessionAPIs () {
  SessionAPIs ??= require('./apiSessions');
  return SessionAPIs;
}

// ----------------------------------------------------------------------------
// Policy
// ----------------------------------------------------------------------------
const CSP_DIRECTIVES = [
  "default-src 'none'",
  "script-src 'none'",
  "script-src-attr 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "child-src 'none'",
  "worker-src 'none'",
  "connect-src 'none'",
  "media-src 'none'",
  "manifest-src 'none'",
  'img-src data:',
  'font-src data:',
  "style-src 'unsafe-inline' data:",
  "base-uri 'none'",
  "form-action 'none'"
];
// sandbox without allow-scripts disables scripting, forms, popups and plugins
// and puts the document into an opaque origin
const CSP_HEADER = ['sandbox', ...CSP_DIRECTIVES, "frame-ancestors 'none'"].join('; ');
// frame-ancestors and sandbox are ignored in a meta tag
const CSP_META = CSP_DIRECTIVES.join('; ');

const MAX_BODY = 64 * 1024 * 1024; // decompression output limit
const MAX_CSS_DEPTH = 4;
const SID_RE = /^[\w@:.-]{1,256}$/;
const NODE_RE = /^[\w.:-]{1,256}$/;

const FONT_TYPES = new Set([
  'font/woff', 'font/woff2', 'font/ttf', 'font/otf', 'font/sfnt', 'font/collection',
  'application/font-woff', 'application/font-woff2', 'application/x-font-woff',
  'application/x-font-ttf', 'application/x-font-otf', 'application/x-font-opentype',
  'application/font-sfnt', 'application/vnd.ms-fontobject'
]);

// ----------------------------------------------------------------------------
// Small helpers
// ----------------------------------------------------------------------------
function configInt (key, def) {
  const v = parseInt(Config.get(key, def), 10);
  return Number.isSafeInteger(v) && v >= 0 ? v : def;
}

function first (v) {
  return Array.isArray(v) ? v[0] : v;
}

// Keep only characters that are inert in an html attribute, in an unquoted
// css url() and in <style> content
function safeDataUri (str) {
  return str.replace(/[^A-Za-z0-9+/=;,:._%-]/g, c => [...Buffer.from(c, 'utf8')].map(b => '%' + b.toString(16).toUpperCase().padStart(2, '0')).join(''));
}

function decodeAttrEntities (str) {
  return str.replace(/&(#x[0-9a-f]+|#\d+|amp|quot|apos|lt|gt);/gi, (m, e) => {
    const l = e.toLowerCase();
    if (l[0] === '#') {
      const cp = l[1] === 'x' ? parseInt(l.substring(2), 16) : parseInt(l.substring(1), 10);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    }
    return { amp: '&', quot: '"', apos: "'", lt: '<', gt: '>' }[l];
  });
}

// https://html.spec.whatwg.org/#parse-a-srcset-attribute, simplified
function parseSrcset (value) {
  const out = [];
  let i = 0;
  while (i < value.length) {
    while (i < value.length && /[\s,]/.test(value[i])) { i++; }
    if (i >= value.length) { break; }
    let j = i;
    while (j < value.length && !/\s/.test(value[j])) { j++; }
    let url = value.substring(i, j);
    i = j;
    let desc = '';
    if (url.endsWith(',')) {
      url = url.replace(/,+$/, '');
    } else {
      let k = i;
      while (k < value.length && value[k] !== ',') { k++; }
      desc = value.substring(i, k).trim();
      i = k + 1;
    }
    out.push([url, desc]);
  }
  return out;
}

function escapeHtml (str) {
  return String(str).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function mimeOf (contentType) {
  return (contentType || '').split(';')[0].trim().toLowerCase();
}

function parseHeaders (lines) {
  const map = Object.create(null);
  for (const line of lines || []) {
    const colon = line.indexOf(':');
    if (colon <= 0) { continue; }
    const key = line.substring(0, colon).trim().toLowerCase();
    if (map[key] === undefined) {
      map[key] = line.substring(colon + 1).trim();
    }
  }
  return map;
}

// Normalized key used to match a URL against captured requests. The scheme is
// ignored, a page may reference https:// resources that were seen in clear
// text by a proxy or tls interception.
function urlKey (u) {
  return u.host + u.pathname + u.search;
}

function parseUrl (raw, base) {
  if (typeof raw !== 'string') { return null; }
  // Browsers strip these before resolving
  raw = raw.replace(/[\u0000-\u001f\u007f]/g, '').trim();
  if (raw.length === 0 || raw.length > 8192) { return null; }
  try {
    return base ? new URL(raw, base) : new URL(raw);
  } catch {
    return null;
  }
}

// The URL the browser requested, from the request line and Host header
function requestUrl (request) {
  if (!request || typeof request.url !== 'string') { return null; }
  if (/^https?:\/\//i.test(request.url)) {
    return parseUrl(request.url);
  }
  const host = request.headersMap?.host;
  if (!host || !request.url.startsWith('/')) { return null; }
  // Plain text HTTP session, so the page was loaded over http
  return parseUrl('http://' + host + request.url);
}

// ----------------------------------------------------------------------------
// Body decoding
// ----------------------------------------------------------------------------
function decompress (data, contentEncoding) {
  const opts = { maxOutputLength: MAX_BODY, finishFlush: zlib.constants.Z_SYNC_FLUSH };
  let encodings = (contentEncoding || '').toLowerCase().split(',').map(e => e.trim()).filter(e => e && e !== 'identity');

  // Same heuristic as the packet view, gzip magic without a header
  if (encodings.length === 0 && data.length > 3 && data[0] === 0x1f && data[1] === 0x8b && data[2] === 8) {
    encodings = ['gzip'];
  }

  for (const enc of encodings.reverse()) {
    try {
      switch (enc) {
      case 'gzip':
      case 'x-gzip':
        data = zlib.gunzipSync(data, opts);
        break;
      case 'deflate':
        try {
          data = zlib.inflateSync(data, opts);
        } catch {
          data = zlib.inflateRawSync(data, opts);
        }
        break;
      case 'br':
        data = zlib.brotliDecompressSync(data, { maxOutputLength: MAX_BODY });
        break;
      case 'zstd':
        if (typeof zlib.zstdDecompressSync !== 'function') { return data; }
        data = zlib.zstdDecompressSync(data, { maxOutputLength: MAX_BODY });
        break;
      default:
        return data;
      }
    } catch {
      return data;
    }
  }
  return data;
}

function charsetOf (contentType) {
  const m = /;\s*charset\s*=\s*["']?([\w.:-]+)/i.exec(contentType || '');
  return m ? m[1] : undefined;
}

function decodeText (buf, contentType, kind) {
  let label;
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    label = 'utf-8';
  } else if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    label = 'utf-16le';
  } else if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    label = 'utf-16be';
  } else {
    label = charsetOf(contentType);
  }

  if (!label) {
    const head = buf.subarray(0, 2048).toString('latin1');
    const m = kind === 'html'
      ? /<meta[^>]+charset\s*=\s*["']?\s*([\w.:-]+)/i.exec(head)
      : kind === 'css' ? /^@charset\s+"([\w.:-]+)"/i.exec(head) : null;
    label = m?.[1];
  }

  if (label) {
    try {
      return new TextDecoder(label).decode(buf);
    } catch { /* unknown label, guess below */ }
  }

  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(buf);
  } catch {
    return new TextDecoder('windows-1252').decode(buf);
  }
}

// Only real image or font data ever becomes a data: URI
function sniffType (buf) {
  if (buf.length < 4) { return undefined; }
  const hex = buf.subarray(0, 12).toString('hex');
  if (hex.startsWith('89504e47')) { return 'image/png'; }
  if (hex.startsWith('474946383')) { return 'image/gif'; }
  if (hex.startsWith('ffd8ff')) { return 'image/jpeg'; }
  if (hex.startsWith('52494646') && hex.substring(16, 24) === '57454250') { return 'image/webp'; }
  if (hex.startsWith('424d')) { return 'image/bmp'; }
  if (hex.startsWith('00000100')) { return 'image/x-icon'; }
  if (hex.substring(8, 24) === '6674797061766966') { return 'image/avif'; }
  if (hex.startsWith('774f4646')) { return 'font/woff'; }
  if (hex.startsWith('774f4632')) { return 'font/woff2'; }
  if (hex.startsWith('00010000') || hex.startsWith('74727565')) { return 'font/ttf'; }
  if (hex.startsWith('4f54544f')) { return 'font/otf'; }
  const text = buf.subarray(0, 512).toString('latin1').trimStart();
  if (/^(<\?xml[^>]*>\s*)?(<!--[\s\S]*?-->\s*)*(<!doctype svg[^>]*>\s*)?<svg[\s>]/i.test(text)) { return 'image/svg+xml'; }
  return undefined;
}

// mime type for an image/font resource or undefined if it isn't one
function assetMime (contentType, body) {
  const sniffed = sniffType(body);
  if (sniffed) { return sniffed; }
  const declared = mimeOf(contentType);
  if (/^image\/[a-z0-9.+-]+$/.test(declared)) { return declared; }
  if (FONT_TYPES.has(declared)) { return declared; }
  return undefined;
}

function looksLikeHtml (body) {
  const text = body.subarray(0, 1024).toString('latin1').trimStart().toLowerCase();
  return text.startsWith('<!doctype html') || text.startsWith('<html') || /^(<!--[\s\S]*?-->\s*)*<(head|body|title|meta|div|p|table)[\s>]/.test(text);
}

function classify (contentType, body) {
  const mime = mimeOf(contentType);
  if (mime === 'text/html' || mime === 'application/xhtml+xml') { return 'html'; }
  if (assetMime(contentType, body)?.startsWith('image/')) { return 'image'; }
  if ((mime === '' || mime === 'text/plain' || mime === 'application/octet-stream') && looksLikeHtml(body)) { return 'html'; }
  if (mime.startsWith('text/') || /[/+](json|xml|javascript|ecmascript)$/.test(mime) || mime === '') {
    // Shown as escaped text, never executed
    return 'text';
  }
  return 'other';
}

// ----------------------------------------------------------------------------
// Turning a session into HTTP exchanges
// ----------------------------------------------------------------------------
function buildExchanges (items) {
  items = items.filter(i => i.itemPos !== undefined).sort((a, b) => a.itemPos - b.itemPos);
  const pending = []; // requests not yet answered, in order (pipelining)
  const exchanges = [];
  const last = [null, null]; // last message per direction, bodies follow their headers

  for (const item of items) {
    if (item.http) {
      const msg = { ...item.http, headersMap: parseHeaders(item.http.headers), body: null };
      if (msg.type === 'request') {
        pending.push(msg);
      } else {
        // A 1xx interim response doesn't complete the request
        msg.request = (Number.isInteger(msg.status) && msg.status < 200) ? pending[0] : pending.shift();
        exchanges.push(msg);
      }
      last[item.client] = msg;
    } else if (item.bodyNum !== undefined && item.data) {
      const msg = last[item.client];
      if (msg && msg.body === null) {
        msg.body = item.data;
      }
    }
  }
  return exchanges;
}

function localExchanges (nodeName, id) {
  return new Promise((resolve, reject) => {
    sessionAPIs().processSessionIdAndDecode(id, 10000).then(({ packets }) => {
      if (!packets || packets.length === 0) { return resolve([]); }

      // A broken stream would never call ITEM-CB
      const timer = setTimeout(() => resolve([]), 60 * 1000);
      const options = {
        id,
        nodeName,
        order: ['ITEM-HTTP', 'ITEM-CB'],
        'ITEM-HTTP': { order: [] },
        'ITEM-CB': {
          cb: (err, items) => {
            clearTimeout(timer);
            resolve(err ? [] : buildExchanges(items || []));
          }
        }
      };
      decode.createPipeline(options, options.order, new decode.Pcap2ItemStream(options, packets));
    }).catch(reject);
  });
}

// Successful responses with a known URL, bodies decompressed
function resourceList (exchanges) {
  const list = [];
  for (const ex of exchanges) {
    if (!ex.body || !Number.isInteger(ex.status) || ex.status < 200 || ex.status >= 300) { continue; }
    const u = requestUrl(ex.request);
    if (!u) { continue; }
    list.push({
      url: u,
      contentType: ex.headersMap['content-type'] || '',
      body: decompress(ex.body, ex.headersMap['content-encoding'])
    });
  }
  return list;
}

// ----------------------------------------------------------------------------
// Resource lookup across sessions
// ----------------------------------------------------------------------------
class RenderContext {
  constructor (req, main) {
    this.req = req;
    this.main = main; // { nodeName, id, firstPacket, lastPacket }
    this.index = new Map(); // urlKey -> { contentType, body }
    this.searched = new Set(); // urlKeys already looked up in the db
    this.fetchedSessions = new Set([main.id]);
    this.dataCache = new Map(); // kind + urlKey -> data: URI
    this.cssStack = new Set();
    this.nonce = cryptoLib.randomBytes(9).toString('hex');
    this.tokens = new Map(); // token -> { url, kind }
    this.stats = { found: 0, missing: 0, bytes: 0 };
    this.maxResources = configInt('httpRenderMaxResources', 250);
    this.maxBytes = configInt('httpRenderMaxMB', 32) * 1024 * 1024;
    this.maxSessions = configInt('httpRenderMaxSessions', 30);
    this.lookbackMs = configInt('httpRenderLookbackHours', 168) * 3600 * 1000;
    this.lookaheadMs = configInt('httpRenderLookaheadMinutes', 60) * 60 * 1000;
  }

  addResources (list) {
    for (const r of list) {
      const key = urlKey(r.url);
      if (!this.index.has(key)) {
        this.index.set(key, { contentType: r.contentType, body: r.body });
      }
    }
  }

  // Remember a reference and return the placeholder that stands for it
  token (url, kind) {
    const token = `arkime-render-${this.nonce}-${this.tokens.size}`;
    this.tokens.set(token, { url, kind });
    return token;
  }

  tokenRe () {
    return new RegExp(`arkime-render-${this.nonce}-\\d+`, 'g');
  }

  // Values of http.uri a capture would have written for this URL
  static uriVariants (u) {
    const path = u.pathname + u.search;
    const variants = new Set([u.host + path, u.href.replace(/#.*$/, '')]);
    if (!u.port) {
      variants.add(`${u.hostname}:${u.protocol === 'https:' ? 443 : 80}${path}`);
    }
    return [...variants];
  }

  async searchSessions (urls) {
    const variantToKey = new Map();
    for (const u of urls) {
      for (const v of RenderContext.uriVariants(u)) {
        variantToKey.set(v, urlKey(u));
      }
    }

    let to = this.main.lastPacket + this.lookaheadMs;
    let from = this.main.firstPacket - this.lookbackMs;
    const timeLimit = this.req.user?.getTimeLimit?.();
    if (timeLimit) {
      from = Math.max(from, to - timeLimit * 3600 * 1000);
    }
    if (!Number.isFinite(from) || !Number.isFinite(to)) {
      to = Date.now();
      from = to - this.lookbackMs;
    }

    const filter = [
      { terms: { 'http.uri': [...variantToKey.keys()] } },
      { range: { firstPacket: { lte: to } } },
      { range: { lastPacket: { gte: from } } }
    ];

    // Lookups must not reveal sessions hidden by the user's forced expression
    try {
      const userExpression = await BuildQuery.userExpressionQuery(this.req);
      if (userExpression) { filter.push(userExpression); }
    } catch (err) {
      console.log('ERROR - httpRender forced expression doesn\'t compile', util.inspect(err, false, 50));
      return [];
    }

    const query = {
      size: 500,
      _source: false,
      fields: ['node', 'firstPacket', 'lastPacket', 'http.uri'],
      query: { bool: { filter } },
      sort: [{ lastPacket: { order: 'desc' } }]
    };

    let indices = await Db.getIndices(Math.floor(from / 1000), Math.ceil(to / 1000), 'last', Config.get('rotateIndex', 'daily'), Config.getArray('queryExtraIndices', ''));
    if (!indices) { indices = Db.getSessionIndices(true); }

    const result = await Db.searchSessions(indices, query, { arkime_unflatten: false });
    const hits = [];
    for (const hit of result?.hits?.hits ?? []) {
      const fields = hit.fields ?? {};
      const uris = [].concat(fields['http.uri'] ?? []);
      const keys = new Set(uris.map(v => variantToKey.get(v)).filter(Boolean));
      if (keys.size === 0) { continue; }
      hits.push({
        sid: Db.session2Sid(hit),
        node: first(fields.node),
        firstPacket: +first(fields.firstPacket),
        keys
      });
    }

    // Prefer what the browser fetched for this page view: closest in time first
    const t = this.main.firstPacket;
    hits.sort((a, b) => Math.abs(a.firstPacket - t) - Math.abs(b.firstPacket - t));
    return hits;
  }

  async sessionResources (node, sid) {
    if (await ViewerUtils.isLocalView(node)) {
      return resourceList(await localExchanges(node, sid));
    }

    if (!NODE_RE.test(node) || !SID_RE.test(sid)) { return []; }
    return new Promise((resolve) => {
      ViewerUtils.makeRequest(node, `/api/session/${node}/${sid}/httpresources`, this.req.user, (err, response) => {
        if (err) { return resolve([]); }
        try {
          const json = JSON.parse(response);
          const list = [];
          for (const r of json.resources ?? []) {
            const u = parseUrl(r.url);
            if (u && typeof r.body === 'string') {
              list.push({ url: u, contentType: String(r.contentType ?? ''), body: Buffer.from(r.body, 'base64') });
            }
          }
          resolve(list);
        } catch {
          resolve([]);
        }
      });
    });
  }

  // Make sure everything we can find for these urls is in the index
  async prefetch (urls) {
    const missing = new Map();
    for (const u of urls) {
      const key = urlKey(u);
      if (!this.index.has(key) && !this.searched.has(key)) {
        missing.set(key, u);
        this.searched.add(key);
      }
    }
    if (missing.size === 0 || this.maxSessions === 0) { return; }

    let hits;
    try {
      hits = await this.searchSessions([...missing.values()]);
    } catch (err) {
      console.log('ERROR - httpRender session lookup', util.inspect(err, false, 50));
      return;
    }

    for (const hit of hits) {
      if (this.fetchedSessions.size > this.maxSessions) { break; }
      if (this.fetchedSessions.has(hit.sid)) { continue; }
      // Only open sessions that can still provide something we lack
      if (![...hit.keys].some(k => !this.index.has(k))) { continue; }
      this.fetchedSessions.add(hit.sid);
      try {
        this.addResources(await this.sessionResources(hit.node, hit.sid));
      } catch (err) {
        console.log('ERROR - httpRender reading session', ArkimeUtil.sanitizeStr(hit.sid), util.inspect(err, false, 50));
      }
      if ([...missing.keys()].every(k => this.index.has(k))) { break; }
    }
  }

  budgetOk (size) {
    return this.stats.found < this.maxResources && this.stats.bytes + size <= this.maxBytes;
  }

  // data: URI for a resolved reference, or an empty one
  async dataUri (url, kind) {
    const empty = kind === 'css' ? 'data:text/css,' : 'data:,';
    if (!url) { return empty; }

    if (url.protocol === 'data:') {
      // Keep embedded data only when it is of the kind the context expects
      const mime = url.pathname.split(/[;,]/)[0].trim().toLowerCase();
      if (kind === 'css') { return empty; } // would bypass the css sanitizer
      return (/^image\/[a-z0-9.+-]+$/.test(mime) || FONT_TYPES.has(mime)) ? safeDataUri(url.href) : empty;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') { return empty; }

    const cacheKey = kind + ' ' + urlKey(url);
    if (this.dataCache.has(cacheKey)) { return this.dataCache.get(cacheKey); }

    await this.prefetch([url]);
    const res = this.index.get(urlKey(url));
    let result = empty;
    if (!res) {
      this.stats.missing++;
    } else if (kind === 'css') {
      const declared = mimeOf(res.contentType);
      if (!/^(image|font|audio|video)\//.test(declared) && !/html|javascript|ecmascript|json/.test(declared) && !this.cssStack.has(cacheKey)) {
        this.cssStack.add(cacheKey);
        const css = await this.processCss(decodeText(res.body, res.contentType, 'css'), url, this.cssStack.size);
        this.cssStack.delete(cacheKey);
        const encoded = Buffer.from(css, 'utf8').toString('base64');
        if (this.budgetOk(encoded.length)) {
          result = 'data:text/css;charset=utf-8;base64,' + encoded;
        }
      }
    } else {
      const mime = assetMime(res.contentType, res.body);
      if (mime && this.budgetOk(res.body.length * 4 / 3)) {
        result = `data:${mime};base64,${res.body.toString('base64')}`;
      }
    }

    if (result !== empty) {
      this.stats.found++;
      this.stats.bytes += result.length;
    } else if (res) {
      this.stats.missing++;
    }
    this.dataCache.set(cacheKey, result);
    return result;
  }

  // Replace placeholders, fetching what they stand for
  async resolveTokens (text) {
    const tokens = [...new Set(text.match(this.tokenRe()) ?? [])];
    const refs = tokens.map(t => this.tokens.get(t)).filter(Boolean);
    await this.prefetch(refs.filter(r => r.url && /^https?:$/.test(r.url.protocol)).map(r => r.url));

    const values = new Map();
    for (const token of tokens) {
      const ref = this.tokens.get(token);
      values.set(token, ref ? await this.dataUri(ref.url, ref.kind) : 'data:,');
    }
    // data: URIs are made of characters that are safe in html attributes,
    // css url() and <style> content
    return text.replace(this.tokenRe(), t => values.get(t) ?? 'data:,');
  }

  // ------------------------------------------------------------------------
  // CSS
  // ------------------------------------------------------------------------
  static cssUnescape (str) {
    return str.replace(/\\([0-9a-fA-F]{1,6})\s?/g, (m, hex) => {
      const cp = parseInt(hex, 16);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    }).replace(/\\(.)/g, '$1');
  }

  // Swap every url() / @import for a placeholder and drop legacy script hooks
  tokenizeCss (css, baseUrl, depth = 0) {
    const ref = (raw, kind) => {
      const u = parseUrl(RenderContext.cssUnescape(raw), baseUrl);
      // Nested imports beyond the limit are dropped
      if (kind === 'css' && depth >= MAX_CSS_DEPTH) { return this.token(null, kind); }
      return this.token(u, kind);
    };

    css = css
      // IE expression(), Mozilla XBL bindings, IE behaviors, javascript: urls
      .replace(/expression\s*\(/gi, 'blocked(')
      .replace(/-moz-binding/gi, 'blocked')
      .replace(/(^|[;{\s])behavior\s*:/gi, '$1blocked:')
      .replace(/javascript\s*:/gi, 'blocked:')
      // Inside <svg> a <style> element isn't raw text, so a "<" could start
      // a real tag there. \3c is the css escape for it.
      .replace(/</g, '\\3c ');

    css = css.replace(/@import\s+(?:url\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^)'"\s]*))\s*\)|"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)')/gi,
      (m, a, b, c, d, e) => `@import url(${ref(a ?? b ?? c ?? d ?? e ?? '', 'css')})`);

    css = css.replace(/url\(\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|([^)'"\s]*))\s*\)/gi,
      (m, a, b, c) => {
        const raw = a ?? b ?? c ?? '';
        // Already a placeholder from the @import pass
        if (this.tokenRe().test(raw)) { return m; }
        return `url(${ref(raw, 'asset')})`;
      });

    // image-set("a.png" 1x) and similar bare strings are left as they are,
    // the content security policy keeps them from loading anything
    return css;
  }

  async processCss (css, baseUrl, depth = 0) {
    return this.resolveTokens(this.tokenizeCss(css, baseUrl, depth));
  }

  // ------------------------------------------------------------------------
  // HTML
  // ------------------------------------------------------------------------
  async renderHtml (html, pageUrl) {
    // <base href> changes how the page's relative urls resolve
    let baseUrl = pageUrl;
    const baseMatch = /<base\s[^>]*href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(html);
    if (baseMatch) {
      const b = parseUrl(decodeAttrEntities(baseMatch[1] ?? baseMatch[2] ?? baseMatch[3]), pageUrl ?? undefined);
      if (b && /^https?:$/.test(b.protocol)) { baseUrl = b; }
    }

    // Keep the document mode (quirks vs standards) of the original page
    const doctypeMatch = /^\s*(?:<!--[\s\S]*?-->\s*)*<!doctype([^>]*)>/i.exec(html);
    const doctype = doctypeMatch ? '<!DOCTYPE' + doctypeMatch[1].replace(/[^\w\s"'./:-]/g, '') + '>' : '';

    const self = this;
    const url = (raw) => parseUrl(raw, baseUrl ?? undefined);
    const img = (raw) => self.token(url(raw), 'asset');
    const srcset = (value) => parseSrcset(value)
      .map(([u, desc]) => img(u) + (desc ? ' ' + desc.replace(/[^\w.\s]/g, '') : ''))
      .join(', ');

    function transformAttribs (tagName, attribs) {
      const out = {};
      for (const [attr, value] of Object.entries(attribs)) {
        switch (attr) {
        case 'style':
          out.style = self.tokenizeCss(value, baseUrl);
          break;
        case 'background':
          out.background = img(value);
          break;
        case 'src':
          if (tagName === 'img' || tagName === 'input') {
            out.src = img(value);
          }
          break;
        case 'srcset':
          if (tagName === 'img' || tagName === 'source') {
            out.srcset = srcset(value);
          }
          break;
        case 'href':
        case 'xlink:href':
          if (tagName === 'link') {
            out.href = self.token(url(value), 'css');
          } else if (tagName === 'image') {
            out[attr] = img(value);
          } else if (value.trim().startsWith('#')) {
            out[attr] = value; // in page anchor or svg reference
          } else {
            // Never navigate to the live site, show where it went instead
            out[attr] = '#';
            if (tagName === 'a' || tagName === 'area') {
              const target = url(value);
              out.title = attribs.title ? `${attribs.title} (${target?.href ?? value})` : (target?.href ?? value);
            }
          }
          break;
        default:
          out[attr] = value;
        }
      }

      // Lazy loading normally needs JavaScript to swap the real image in
      if (tagName === 'img' && (!attribs.src || attribs.src.trim().startsWith('data:'))) {
        const lazy = attribs['data-src'] ?? attribs['data-lazy-src'] ?? attribs['data-original'];
        if (lazy) { out.src = img(lazy); }
        const lazySet = attribs['data-srcset'] ?? attribs['data-lazy-srcset'];
        if (lazySet) { out.srcset = srcset(lazySet); }
      }
      return out;
    }

    const sanitized = sanitizeHtml(html, {
      allowedTags: HTML_TAGS,
      allowedAttributes: HTML_ATTRIBUTES,
      allowedSchemes: [],
      allowedSchemesAppliedToAttributes: [],
      allowProtocolRelative: false,
      allowVulnerableTags: true, // needed for <style>, which we rewrite below
      parseStyleAttributes: false, // we rewrite them ourselves
      disallowedTagsMode: 'discard',
      // Text of these is dropped together with the tag
      nonTextTags: ['script', 'noembed', 'noframes', 'iframe', 'xmp', 'template', 'object', 'applet', 'embed', 'frameset'],
      exclusiveFilter: (frame) => frame.tag === 'link' && !frame.attribs.href,
      // sanitize-html applies a tag specific transform AND the '*' one, so
      // everything is done in '*' to rewrite each url exactly once
      transformTags: {
        '*': (tagName, attribs) => {
          if (tagName === 'link') {
            // Renaming would confuse sanitize-html's tag stack, exclusiveFilter drops it
            if (!/(^|\s)stylesheet(\s|$)/i.test(attribs.rel ?? '') || !attribs.href) {
              return { tagName, attribs: {} };
            }
            const keep = { rel: 'stylesheet', href: attribs.href };
            if (attribs.media) { keep.media = attribs.media; }
            attribs = keep;
          }
          const out = transformAttribs(tagName, attribs);
          // Forms are shown, but can't be submitted anywhere
          delete out.action;
          delete out.formaction;
          return { tagName, attribs: out };
        }
      }
    });

    // sanitize-html passes <style> content through untouched, rewrite it now.
    // A style element ends at the first "</style", so this match is exact.
    const withCss = sanitized.replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style\s*>)/gi,
      (m, openTag, css, closeTag) => openTag + this.tokenizeCss(css, baseUrl) + closeTag);

    const body = await this.resolveTokens(withCss);
    return { doctype, body, baseUrl };
  }
}

// ----------------------------------------------------------------------------
// Allow lists
// ----------------------------------------------------------------------------
const HTML_TAGS = [
  'html', 'head', 'body', 'title', 'style', 'link',
  'a', 'abbr', 'acronym', 'address', 'area', 'article', 'aside', 'b', 'bdi', 'bdo', 'big', 'blink', 'blockquote', 'br',
  'button', 'caption', 'center', 'cite', 'code', 'col', 'colgroup', 'data', 'datalist', 'dd', 'del', 'details', 'dfn',
  'dialog', 'dir', 'div', 'dl', 'dt', 'em', 'fieldset', 'figcaption', 'figure', 'font', 'footer', 'form', 'h1', 'h2',
  'h3', 'h4', 'h5', 'h6', 'header', 'hgroup', 'hr', 'i', 'img', 'input', 'ins', 'kbd', 'label', 'legend', 'li', 'main',
  'map', 'mark', 'marquee', 'menu', 'meter', 'nav', 'nobr', 'ol', 'optgroup', 'option', 'output', 'p', 'picture', 'pre',
  'progress', 'q', 'rp', 'rt', 'ruby', 's', 'samp', 'section', 'select', 'small', 'source', 'span', 'strike', 'strong',
  'sub', 'summary', 'sup', 'table', 'tbody', 'td', 'textarea', 'tfoot', 'th', 'thead', 'time', 'tr', 'tt', 'u', 'ul',
  'var', 'wbr',
  // inline svg, without script, foreignObject, animation or external references
  'svg', 'g', 'defs', 'symbol', 'use', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon', 'text',
  'tspan', 'textpath', 'lineargradient', 'radialgradient', 'stop', 'clippath', 'mask', 'pattern', 'image', 'desc',
  'filter', 'fegaussianblur', 'feoffset', 'feblend', 'fecolormatrix', 'fecomposite', 'feflood', 'femerge', 'femergenode'
];

const GLOBAL_ATTRIBUTES = [
  'id', 'class', 'style', 'title', 'lang', 'dir', 'hidden', 'role', 'tabindex', 'translate', 'aria-*', 'data-*',
  'align', 'valign', 'width', 'height', 'bgcolor', 'background', 'color', 'border', 'nowrap'
];

const SVG_ATTRIBUTES = [
  'xmlns', 'xmlns:xlink', 'viewbox', 'preserveaspectratio', 'd', 'x', 'y', 'x1', 'x2', 'y1', 'y2', 'cx', 'cy', 'r',
  'rx', 'ry', 'dx', 'dy', 'points', 'fill', 'fill-opacity', 'fill-rule', 'clip-rule', 'stroke', 'stroke-width',
  'stroke-linecap', 'stroke-linejoin', 'stroke-dasharray', 'stroke-dashoffset', 'stroke-opacity', 'stroke-miterlimit',
  'opacity', 'transform', 'offset', 'stop-color', 'stop-opacity', 'gradientunits', 'gradienttransform', 'spreadmethod',
  'fx', 'fy', 'clip-path', 'clippathunits', 'mask', 'maskunits', 'patternunits', 'patterntransform', 'font-family',
  'font-size', 'font-weight', 'text-anchor', 'dominant-baseline', 'letter-spacing', 'visibility', 'display',
  'stddeviation', 'in', 'in2', 'result', 'mode', 'type', 'values', 'operator', 'flood-color', 'flood-opacity', 'filter',
  'href', 'xlink:href', 'version', 'focusable'
];

const HTML_ATTRIBUTES = {
  '*': GLOBAL_ATTRIBUTES,
  html: ['xmlns'],
  body: ['text', 'link', 'vlink', 'alink', 'leftmargin', 'topmargin', 'marginwidth', 'marginheight'],
  link: ['rel', 'href', 'media'],
  style: ['media', 'type'],
  a: ['href', 'name'],
  area: ['href', 'alt', 'shape', 'coords'],
  img: ['src', 'srcset', 'sizes', 'alt', 'usemap', 'ismap', 'hspace', 'vspace', 'loading', 'decoding'],
  source: ['srcset', 'sizes', 'media', 'type'],
  map: ['name'],
  font: ['face', 'size'],
  hr: ['size', 'noshade'],
  table: ['cellpadding', 'cellspacing', 'summary', 'rules', 'frame'],
  td: ['colspan', 'rowspan', 'headers', 'scope', 'abbr'],
  th: ['colspan', 'rowspan', 'headers', 'scope', 'abbr'],
  col: ['span'],
  colgroup: ['span'],
  ol: ['start', 'reversed', 'type'],
  ul: ['type'],
  li: ['value', 'type'],
  form: ['name', 'method'],
  input: ['type', 'name', 'value', 'placeholder', 'checked', 'disabled', 'readonly', 'size', 'maxlength', 'src', 'alt', 'min', 'max', 'step'],
  button: ['type', 'name', 'value', 'disabled'],
  select: ['name', 'multiple', 'size', 'disabled'],
  option: ['value', 'selected', 'disabled', 'label'],
  optgroup: ['label', 'disabled'],
  textarea: ['name', 'rows', 'cols', 'placeholder', 'readonly', 'disabled', 'wrap'],
  label: ['for'],
  details: ['open'],
  dialog: ['open'],
  time: ['datetime'],
  data: ['value'],
  meter: ['value', 'min', 'max', 'low', 'high', 'optimum'],
  progress: ['value', 'max'],
  q: ['cite'],
  blockquote: ['cite'],
  del: ['datetime'],
  ins: ['datetime'],
  marquee: ['behavior', 'direction', 'scrollamount', 'scrolldelay', 'loop']
};
for (const tag of ['svg', 'g', 'defs', 'symbol', 'use', 'path', 'rect', 'circle', 'ellipse', 'line', 'polyline', 'polygon',
  'text', 'tspan', 'textpath', 'lineargradient', 'radialgradient', 'stop', 'clippath', 'mask', 'pattern', 'image',
  'filter', 'fegaussianblur', 'feoffset', 'feblend', 'fecolormatrix', 'fecomposite', 'feflood', 'femerge', 'femergenode']) {
  HTML_ATTRIBUTES[tag] = SVG_ATTRIBUTES;
}
// "src" never leaves an allowed tag unrewritten, see transformAttribs

// ----------------------------------------------------------------------------
// Page assembly
// ----------------------------------------------------------------------------
function documentHead (title) {
  return '<meta charset="utf-8">' +
    `<meta http-equiv="Content-Security-Policy" content="${CSP_META}">` +
    '<meta name="referrer" content="no-referrer">' +
    (title !== undefined ? `<title>${escapeHtml(title)}</title>` : '');
}

function infoBox (info) {
  const rows = info.map(([k, v]) => `<tr><td style="all:revert;padding:1px 8px 1px 0;font-weight:bold;vertical-align:top">${escapeHtml(k)}</td><td style="all:revert;padding:1px 0;word-break:break-all">${escapeHtml(v)}</td></tr>`).join('');
  return '<details style="all:initial;position:fixed;z-index:2147483647;right:8px;bottom:8px;max-width:480px;background:#fff;color:#222;border:1px solid #888;border-radius:4px;padding:4px 8px;font:12px/1.4 sans-serif;opacity:.92;box-shadow:0 1px 4px rgba(0,0,0,.3)">' +
    '<summary style="all:revert;cursor:pointer;font-weight:bold">Arkime render &middot; scripts disabled</summary>' +
    `<table style="all:revert;border-collapse:collapse;margin-top:4px;font:inherit;color:inherit">${rows}</table>` +
    '</details>';
}

function simplePage (title, content, info) {
  return '<!DOCTYPE html><html><head>' + documentHead(title) + '</head>' +
    '<body style="font-family:sans-serif;margin:16px">' + content + (info ? infoBox(info) : '') + '</body></html>';
}

// ----------------------------------------------------------------------------
// APIs
// ----------------------------------------------------------------------------
class HttpRender {
  static isEnabled () {
    return Config.getBool('httpRender', true);
  }

  // Must run before checkProxyRequest: proxied responses only keep the
  // content type of the remote node, so these headers have to come from here
  static securityHeaders (req, res, next) {
    if (!HttpRender.isEnabled()) {
      return res.status(404).end();
    }
    res.setHeader('Content-Security-Policy', CSP_HEADER);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Cache-Control', 'no-cache, private, no-store, must-revalidate, max-stale=0');
    return next();
  }

  // The complete document for one response
  static async buildPage (ctx, response) {
    const pageUrl = requestUrl(response.request);
    const contentType = response.headersMap['content-type'] || '';
    const body = decompress(response.body ?? Buffer.alloc(0), response.headersMap['content-encoding']);
    const kind = classify(contentType, body);
    const info = [
      ['URL', pageUrl?.href ?? 'unknown'],
      ['Status', response.startLine ?? String(response.status)],
      ['Content-Type', contentType || 'none'],
      ['Body', `${body.length} bytes`]
    ];

    let page;
    if (kind === 'html') {
      const { doctype, body: html, baseUrl } = await ctx.renderHtml(decodeText(body, contentType, 'html'), pageUrl);
      if (baseUrl && baseUrl !== pageUrl) { info.push(['Base', baseUrl.href]); }
      info.push(['Resources', `${ctx.stats.found} inlined, ${ctx.stats.missing} not found in capture`]);
      info.push(['Sessions read', String(ctx.fetchedSessions.size)]);
      page = doctype + documentHead() + html + infoBox(info);
    } else if (kind === 'image') {
      const uri = `data:${assetMime(contentType, body)};base64,${body.toString('base64')}`;
      page = simplePage(pageUrl?.href ?? 'Arkime render', `<img alt="" style="max-width:100%" src="${uri}">`, info);
    } else if (kind === 'text') {
      page = simplePage(pageUrl?.href ?? 'Arkime render', `<pre style="white-space:pre-wrap">${escapeHtml(decodeText(body, contentType, 'text'))}</pre>`, info);
    } else {
      page = simplePage(pageUrl?.href ?? 'Arkime render', '<p>This response can\'t be rendered as a web page.</p>', info);
    }
    return page;
  }

  /**
   * GET - /api/session/:nodeName/:id/render/:responseNum
   *
   * Renders the body of a plain text HTTP response from a session as a web
   * page. Stylesheets, images and fonts the page references are taken from
   * the same or other captured sessions and inlined. JavaScript is removed
   * and blocked from running by a sandboxing Content-Security-Policy.
   * @name /session/:nodeName/:id/render/:responseNum
   * @param {number} responseNum - The 1 based number of the HTTP response in the session
   * @returns {html} The rendered page
   */
  static async render (req, res) {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    const responseNum = /^\d{1,6}$/.test(req.params.responseNum) ? +req.params.responseNum : 0;
    if (responseNum < 1) {
      return res.status(400).send(simplePage('Arkime render', '<p>Bad response number</p>'));
    }

    try {
      const session = await Db.getSession(req.params.id, { _source: false, fields: ['firstPacket', 'lastPacket'] });
      const main = {
        nodeName: req.params.nodeName,
        id: req.params.id,
        firstPacket: +first(session.fields?.firstPacket),
        lastPacket: +first(session.fields?.lastPacket)
      };

      const exchanges = await localExchanges(req.params.nodeName, req.params.id);
      const response = exchanges.find(e => e.responseNum === responseNum);
      if (!response) {
        return res.status(404).send(simplePage('Arkime render', '<p>HTTP response not found in this session.</p>'));
      }

      const ctx = new RenderContext(req, main);
      ctx.addResources(resourceList(exchanges));

      return res.send(await HttpRender.buildPage(ctx, response));
    } catch (err) {
      console.log(`ERROR - ${req.method} /api/session/%s/%s/render`, ArkimeUtil.sanitizeStr(req.params.nodeName), ArkimeUtil.sanitizeStr(req.params.id), util.inspect(err, false, 50));
      return res.status(500).send(simplePage('Arkime render', '<p>Error rendering HTTP response</p>'));
    }
  }

  /**
   * GET - /api/session/:nodeName/:id/httpresources
   *
   * Used between viewers when a page rendered on one node needs stylesheets,
   * images or fonts from a session stored on another node.
   * @ignore
   * @name /session/:nodeName/:id/httpresources
   * @returns {object} resources - Successful responses with their URL, content type and base64 body
   */
  static async getResources (req, res) {
    res.setHeader('Content-Type', 'application/json');
    try {
      const resources = [];
      for (const r of resourceList(await localExchanges(req.params.nodeName, req.params.id))) {
        // Only what a rendered page may use
        const mime = mimeOf(r.contentType);
        if (assetMime(r.contentType, r.body) || mime === 'text/css' || mime === '' || mime === 'text/plain') {
          resources.push({ url: r.url.href, contentType: r.contentType, body: r.body.toString('base64') });
        }
      }
      return res.send(JSON.stringify({ resources }));
    } catch (err) {
      console.log(`ERROR - ${req.method} /api/session/%s/%s/httpresources`, ArkimeUtil.sanitizeStr(req.params.nodeName), ArkimeUtil.sanitizeStr(req.params.id), util.inspect(err, false, 50));
      return res.status(500).send(JSON.stringify({ resources: [] }));
    }
  }
}

// For tests
HttpRender.internals = { buildExchanges, RenderContext, classify, decompress, decodeText, sniffType, requestUrl, CSP_HEADER };

module.exports = HttpRender;

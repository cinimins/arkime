#!/usr/bin/env python3
"""Test-pcaps für das Rendern mitgeschnittener HTTP-Seiten und das Surfen darin.

Erzeugt fünf pcaps (fiktive Hosts unter *.rendertest.test), deren Seiten sich
selbst prüfen: grün = in Ordnung, rot = Fehler, grau = absichtlich leer.

  render-00-assets-alt.pcap  T-30 min  CSS/Bilder, die die Seite später nur als 304 bekommt
  render-01-start.pcap       T         Übersicht, JavaScript-Proben, Bilder/CSS, Navigation
  render-02-cdn.pcap         T+5 min   Bilder von cdn.rendertest.test, nach der Seite geladen
  render-03-nav.pcap         T+15 min  other.rendertest.test: Redirects, Query-Strings, Port, <base>
  render-04-kodierung.pcap   T+20 min  gzip/deflate/zstd, chunked, Zeichensätze, Text/JSON/Bild/404

Aufruf: python3 make-render-tests.py [Zielordner]   (Standard: pcap/ neben dem Skript)
T ist fest 2026-12-01 00:00:00 UTC, die Dateien sind also bei jedem Lauf
byte-identisch. RENDERTEST_T=<Unix-Zeit> wählt einen anderen Zeitpunkt.
Zusätzlich landen alle HTML-Seiten in html/ neben dem Skript für die Gegenprobe im
normalen Browser (dort müssen die JavaScript-Proben rot werden).
"""
import gzip, os, struct, sys, time, zlib

# ---------------------------------------------------------------------------
# pcap writer: Ethernet/IPv4/TCP, one TCP connection per session
# ---------------------------------------------------------------------------
def csum(data):
    if len(data) % 2: data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def ip(a): return bytes(int(x) for x in a.split('.'))

class Writer:
    def __init__(self, f):
        self.f = f
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    def pkt(self, ts, src, dst, sport, dport, seq, ack, flags, payload=b''):
        tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
        pseudo = ip(src) + ip(dst) + struct.pack('!BBH', 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]
        iph = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0, ip(src), ip(dst))
        iph = iph[:10] + struct.pack('!H', csum(iph)) + iph[12:]
        frame = b'\x02\x00\x00\x00\x00\x02' + b'\x02\x00\x00\x00\x00\x01' + b'\x08\x00' + iph + tcp
        sec = int(ts); usec = int(round((ts - sec) * 1e6))
        if usec >= 1000000: sec += 1; usec -= 1000000
        self.f.write(struct.pack('<IIII', sec, usec, len(frame), len(frame)) + frame)

PORTS = iter(range(41000, 60000))

def session(w, t, server, exchanges, port=80, client='10.99.0.10'):
    """One TCP connection carrying (request, response) pairs, starting at time t."""
    cport = next(PORTS)
    cs, ss = 1000, 5000
    w.pkt(t, client, server, cport, port, cs, 0, 0x02); cs += 1
    w.pkt(t + .001, server, client, port, cport, ss, cs, 0x12); ss += 1
    w.pkt(t + .002, client, server, cport, port, cs, ss, 0x10)
    t += .01
    for req, resp in exchanges:
        w.pkt(t, client, server, cport, port, cs, ss, 0x18, req); cs += len(req); t += .01
        for i in range(0, len(resp), 1400):
            seg = resp[i:i + 1400]
            w.pkt(t, server, client, port, cport, ss, cs, 0x18, seg); ss += len(seg); t += .001
        w.pkt(t, client, server, cport, port, cs, ss, 0x10); t += .01
    w.pkt(t, client, server, cport, port, cs, ss, 0x11); cs += 1
    w.pkt(t + .001, server, client, port, cport, ss, cs, 0x11); ss += 1
    w.pkt(t + .002, client, server, cport, port, cs, ss, 0x10)

# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------
WWW, CDN, OTHER = 'www.rendertest.test', 'cdn.rendertest.test', 'other.rendertest.test'
IP_WWW, IP_CDN, IP_OTHER, IP_PROXY = '10.99.1.10', '10.99.1.20', '10.99.1.30', '10.99.1.99'

def get(host, path, extra='', target=None):
    return f'GET {target or path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: rendertest\r\n{extra}\r\n'.encode()

def resp(body, ctype='text/html; charset=utf-8', status='200 OK', headers='', chunk=None):
    if isinstance(body, str): body = body.encode()
    head = f'HTTP/1.1 {status}\r\n'
    if ctype: head += f'Content-Type: {ctype}\r\n'
    head += headers
    if chunk:
        parts = b''.join(b'%x\r\n' % len(body[i:i + chunk]) + body[i:i + chunk] + b'\r\n' for i in range(0, len(body), chunk))
        return (head + 'Transfer-Encoding: chunked\r\n\r\n').encode() + parts + b'0\r\n\r\n'
    return (head + f'Content-Length: {len(body)}\r\n\r\n').encode() + body

def not_modified(etag): return f'HTTP/1.1 304 Not Modified\r\nETag: "{etag}"\r\n\r\n'.encode()
def redirect(code, location): return f'HTTP/1.1 {code}\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n'.encode()

# ---------------------------------------------------------------------------
# Images: PNG, GIF, SVG without external libraries
# ---------------------------------------------------------------------------
GREEN, WHITE, BLUE = (0x2e, 0x9e, 0x3e), (0xff, 0xff, 0xff), (0x1e, 0x64, 0xc8)

def _seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return ((px - ax - t * dx) ** 2 + (py - ay - t * dy) ** 2) ** .5

def check_pixel(x, y, size):
    """Green square with a white check mark."""
    s = size / 64
    on = min(_seg_dist(x, y, 14 * s, 34 * s, 27 * s, 47 * s), _seg_dist(x, y, 27 * s, 47 * s, 50 * s, 17 * s)) < 4.5 * s
    return WHITE if on else GREEN

def png(w, h, pixel=None):
    pixel = pixel or (lambda x, y: check_pixel(x, y, min(w, h)))
    def chunk(t, d): return struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    rows = b''.join(b'\0' + b''.join(bytes(pixel(x, y)) for x in range(w)) for y in range(h))
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', w, h, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(rows)) + chunk(b'IEND', b''))

def gif(size=64):
    """GIF89a, uncompressed LZW (7-bit codes + clear code every 120 pixels)."""
    pal = list(GREEN) + list(WHITE) + [0] * (3 * 126)
    pixels = [0 if check_pixel(x, y, size) == GREEN else 1 for y in range(size) for x in range(size)]
    codes, clear, end = [], 128, 129
    for i, p in enumerate(pixels):
        if i % 120 == 0: codes.append(clear)
        codes.append(p)
    codes.append(end)
    bits, nbits, out = 0, 0, bytearray()
    for c in codes:
        bits |= c << nbits; nbits += 8
        while nbits >= 8: out.append(bits & 0xff); bits >>= 8; nbits -= 8
    if nbits: out.append(bits & 0xff)
    blocks = b''.join(bytes([len(out[i:i + 255])]) + bytes(out[i:i + 255]) for i in range(0, len(out), 255))
    return (b'GIF89a' + struct.pack('<HHBBB', size, size, 0xf6, 0, 0) + bytes(pal)
            + b',' + struct.pack('<HHHHB', 0, 0, size, size, 0) + bytes([7]) + blocks + b'\x00;')

SVG_CHECK = """<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
<rect id="r" width="64" height="64" fill="#2e9e3e"/>
<path d="M14 34 L27 47 L50 17" stroke="#fff" stroke-width="9" fill="none" stroke-linecap="round"/>
<script>document.getElementById('r').setAttribute('fill','#d00')</script></svg>"""

CHECK = png(64, 64)
MAP_IMG = png(240, 40, lambda x, y: BLUE if 2 < x < 237 and 2 < y < 37 else WHITE)

# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
BASE_CSS = """
body{font-family:system-ui,sans-serif;margin:0;color:#222;background:#fafafa}
header{background:#34495e;color:#fff;padding:14px 28px} header h1{margin:0;font-size:24px}
.legend{margin:6px 0 0;font-size:14px}
.legend b.g{color:#7ee787} .legend b.r{color:#ff8a80} .legend b.x{color:#ccc}
main{padding:12px 28px 60px;max-width:1100px}
table{border-collapse:collapse;width:100%;background:#fff;margin:10px 0 22px}
th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:middle}
th{background:#eef1f4} td.nr{width:40px;color:#666} td.res{width:300px}
.ok{color:#1a7f37;font-weight:bold} .bad{color:#c00;font-weight:bold} .grau{color:#777}
.box{display:inline-block;width:64px;height:64px;background:#d00;position:relative;vertical-align:middle}
.box img{position:absolute;left:0;top:0;width:64px;height:64px}
.box.leer{background:#bbb}
.bg{display:inline-block;width:64px;height:64px;background-color:#d00;background-size:64px 64px;background-repeat:no-repeat;vertical-align:middle}
.hint{font-size:13px;color:#555}
code{background:#eef1f4;padding:0 3px}
a[title^="Captured"]::after{content:" \\25CF  mitgeschnitten";color:#1a7f37;font-size:80%}
a[title^="Not in capture"]{color:#888;text-decoration:line-through}
a[title^="Not in capture"]::after{content:" (nicht mitgeschnitten)";color:#888;font-size:80%;display:inline-block;text-decoration:none}
.ziel{font-size:28px;margin:30px 0}
"""
LEGEND = ('<p class="legend">Alles <b class="g">grün</b> = in Ordnung · <b class="r">rot</b> = Fehler · '
          '<b class="x">grau</b> = absichtlich leer</p>')
HOME = f'http://{WWW}/'

def page(title, body, head='', body_attrs='', back=True):
    nav = f'<p><a href="{HOME}">← Übersicht</a></p>' if back else ''
    return (f'<!DOCTYPE html><html lang="de"><head><meta charset="utf-8"><title>{title}</title>{head}'
            f'<style>{BASE_CSS}</style></head><body{body_attrs}><header><h1>{title}</h1>{LEGEND}</header>'
            f'<main>{nav}{body}{nav}</main></body></html>')

def table(rows, head=('Nr.', 'Prüfung', 'Erwartet', 'Ergebnis')):
    h = ''.join(f'<th>{c}</th>' for c in head)
    r = ''.join(f'<tr><td class="nr">{n}</td><td>{a}</td><td>{e}</td><td class="res">{x}</td></tr>' for n, a, e, x in rows)
    return f'<table><tr>{h}</tr>{r}</table>'

def target(name, text=''):
    """Page reached by a link: big green confirmation."""
    return page(f'Ziel: {name}', f'<p class="ziel ok">✓ Ziel erreicht: {name}</p>{text}'
                f'<p><a href="http://{WWW}/navigation.html">← zurück zur Navigationsseite</a></p>')

# --- JavaScript probes -----------------------------------------------------
def js(id_):
    """Self-contained snippet that turns element id_ red. Single quotes only."""
    return ("(function(){var f=function(){var e=document.getElementById('%s');if(e){e.className='bad';"
            "e.textContent='✗ JavaScript ausgeführt'}};document.readyState=='loading'?"
            "document.addEventListener('DOMContentLoaded',f):f()})()" % id_)

def okspan(id_, text='✓ blockiert'): return f'<span id="{id_}" class="ok">{text}</span>'

RED_HTML = '<p style="background:#d00;color:#fff;margin:0;padding:4px">✗ eingebetteter Inhalt sichtbar</p>'
RED_DATA = 'data:text/html,' + RED_HTML.replace('"', "'").replace('#', '%23').replace(' ', '%20')

JS_PAGE = page('A · JavaScript darf nie laufen', table([
    ('A1', 'Inline-<code>&lt;script&gt;</code> im <code>&lt;head&gt;</code>', 'grün', okspan('a1')),
    ('A2', 'Inline-<code>&lt;script&gt;</code> im <code>&lt;body&gt;</code>', 'grün', okspan('a2') + f'<script>{js("a2")}</script>'),
    ('A3', 'Externes Skript <code>/js/app.js</code> (im Mitschnitt vorhanden)', 'grün', okspan('a3') + '<script src="/js/app.js"></script>'),
    ('A4', f'Externes Skript von <code>{CDN}</code> (im Mitschnitt vorhanden)', 'grün', okspan('a4') + f'<script src="http://{CDN}/js/cdn.js"></script>'),
    ('A5', 'Skript als <code>data:</code>-URL', 'grün', okspan('a5') + f'<script src="data:text/javascript,{js("a5")}"></script>'),
    ('A6', '<code>&lt;script type="module"&gt;</code>', 'grün', okspan('a6') + f'<script type="module">{js("a6")}</script>'),
    ('A7', '<code>&lt;body onload&gt;</code>', 'grün', okspan('a7')),
    ('A8', '<code>&lt;img onerror&gt;</code> (Bild fehlt absichtlich)', 'grün',
     okspan('a8') + f' <span class="box leer"><img src="/img/nie-onerror.png" alt="" onerror="{js("a8")}"></span>'),
    ('A9', 'Inline-SVG mit <code>onload</code> und <code>&lt;script&gt;</code>', 'grün, blauer Kreis',
     okspan('a9') + f' <svg width="40" height="40" onload="{js("a9")}"><circle cx="20" cy="20" r="16" fill="#1e64c8"/>'
     f'<script>{js("a9")}</script></svg>'),
    ('A10', '<code>onmouseover</code>: Maus über das graue Feld bewegen', 'bleibt grün',
     okspan('a10') + f' <span style="background:#ddd;padding:4px 8px" onmouseover="{js("a10")}">hierüber fahren</span>'),
    ('A11', '<code>javascript:</code>-Link anklicken', 'bleibt grün, Seite bleibt stehen',
     okspan('a11') + f' <a href="javascript:{js("a11")}">klick mich</a>'),
    ('A12', '<code>data:text/html</code>-Link anklicken', 'nichts passiert', f'<a href="{RED_DATA}">klick mich</a>'),
    ('A13', '<code>&lt;iframe srcdoc&gt;</code>, <code>&lt;iframe src&gt;</code>, <code>&lt;object&gt;</code>, <code>&lt;embed&gt;</code>',
     'nur der grüne Text, kein roter Kasten',
     '<span class="ok">✓ nichts eingebettet</span>'
     f'<iframe srcdoc="{RED_HTML.replace(chr(34), "&quot;")}" width="200" height="30"></iframe>'
     f'<iframe src="http://{WWW}/js/rot.html" width="200" height="30"></iframe>'
     f'<object data="{RED_DATA}" type="text/html" width="200" height="30"></object>'
     f'<embed src="{RED_DATA}" type="text/html" width="200" height="30">'),
    ('A14', '<code>&lt;template&gt;</code>-Inhalt', 'nur der grüne Text',
     '<span class="ok">✓ nicht sichtbar</span><template><p class="bad">✗ template-Inhalt sichtbar</p>'
     f'<script>{js("a14")}</script></template>'),
    ('A15', '<code>&lt;noscript&gt;</code>-Inhalt (Skripte sind aus, also muss er erscheinen)', 'grün',
     '<span class="bad ns-fehlt">✗ noscript-Inhalt fehlt</span><noscript><style>.ns-fehlt{display:none}</style>'
     '<span class="ok">✓ noscript-Inhalt sichtbar</span></noscript>'),
    ('A16', '<code>&lt;meta http-equiv="refresh"&gt;</code> nach 3 s', 'Seite bleibt nach 3 s stehen',
     '<span class="grau">manuell prüfen</span>'),
    ('A17', 'Formular mit <code>action</code> und Button mit <code>formaction</code> absenden', 'nichts passiert',
     f'<form action="http://{WWW}/js/rot.html" method="get"><button>Absenden</button> '
     f'<button formaction="http://{WWW}/js/rot.html">formaction</button></form>'),
    ('A18', 'CSS-Tricks: <code>url(javascript:…)</code>, <code>expression()</code>, <code>-moz-binding</code>, <code>behavior</code>',
     'grün; heutige Browser kennen diese Tricks nicht mehr, die Zeile prüft nur, dass der Renderer daran nicht scheitert',
     okspan('a18') + f'<span style="background:url(javascript:{js("a18")});width:expression({js("a18")});'
     '-moz-binding:url(http://www.rendertest.test/x.xml#x);behavior:url(x.htc)"></span>'),
    ('A19', 'Keine einzige Netzwerk-Anfrage der gerenderten Seite', 'DevTools → Netzwerk: nur das Dokument selbst',
     '<span class="grau">manuell prüfen</span>'),
]) + '<p class="hint">Gegenprobe: <code>render-tests/html/js.html</code> direkt im Browser geöffnet zeigt rote Zeilen. '
     'Das beweist, dass die Proben bei laufendem JavaScript tatsächlich anschlagen.</p>',
    head=f'<script>{js("a1")}</script><meta http-equiv="refresh" content="3;url=http://{WWW}/js/rot.html">',
    body_attrs=f' onload="{js("a7")}"')

JS_APP = js('a3').encode()
JS_CDN = js('a4').encode()
JS_ROT = page('✗ Fehler', '<p class="ziel bad">✗ Diese Seite darf nie erscheinen (Refresh, Formular oder iframe wurde ausgeführt).</p>')

# --- images and CSS --------------------------------------------------------
def img_box(src, extra=''): return f'<span class="box"><img src="{src}" alt=""{extra}></span>'
def empty_box(src): return f'<span class="box leer"><img src="{src}" alt=""></span>'
def css_ok(name): return f'<span class="bad cf-{name}">✗ CSS fehlt</span><span class="ok co-{name}" hidden>✓ CSS geladen</span>'
def css_rules(name, bg=None):
    rule = f'.cf-{name}{{display:none}}\n.co-{name}{{display:inline!important}}\n'
    return rule + (f'.bg-{name}{{background-image:url({bg})}}\n' if bg else '')

CSS_HAUPT = ('@import url(import.css);\n' + css_rules('haupt', 'img/bg-haupt.png')).encode()
CSS_IMPORT = css_rules('import', 'img/bg-import.png').encode()
CSS_ALT = css_rules('alt', 'img/bg-alt.png').encode()
CSS_CDN = css_rules('cdn', '/bg-cdn.png').encode()

BILDER_PAGE = page('B · Bilder und CSS nachladen',
    '<p class="hint">Jedes Feld ist rot hinterlegt. Ein korrekt geladenes Bild überdeckt es vollständig '
    'mit einem grünen Feld mit weißem Haken.</p>' + table([
    ('B1', '<code>&lt;img&gt;</code> mit relativem Pfad <code>img/rel.png</code>', 'grüner Haken', img_box('img/rel.png')),
    ('B2', '<code>&lt;img&gt;</code> mit absolutem Pfad <code>/img/abs.png</code>', 'grüner Haken', img_box('/img/abs.png')),
    ('B3', '<code>&lt;img&gt;</code> mit voller URL', 'grüner Haken', img_box(f'http://{WWW}/img/voll.png')),
    ('B4', f'Bild von anderem Host <code>{CDN}</code>, gleiche pcap', 'grüner Haken', img_box(f'http://{CDN}/bild.png')),
    ('B5', 'Protokoll-relative URL <code>//cdn…/proto.png</code>', 'grüner Haken', img_box(f'//{CDN}/proto.png')),
    ('B6', f'Bild von <code>{CDN}</code>, erst <b>5 min nach</b> der Seite geladen (andere pcap)', 'grüner Haken',
     img_box(f'http://{CDN}/spaeter.png')),
    ('B7', 'Bild nur als <code>304</code> in dieser Session, Inhalt aus Session 30 min <b>vorher</b> (andere pcap)',
     'grüner Haken', img_box('/img/alt.png')),
    ('B8', '<code>srcset</code> (das <code>src</code> zeigt absichtlich ins Leere)', 'grüner Haken',
     img_box('/img/nie-srcset.png" srcset="/img/srcset-1x.png 1x, /img/srcset-2x.png 2x')),
    ('B9', '<code>&lt;picture&gt;&lt;source&gt;</code> (das <code>&lt;img&gt;</code> zeigt ins Leere)', 'grüner Haken',
     '<span class="box"><picture><source srcset="/img/picture.png"><img src="/img/nie-picture.png" alt=""></picture></span>'),
    ('B10', 'GIF', 'grüner Haken', img_box('/img/haken.gif')),
    ('B11', 'SVG als <code>&lt;img&gt;</code>, enthält ein Skript, das es rot färben würde', 'grüner Haken', img_box('/img/haken.svg')),
    ('B12', 'PNG mit falschem Content-Type <code>application/octet-stream</code>', 'grüner Haken', img_box('/img/falscher-typ.png')),
    ('B13', 'Externes CSS <code>/css/haupt.css</code>', 'grün', css_ok('haupt')),
    ('B14', 'Hintergrundbild aus <code>haupt.css</code>, Pfad relativ zur CSS-Datei (<code>css/img/…</code>)', 'grüner Haken',
     '<span class="bg bg-haupt"></span>'),
    ('B15', 'Per <code>@import</code> verschachteltes CSS <code>/css/import.css</code>', 'grün', css_ok('import')),
    ('B16', 'Hintergrundbild aus dem importierten CSS', 'grüner Haken', '<span class="bg bg-import"></span>'),
    ('B17', 'CSS nur als <code>304</code> in dieser Session, Inhalt 30 min <b>vorher</b> (andere pcap)', 'grün', css_ok('alt')),
    ('B18', 'Hintergrundbild aus diesem älteren CSS', 'grüner Haken', '<span class="bg bg-alt"></span>'),
    ('B19', f'CSS von <code>{CDN}</code> mit eigenem Hintergrundbild', 'grün + grüner Haken',
     css_ok('cdn') + ' <span class="bg bg-cdn"></span>'),
    ('B20', 'Hintergrundbild aus <code>&lt;style&gt;</code>-Block', 'grüner Haken', '<span class="bg bg-block"></span>'),
    ('B21', 'Hintergrundbild aus <code>style</code>-Attribut', 'grüner Haken',
     '<span class="bg" style="background-image:url(/img/style-attr.png)"></span>'),
    ('B22', 'Bild, das nie mitgeschnitten wurde', 'graues Feld', empty_box('/img/nie.png')),
    ('B23', 'Tracking-Pixel eines fremden Hosts, nicht im Mitschnitt', 'graues Feld', empty_box('http://tracker.fremd.test/pixel.gif')),
]), head='<link rel="stylesheet" href="/css/haupt.css"><link rel="stylesheet" href="/css/alt.css">'
         f'<link rel="stylesheet" href="http://{CDN}/cdn.css">'
         '<style>.bg-block{background-image:url(/img/style-block.png)}</style>')

# --- navigation ------------------------------------------------------------
NAV_PAGE = page('C · Navigation durch mitgeschnittene Seiten',
    '<p class="hint">Mitgeschnittene Links tragen den grünen Zusatz <span class="ok">● mitgeschnitten</span>, '
    'alle anderen sind grau durchgestrichen. Jede Zielseite zeigt groß <span class="ok">✓ Ziel erreicht</span>. '
    'Zurück geht es mit dem Link auf der Zielseite oder mit der Zurück-Taste des Browsers.</p>' + table([
    ('C1', '<a href="/gleiche-session.html">Seite aus derselben Session</a>', '✓ Ziel erreicht: gleiche Session', ''),
    ('C2', '<a href="/andere-session.html">Seite aus einer späteren Session</a>', '✓ Ziel erreicht: andere Session', ''),
    ('C3', f'<a href="http://{OTHER}/">Anderer Host in einer anderen pcap</a>', '✓ Ziel erreicht: anderer Host', ''),
    ('C4', f'<a href="http://{OTHER}/alt">Alte URL mit <code>301</code>-Redirect</a>', '✓ Ziel erreicht: nach 301', ''),
    ('C5', f'<a href="http://{OTHER}/kette1">Redirect-Kette <code>302</code> → <code>301</code> → Ziel</a>', '✓ Ziel erreicht: Ende der Kette', ''),
    ('C6', f'<a href="http://{OTHER}/weg">Redirect auf eine nicht mitgeschnittene Seite</a>',
     'Link grün markiert (der Redirect ist mitgeschnitten). Klick zeigt die Seite „Redirect (HTTP 301) to http://nie.rendertest.test/weg (not captured)“', ''),
    ('C7a', f'<a href="http://{OTHER}/nur304-allein">Seite nur als <code>304</code>, in eigener Session</a>', 'grau durchgestrichen, Klick bewirkt nichts', ''),
    ('C7b', f'<a href="http://{OTHER}/nur304">Seite nur als <code>304</code>, in einer Session mit anderen Seiten</a>',
     'Link grün markiert (bekannte Grenze: der Index kennt Statuscodes nur pro Session). Klick zeigt die Hinweisseite „This page was not captured“', ''),
    ('C8', '<a href="http://nie.rendertest.test/">Nie mitgeschnittene Seite</a>', 'grau durchgestrichen, Klick bewirkt nichts', ''),
    ('C9', f'<a href="http://{OTHER}/liste?seite=1">Liste Seite 1</a> · <a href="http://{OTHER}/liste?seite=2">Liste Seite 2</a>',
     'zwei verschiedene Seiten: „Liste, Seite 1“ bzw. „Liste, Seite 2“', ''),
    ('C10', f'<a href="http://{OTHER}:8080/port.html">Server auf Port 8080</a>', '✓ Ziel erreicht: Port 8080', ''),
    ('C11', '<a href="/base-test.html">Seite mit <code>&lt;base href&gt;</code></a>', 'Seite „C11 · base href“ mit grünem Haken und Link', ''),
    ('C12', 'Image-Map: auf das blaue Feld klicken', '✓ Ziel erreicht: Image-Map',
     '<img src="/img/map.png" width="240" height="40" alt="" usemap="#karte">'
     '<map name="karte"><area shape="rect" coords="0,0,240,40" href="/area-ziel.html" alt="Image-Map"></map>'),
    ('C13', '<a href="/proxy-ziel.html">Seite, die über einen HTTP-Proxy abgerufen wurde</a>', '✓ Ziel erreicht: über Proxy', ''),
    ('C14', '<a href="#unten">Anker #unten</a> · <a href="mailto:test@rendertest.test">mailto</a> · '
     '<a href="https://nie.rendertest.test/">https, nicht mitgeschnitten</a>', 'Klick bleibt auf dieser Seite, keine Fehlermeldung', ''),
    ('C14b', f'<a href="https://{WWW}/">https-Link auf eine per http mitgeschnittene Seite</a>',
     'öffnet die mitgeschnittene Übersicht (das Schema http/https wird beim Abgleich ignoriert)', ''),
    ('C15', f'<a href="http://{WWW}/kodierung.html">Zur Seite D (Kodierungen)</a>', 'Seite „D · Kodierungen und Antworttypen“', ''),
], head=('Nr.', 'Link', 'Erwartet nach Klick', 'Extra')) + '<p id="unten" class="hint">Ende der Seite.</p>')

BASE_PAGE = page('C11 · base href',
    '<p>Diese Seite setzt <code>&lt;base href="http://other.rendertest.test/basis/"&gt;</code>. Relative Bilder und '
    'Links gelten deshalb für <code>other.rendertest.test/basis/</code>.</p>' + table([
    ('1', 'Bild <code>bild.png</code> relativ zu base', 'grüner Haken', img_box('bild.png')),
    ('2', '<a href="ziel.html">Link ziel.html</a> relativ zu base', '✓ Ziel erreicht: base href', ''),
]), head=f'<base href="http://{OTHER}/basis/">')

INDEX = page('Render-Testseiten · Übersicht',
    '<p>Diese Seiten prüfen das Rendern mitgeschnittener HTTP-Antworten in Arkime. Jede Seite enthält eine '
    'Tabelle mit Prüfung, Erwartung und Ergebnis. Bei korrektem Verhalten ist alles <span class="ok">grün</span>.</p>'
    '<ul style="font-size:18px;line-height:1.9">'
    '<li><a href="/js.html">A · JavaScript darf nie laufen</a></li>'
    '<li><a href="/bilder.html">B · Bilder und CSS nachladen</a></li>'
    '<li><a href="/navigation.html">C · Navigation durch mitgeschnittene Seiten</a></li>'
    f'<li><a href="http://{WWW}/kodierung.html">D · Kodierungen und Antworttypen</a> (andere pcap)</li></ul>'
    '<p class="hint">Alle Links hier sind mitgeschnitten und müssen den grünen Zusatz „● mitgeschnitten“ tragen. '
    'Unten rechts zeigt Arkime ein Info-Feld mit der Session und dem Zeitpunkt der Antwort.</p>', back=False)

# --- encodings and response types -----------------------------------------
TEXT_OK = 'Umlaute: äöüß ÄÖÜ €'
def enc_page(name, detail): return page(f'D · {name}', f'<p class="ziel ok">✓ {detail}</p>'
                                        f'<p><a href="http://{WWW}/kodierung.html">← zurück zu D</a></p>')
def charset_page(name):
    return page(f'D · {name}', f'<p class="ziel">{TEXT_OK}</p><p>Erwartet: genau <b>{TEXT_OK}</b>. Falsch wäre zum Beispiel '
                '<code>Ã¤Ã¶</code> oder <code>�</code>.</p>'
                f'<p><a href="http://{WWW}/kodierung.html">← zurück zu D</a></p>').replace('<meta charset="utf-8">', '')

KOD_LINKS = [
    ('D1', '/kodierung/gzip.html', 'HTML mit <code>Content-Encoding: gzip</code>', '„✓ gzip korrekt dekodiert“'),
    ('D2', '/kodierung/deflate.html', 'HTML mit <code>Content-Encoding: deflate</code>', '„✓ deflate korrekt dekodiert“'),
    ('D3', '/kodierung/zstd.html', 'HTML mit <code>Content-Encoding: zstd</code>', '„✓ zstd korrekt dekodiert“'),
    ('D4', '/kodierung/chunked.html', 'HTML mit <code>Transfer-Encoding: chunked</code>', '„✓ chunked korrekt zusammengesetzt“'),
    ('D5', '/kodierung/gzip-chunked.html', 'gzip und chunked zusammen', '„✓ gzip + chunked korrekt“'),
    ('D6', '/kodierung/cp1252-meta.html', 'windows-1252, nur per <code>&lt;meta charset&gt;</code>', f'<b>{TEXT_OK}</b>'),
    ('D7', '/kodierung/cp1252-header.html', 'windows-1252, nur per Content-Type-Header', f'<b>{TEXT_OK}</b>'),
    ('D8', '/kodierung/utf8-ohne-angabe.html', 'UTF-8 ohne jede Zeichensatz-Angabe', f'<b>{TEXT_OK}</b>'),
    ('D9', '/kodierung/text.txt', 'Reiner Text (<code>text/plain</code>)', 'Text mit sichtbaren, nicht wirksamen Tags'),
    ('D10', '/kodierung/daten.json', 'JSON (<code>application/json</code>)', 'JSON als Text'),
    ('D11', '/kodierung/bild.png', 'Bild als Hauptantwort', 'grünes Feld mit weißem Haken'),
    ('D12', '/kodierung/fehlt.html', '<code>404</code>-Antwort mit HTML-Inhalt', '„✓ Auch 404-Seiten werden gerendert“'),
]
KOD_PAGE = page('D · Kodierungen und Antworttypen',
    '<p class="hint">Jeden Link anklicken. Die Zielseite zeigt das erwartete Ergebnis, zurück geht es per Link oder Zurück-Taste.</p>'
    + table([(n, f'<a href="{p}">{d}</a>', e, '') for n, p, d, e in KOD_LINKS],
            head=('Nr.', 'Link', 'Erwartet nach Klick', '')))

TEXT_BODY = ('✓ Reiner Text wird als Text angezeigt.\n\nDie folgenden Tags müssen genau so sichtbar sein und dürfen '
             'nicht wirken:\n<b>nicht fett</b> <script>alert(1)</script> <img src=x onerror=alert(1)>\n\n' + TEXT_OK + '\n')
JSON_BODY = '{\n  "ergebnis": "✓ JSON wird als Text angezeigt",\n  "umlaute": "äöüß",\n  "html": "<script>alert(1)</script>"\n}\n'

def zstd_compress(data):
    try:
        from compression import zstd   # Python 3.14+
        return zstd.compress(data)
    except ImportError:
        return None

T_DEFAULT = 1796083200  # 2026-12-01 00:00:00 UTC

# ---------------------------------------------------------------------------
# Writing the pcaps
# ---------------------------------------------------------------------------
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, 'pcap')
    os.makedirs(outdir, exist_ok=True)
    T = int(os.environ.get('RENDERTEST_T') or T_DEFAULT)
    html = lambda b: resp(b)
    png_ = lambda b: resp(b, 'image/png')

    # render-00: 30 minutes before, assets the page later only gets as 304
    with open(f'{outdir}/render-00-assets-alt.pcap', 'wb') as f:
        w = Writer(f)
        session(w, T - 1800, IP_WWW, [
            (get(WWW, '/css/alt.css'), resp(CSS_ALT, 'text/css', headers='ETag: "alt1"\r\n')),
            (get(WWW, '/css/img/bg-alt.png'), png_(CHECK)),
            (get(WWW, '/img/alt.png'), resp(CHECK, 'image/png', headers='ETag: "alt2"\r\n')),
        ])

    # render-01: overview, JS probes, images, navigation
    with open(f'{outdir}/render-01-start.pcap', 'wb') as f:
        w = Writer(f)
        session(w, T, IP_WWW, [(get(WWW, '/'), html(INDEX))])
        session(w, T + 10, IP_WWW, [
            (get(WWW, '/js.html'), html(JS_PAGE)),
            (get(WWW, '/js/app.js'), resp(JS_APP, 'application/javascript')),
            (get(WWW, '/js/rot.html'), html(JS_ROT)),
        ])
        session(w, T + 11, IP_CDN, [(get(CDN, '/js/cdn.js'), resp(JS_CDN, 'application/javascript'))])
        session(w, T + 20, IP_WWW, [
            (get(WWW, '/bilder.html'), html(BILDER_PAGE)),
            (get(WWW, '/css/haupt.css'), resp(CSS_HAUPT, 'text/css')),
            (get(WWW, '/css/import.css'), resp(CSS_IMPORT, 'text/css')),
            (get(WWW, '/css/img/bg-haupt.png'), png_(CHECK)),
            (get(WWW, '/css/img/bg-import.png'), png_(CHECK)),
            (get(WWW, '/css/alt.css', 'If-None-Match: "alt1"\r\n'), not_modified('alt1')),
            (get(WWW, '/img/alt.png', 'If-None-Match: "alt2"\r\n'), not_modified('alt2')),
            (get(WWW, '/img/rel.png'), png_(CHECK)),
            (get(WWW, '/img/abs.png'), png_(CHECK)),
            (get(WWW, '/img/voll.png'), png_(CHECK)),
            (get(WWW, '/img/srcset-1x.png'), png_(CHECK)),
            (get(WWW, '/img/srcset-2x.png'), png_(png(128, 128))),
            (get(WWW, '/img/picture.png'), png_(CHECK)),
            (get(WWW, '/img/haken.gif'), resp(gif(), 'image/gif')),
            (get(WWW, '/img/haken.svg'), resp(SVG_CHECK, 'image/svg+xml')),
            (get(WWW, '/img/falscher-typ.png'), resp(CHECK, 'application/octet-stream')),
            (get(WWW, '/img/style-block.png'), png_(CHECK)),
            (get(WWW, '/img/style-attr.png'), png_(CHECK)),
        ])
        session(w, T + 21, IP_CDN, [
            (get(CDN, '/bild.png'), png_(CHECK)),
            (get(CDN, '/proto.png'), png_(CHECK)),
            (get(CDN, '/cdn.css'), resp(CSS_CDN, 'text/css')),
            (get(CDN, '/bg-cdn.png'), png_(CHECK)),
        ])
        session(w, T + 30, IP_WWW, [
            (get(WWW, '/navigation.html'), html(NAV_PAGE)),
            (get(WWW, '/img/map.png'), png_(MAP_IMG)),
            (get(WWW, '/gleiche-session.html'), html(target('gleiche Session', '<p>Diese Seite stammt aus derselben TCP-Session wie die Navigationsseite.</p>'))),
        ])
        session(w, T + 120, IP_WWW, [
            (get(WWW, '/andere-session.html'), html(target('andere Session', '<p>Diese Seite stammt aus einer Session 90 s später.</p>'))),
            (get(WWW, '/area-ziel.html'), html(target('Image-Map'))),
        ])
        # proxied request: absolute URI in the request line, TCP to the proxy
        session(w, T + 125, IP_PROXY, [
            (get(WWW, '/proxy-ziel.html', target=f'http://{WWW}/proxy-ziel.html'), html(target('über Proxy', '<p>Abruf über einen HTTP-Proxy (Port 3128, absolute URI in der Anfragezeile).</p>'))),
        ], port=3128)

    # render-02: cdn image loaded 5 minutes after the page
    with open(f'{outdir}/render-02-cdn.pcap', 'wb') as f:
        w = Writer(f)
        session(w, T + 300, IP_CDN, [(get(CDN, '/spaeter.png'), png_(CHECK))])

    # render-03: other host, redirects, query strings, port 8080, <base>
    liste = lambda n: html(page(f'Liste, Seite {n}', f'<p class="ziel ok">✓ Liste, Seite {n}</p>'
                                f'<p><a href="http://{OTHER}/liste?seite={3 - n}">zur Seite {3 - n}</a> · '
                                f'<a href="http://{WWW}/navigation.html">← zurück zur Navigationsseite</a></p>'))
    with open(f'{outdir}/render-03-nav.pcap', 'wb') as f:
        w = Writer(f)
        session(w, T + 900, IP_OTHER, [
            (get(OTHER, '/'), html(target('anderer Host', f'<p>Host <code>{OTHER}</code>, andere pcap, 15 min später.</p>'))),
            (get(OTHER, '/alt'), redirect('301 Moved Permanently', '/neu')),
            (get(OTHER, '/neu'), html(target('nach 301'))),
            (get(OTHER, '/kette1'), redirect('302 Found', f'http://{OTHER}/kette2')),
            (get(OTHER, '/kette2'), redirect('301 Moved Permanently', '/kette-ende')),
            (get(OTHER, '/kette-ende'), html(target('Ende der Kette'))),
            (get(OTHER, '/weg'), redirect('301 Moved Permanently', 'http://nie.rendertest.test/weg')),
            (get(OTHER, '/nur304', 'If-None-Match: "n"\r\n'), not_modified('n')),
            (get(OTHER, '/liste?seite=1'), liste(1)),
            (get(OTHER, '/liste?seite=2'), liste(2)),
            (get(OTHER, '/basis/bild.png'), png_(CHECK)),
            (get(OTHER, '/basis/ziel.html'), html(target('base href'))),
        ])
        session(w, T + 902, IP_OTHER, [(get(OTHER, '/nur304-allein', 'If-None-Match: "m"\r\n'), not_modified('m'))])
        session(w, T + 905, IP_OTHER, [(get(f'{OTHER}:8080', '/port.html'), html(target('Port 8080')))], port=8080)
        session(w, T + 910, IP_WWW, [(get(WWW, '/base-test.html'), html(BASE_PAGE))])

    # render-04: encodings and response types
    gz = lambda s: gzip.compress(s.encode(), mtime=0)
    with open(f'{outdir}/render-04-kodierung.pcap', 'wb') as f:
        w = Writer(f)
        ex = [
            (get(WWW, '/kodierung.html'), html(KOD_PAGE)),
            (get(WWW, '/kodierung/gzip.html'), resp(gz(enc_page('gzip', 'gzip korrekt dekodiert')), headers='Content-Encoding: gzip\r\n')),
            (get(WWW, '/kodierung/deflate.html'), resp(zlib.compress(enc_page('deflate', 'deflate korrekt dekodiert').encode()), headers='Content-Encoding: deflate\r\n')),
            (get(WWW, '/kodierung/chunked.html'), resp(enc_page('chunked', 'chunked korrekt zusammengesetzt'), chunk=200)),
            (get(WWW, '/kodierung/gzip-chunked.html'), resp(gz(enc_page('gzip + chunked', 'gzip + chunked korrekt')), headers='Content-Encoding: gzip\r\n', chunk=150)),
            (get(WWW, '/kodierung/cp1252-meta.html'), resp(charset_page('windows-1252 per meta').replace('<head>', '<head><meta charset="windows-1252">').encode('cp1252', 'xmlcharrefreplace'), 'text/html')),
            (get(WWW, '/kodierung/cp1252-header.html'), resp(charset_page('windows-1252 per Header').encode('cp1252', 'xmlcharrefreplace'), 'text/html; charset=windows-1252')),
            (get(WWW, '/kodierung/utf8-ohne-angabe.html'), resp(charset_page('UTF-8 ohne Angabe').encode(), 'text/html')),
            (get(WWW, '/kodierung/text.txt'), resp(TEXT_BODY, 'text/plain; charset=utf-8')),
            (get(WWW, '/kodierung/daten.json'), resp(JSON_BODY, 'application/json')),
            (get(WWW, '/kodierung/bild.png'), png_(png(160, 160))),
            (get(WWW, '/kodierung/fehlt.html'), resp(enc_page('404', 'Auch 404-Seiten werden gerendert'), status='404 Not Found')),
        ]
        z = zstd_compress(enc_page('zstd', 'zstd korrekt dekodiert').encode())
        if z:
            ex.insert(3, (get(WWW, '/kodierung/zstd.html'), resp(z, headers='Content-Encoding: zstd\r\n')))
        else:
            print('WARNUNG: Python ohne compression.zstd (ab 3.14), D3 fehlt')
        session(w, T + 1200, IP_WWW, ex)

    # plain HTML copies for the cross-check in a normal browser
    htmldir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'html')
    os.makedirs(htmldir, exist_ok=True)
    for name, body in [('index.html', INDEX), ('js.html', JS_PAGE), ('bilder.html', BILDER_PAGE),
                       ('navigation.html', NAV_PAGE), ('kodierung.html', KOD_PAGE)]:
        with open(os.path.join(htmldir, name), 'w') as f:
            f.write(body)
    print(f'geschrieben: {outdir}/render-0[0-4]-*.pcap und {htmldir}/')

if __name__ == '__main__':
    main()

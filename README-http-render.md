# Arkime-Patch: HTTP-Antworten rendern (ohne JavaScript)

Basis ist Arkime **v6.9.3**. Der Patch liegt als Branch `http-render` in `arkime/` vor. Ältere Arkime-Versionen werden nicht unterstützt, der Code nutzt `Config.getBool`, `BuildQuery.userExpressionQuery` und `User.getTimeLimit`.

Patch-Datei erzeugen:

```sh
cd arkime && git diff v6.9.3 http-render > ../arkime-6.9.3-http-render.patch
```

## Funktion

- In der Session-Detailansicht (Pakete) erscheint neben jeder unverschlüsselten HTTP-Antwort mit Inhalt ein Button **Render**. Für 1xx, 204, 304, HEAD und CONNECT erscheint keiner.
- Der Button öffnet die Antwort in einem neuen Tab und stellt sie als Webseite dar. gzip, deflate, br, zstd und chunked werden dekodiert, der Zeichensatz wird erkannt, der Doctype (Quirks-Mode) bleibt erhalten.
- Stylesheets (auch `@import` und relative `url()`), Bilder (`src`, `srcset`, `background`, Lazy-Load-`data-src`) und Webfonts werden in dieser Reihenfolge gesucht:
  1. in derselben Session,
  2. in anderen mitgeschnittenen Sessions, über `http.uri`. Gesucht wird in einem Zeitfenster vor und kurz nach der Session, die zeitlich nächste Session gewinnt. Das deckt auch Ressourcen ab, die der Browser in der Session nur als `304` aus dem Cache bekommen hat. Sessions auf anderen Capture-Knoten werden über einen internen Endpunkt geholt.

  Alles wird als `data:`-URI eingebettet. Die gerenderte Seite stellt **keine einzige Netzwerkanfrage**, auch nicht an den echten Server (OPSEC).
- Bilder, Text, JSON und XML werden ebenfalls dargestellt, Text immer escaped in `<pre>`.
- **Surfen auf der gerenderten Seite:** Links (`<a>`, `<area>`), deren Ziel als `http.uri` in einer mitgeschnittenen Session vorkommt, öffnen direkt die gerenderte, mitgeschnittene Version des Ziels. Das gilt auch, wenn das Ziel aus einer anderen PCAP, einer anderen Session oder von einem anderen Capture-Knoten stammt.
  - Gewählt wird die zeitlich nächste Session mit echtem Inhalt.
  - Mitgeschnittene Redirects (3xx mit `Location`) werden verfolgt.
  - Der Zurück-Button des Browsers funktioniert.
  - Nicht mitgeschnittene Ziele bleiben `href="#"` mit dem Tooltip „Not in capture: …“. Damit führt kein Link je ins echte Internet.
  - Sessions, die nur mit `304`, `204` oder `1xx` geantwortet haben, zählen nicht als mitgeschnitten. Grenze: Enthält eine Session neben der `304` auch andere Seiten mit Inhalt, wird der Link als mitgeschnitten markiert; ein Klick zeigt dann „This page was not captured“.
  - Führt ein mitgeschnittener Redirect auf ein nicht mitgeschnittenes Ziel, zeigt die Seite „Redirect (HTTP 3xx) to … (not captured)“. Bei jeder 3xx-Antwort nennt das Info-Feld das Ziel, mitgeschnittene Ziele sind dort anklickbar.

## Sicherheit: kein JavaScript

Drei voneinander unabhängige Schichten:

1. **Allowlist-Sanitizer** (`sanitize-html`, bereits eine Abhängigkeit von Arkime). Entfernt werden:
   - `<script>`, alle `on*`-Handler, `javascript:`-URLs
   - iframe, object und embed, `<meta refresh>`, `<base>`
   - SVG-Skripte und Animationen
   - CSS-`expression()` und `-moz-binding`

   Links zeigen auf `#`, das Original-Ziel steht im Tooltip. Formulare werden ohne Ziel dargestellt.
2. **CSP-HTTP-Header** `sandbox; default-src 'none'; script-src 'none'; …`. Damit ist Scripting im Browser aus, und die Seite bekommt einen opaken Origin, sodass sie keinen Zugriff auf Arkime-Cookies oder die Arkime-API hat. Der Header wird *vor* dem Weiterleiten an andere Knoten gesetzt, weil Arkimes `proxyRequest` sonst nur den Content-Type durchreicht.
3. **Dieselbe CSP als `<meta>`-Tag** am Anfang des Dokuments.

Geprüft in Headless Chrome:
- Eine Testseite mit 15 XSS-/mXSS-Vektoren führt ohne Schutz JavaScript aus.
- Mit dem Patch läuft kein JavaScript und es gibt keinen Netzwerkzugriff.
- Das gilt auch, wenn man den Sanitizer weglässt und nur die CSP wirkt.

Nachschlagen in anderen Sessions beachtet die erzwungene Suchausdruck-Einschränkung (`forced expression`) und das Zeitlimit des Benutzers. Benutzer mit `hidePcap` bekommen weder Button noch Endpunkt.

## Installation

Aus dem Quellcode:

```sh
cd arkime && git apply /pfad/arkime-6.9.3-http-render.patch
```

In eine bestehende Paketinstallation (`/opt/arkime`). Hier werden nur die Laufzeitdateien gepatcht; die Vue-Änderung ist reines Button-Styling und nicht nötig:

```sh
cd /opt/arkime
sudo git apply --include='viewer/*.js' --include='viewer/views/*' /pfad/arkime-6.9.3-http-render.patch
sudo systemctl restart arkimeviewer
```

In Multi-Node-Setups muss der Patch auf **allen** Viewern installiert werden.

## Konfiguration (`[default]` in config.ini, alles optional)

| Einstellung | Standard | Bedeutung |
|---|---|---|
| `httpRender` | `true` | Feature an/aus (bei `false` geben die Endpunkte 404 zurück) |
| `httpRenderLookbackHours` | `168` | Wie weit zurück in anderen Sessions gesucht wird |
| `httpRenderLookaheadMinutes` | `60` | Wie weit nach der Session gesucht wird (parallele Verbindungen beim Seitenaufbau) |
| `httpRenderMaxSessions` | `30` | Max. Anzahl zusätzlich gelesener Sessions pro Darstellung |
| `httpRenderMaxResources` | `250` | Max. eingebettete Ressourcen |
| `httpRenderMaxMB` | `32` | Max. Gesamtgröße der eingebetteten Ressourcen |
| `httpRenderLinkWindowHours` | `168` | Zeitfenster (vor und nach der Session) für Link-Ziele |

## Geänderte Dateien

| Datei | Änderung |
|---|---|
| `viewer/httpRender.js` (neu) | Rendering, Ressourcensuche, Sanitizer, Endpunkte |
| `viewer/decode.js` | `ItemHTTPStream` hängt geparste Start-Zeile und Header an die Header-Items |
| `viewer/views/sessionPackets.pug` | Button |
| `viewer/apiSessions.js` | Button-URL an das Template übergeben |
| `viewer/viewer.js` | Routen `…/render/:n`, `…/link?u=` (Navigation) und die internen Knoten-Endpunkte `…/httpresources` und `…/httppages` |
| `viewer/vueapp/.../SessionDetail.vue` | Button-Styling |
| `tests/api-httpRender.t` (neu) | Regressionstest für Arkimes Perl-Testsuite (nicht ausgeführt, siehe unten) |

`tests/api-httpRender.t` braucht Arkimes Perl-Testumgebung und wurde hier nicht ausgeführt.

Automatischer End-to-End-Test: `live-test/test.sh --clean` startet OpenSearch, Arkime v6.9.3 mit dem gepatchten Viewer und Playwright in Docker Compose, liest die selbstprüfenden Testseiten aus `live-test/render-tests/pcap/` ein und prüft 39 Fälle: JavaScript-Proben, Bilder und CSS per Pixelvergleich, Navigation, Kodierungen, Sicherheits-Header und dass die gerenderte Seite keine einzige Anfrage stellt. Exit-Code 0 bedeutet bestanden, JUnit-Report in `live-test/results/`. Ohne `--clean` laufen die Tests gegen den Stack, in dem man auch selbst surft. Details zu den Testseiten in `live-test/render-tests/README.md`.

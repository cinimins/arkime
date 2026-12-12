# Render-Testseiten

Synthetische Mitschnitte zum Testen des Render-Buttons und der Navigation durch mitgeschnittene Seiten. Alle Hosts liegen unter der reservierten Domain `.test`, alle IPs in `10.99.0.0/16`.

## Einstieg

1. Im Ordner `live-test/`: `docker compose up -d` (erster Start) oder `./reload.sh` (alles leeren und neu importieren). Importiert werden `pcap/` und `render-tests/pcap/`.
2. http://localhost:8005/sessions?startTime=1796079600&stopTime=1796086800 öffnen (admin / admin). Das ist 1. 12. 2026, 00:00 UTC ± 1 Stunde und deckt alle Testdateien ab. Alternativ Zeitraum **All** (`?date=-1`).
3. Nach `http.uri == www.rendertest.test/` suchen, die Session aufklappen und neben der Antwort auf **Render** klicken.
4. Auf der Übersicht die Testseiten A bis D anklicken.

**Alles grün = in Ordnung, rot = Fehler, grau = absichtlich leer.** Jede Seite hat eine Tabelle mit Prüfung, Erwartung und Ergebnis. Zeilen mit „manuell prüfen“ beschreiben, worauf zu achten ist.

## Seiten

| Seite | Prüft |
|---|---|
| A · JavaScript | 19 Varianten, Skripte einzuschleusen: inline, extern (mitgeschnitten), `data:`, Module, Event-Handler, `javascript:`-Links, iframes/object/embed, `<template>`, Meta-Refresh, Formulare, CSS-Tricks. Zusätzlich muss der `<noscript>`-Inhalt sichtbar sein. |
| B · Bilder und CSS | 23 Fälle: `<img>` relativ, absolut, volle URL, anderer Host, protokoll-relativ, `srcset`, `<picture>`, GIF, SVG mit Skript, falscher Content-Type; externes CSS, `@import`, Hintergrundbilder aus CSS-Datei, `<style>` und `style`-Attribut; Inhalte nur als `304` (aus einer Session 30 min vorher) und Bilder, die erst 5 min nach der Seite geladen wurden. Nie mitgeschnittene Bilder bleiben grau. |
| C · Navigation | Links in dieselbe Session, eine spätere Session, einen anderen Host in einer anderen pcap; `301`, Redirect-Kette, Redirect ins Leere; reine `304`-Seiten; Query-Strings, Port 8080, `<base href>`, Image-Map, Proxy-Abruf, Anker, `mailto:`, `https:`. Mitgeschnittene Links tragen „● mitgeschnitten“, andere sind grau durchgestrichen. |
| D · Kodierungen | gzip, deflate, zstd, chunked, gzip + chunked, windows-1252 per Meta und per Header, UTF-8 ohne Angabe, `text/plain`, JSON, Bild als Hauptantwort, `404` mit HTML. |

Zusätzlich manuell prüfen: In den DevTools unter **Netzwerk** darf die gerenderte Seite außer dem Dokument selbst keine Anfrage stellen.

## Bekannte Grenze

**C7b:** Eine Seite, die nur als `304` vorliegt, aber in einer Session zusammen mit anderen Seiten steckt, wird als „mitgeschnitten“ markiert. Der Index kennt Statuscodes nur pro Session, nicht pro URL. Ein Klick zeigt dann die Hinweisseite „This page was not captured“.

## Dateien

Alle Dateien liegen in `render-tests/pcap/`. T ist fest 2026-12-01 00:00:00 UTC (Unix-Zeit 1796083200).

| Datei | Zeit | Inhalt |
|---|---|---|
| `render-00-assets-alt.pcap` | T − 30 min | CSS und Bild, die die Seite B später nur als `304` bekommt |
| `render-01-start.pcap` | T | Übersicht, Seiten A, B, C mit fast allen Bildern, Skripten und Zielseiten |
| `render-02-cdn.pcap` | T + 5 min | ein Bild von `cdn.rendertest.test`, nach der Seite geladen |
| `render-03-nav.pcap` | T + 15 min | `other.rendertest.test`: Redirects, `304`, Query-Strings, Port 8080, `<base>` |
| `render-04-kodierung.pcap` | T + 20 min | Seite D und ihre Antworten |

Neu erzeugen: `python3 render-tests/make-render-tests.py`. Das schreibt nach `render-tests/pcap/` und `render-tests/html/`, und bei unverändertem Skript sind die Dateien byte-identisch. Für D3 (zstd) ist Python 3.14 oder neuer nötig, sonst fehlt nur dieser Fall. Ein anderer Zeitpunkt geht mit `RENDERTEST_T=<Unix-Zeit>`, dann stimmt aber der Link oben nicht mehr.

## Automatischer Test

`./test.sh` (im Ordner `live-test/`) prüft dieselben Seiten mit Playwright in 39 Fällen, siehe [../README.md](../README.md).

## Gegenprobe

`render-tests/html/` enthält die Seiten als einfache HTML-Dateien. Öffnet man `html/js.html` direkt im Browser, laufen die Skripte und die Zeilen A1, A2 und A5 bis A10 werden rot. Das zeigt, dass die Proben tatsächlich anschlagen. A3 und A4 bleiben dort grün, weil die Skripte vom fiktiven Server über `file://` nicht ladbar sind.

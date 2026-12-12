# Live-Test: Arkime v6.9.3 mit http-render-Patch

Ein Docker-Compose-Stack zum Selbst-Surfen und für automatische Tests. Nur für lokale Tests bzw. CI: Benutzer `admin`/`admin`, OpenSearch 3 ohne Security-Plugin, alles nur an 127.0.0.1 gebunden.

## Surfen

```sh
docker compose up -d                          # OpenSearch + Arkime; importiert beim ersten Start ./pcap und ./render-tests/pcap
open 'http://localhost:8005/sessions?date=-1' # Login admin / admin (Digest-Auth), Zeitraum „All“
```

- Session öffnen, dann im Paketbereich auf **Render** neben einer HTTP-Antwort klicken.
- Zeitraum oben auf **All** stellen (`date=-1`). Alle Mitschnitte behalten ihre echten Zeitstempel, nichts wird verschoben.
- `./reload.sh` setzt den Stack zurück (`down -v`) und importiert beide Ordner neu.
- Weitere PCAP- oder pcapng-Dateien nachladen: Datei nach `./pcap` legen und `./import.sh pcap/datei.pcap` ausführen.

## Automatische Tests

```sh
./test.sh           # testet den laufenden Stack (startet ihn vorher, falls nötig)
./test.sh --clean   # für CI: frischer Stack, testen, danach alles inkl. Daten entfernen
```

Playwright prüft in 39 Fällen die Render-Testseiten: JavaScript-Proben, Bilder und CSS per Pixelvergleich, Navigation, Kodierungen, Sicherheits-Header und dass die gerenderte Seite keine einzige Anfrage stellt. Exit-Code 0 bedeutet bestanden. Ergebnisse in `results/`: `junit.xml`, `html/` (Playwright-Report) und `arkime.log`.

Andere Version oder Viewer-Quelle: `ARKIME_VERSION=v6.9.3 VIEWER_DIR=/pfad/zu/arkime/viewer ./test.sh --clean`. Ist Port 8005 belegt: `ARKIME_PORT=8015`.

## Ordner

| Pfad | Inhalt |
|---|---|
| `docker-compose.yml` | OpenSearch, Arkime mit gepatchtem Viewer, Testcontainer (Profil `test`) |
| `start.sh`, `config.ini` | Start im Arkime-Container: DB anlegen, Benutzer, pcaps einmalig importieren, Viewer |
| `pcap/` | eigene Mitschnitte zum Surfen (leer, wird von Git ignoriert) |
| `render-tests/` | synthetische, sich selbst prüfende Testseiten, fest auf den 1. 12. 2026 datiert: Generator, pcaps, HTML-Kopien. Einstieg und Erwartungen in [render-tests/README.md](render-tests/README.md) |
| `tests/` | Playwright-Tests |

Die gepatchten Viewer-Dateien werden direkt aus `../arkime/viewer` gemountet. Nach Codeänderungen reicht `docker compose restart arkime`.
Das vorgebaute Vue-Bundle im Image enthält das kleine Button-Styling aus `SessionDetail.vue` nicht. Der Button nutzt Bootstrap-Klassen und funktioniert trotzdem.

Alles entfernen, inklusive Daten: `docker compose down -v`

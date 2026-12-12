#!/bin/bash
# Import more pcap/pcapng files into the running test stack: ./import.sh pcap/foo.pcap ...
cd "$(dirname "$0")"
for f in "$@"; do
  case "$f" in pcap/*) ;; *) echo "put $f into ./pcap first"; exit 1;; esac
  docker compose exec -T arkime /opt/arkime/bin/capture -c /opt/arkime/etc/config.ini -n arkime -r "/$f" --copy
done
curl -sf -XPOST http://127.0.0.1:9200/_refresh >/dev/null && echo "imported, reload the Arkime sessions page"

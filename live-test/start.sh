#!/bin/bash
# Init OpenSearch, import /pcap and /pcap-render (if mounted) once, then run the (patched) viewer
set -e
DB=http://opensearch:9200
CONF=/opt/arkime/etc/config.ini

until curl -sf "$DB/_cluster/health?wait_for_status=yellow&timeout=30s" >/dev/null; do
  echo "waiting for opensearch..."; sleep 2
done

/opt/arkime/db/db.pl "$DB" init --ifneeded
(cd /opt/arkime/viewer && /opt/arkime/bin/node addUser.js -c $CONF admin admin admin --admin --createOnly) || true

mkdir -p /opt/arkime/raw && chown nobody:daemon /opt/arkime/raw
if [ ! -f /opt/arkime/raw/.imported ]; then
  # --copy rewrites the packets as pcap into pcapDir, so pcapng input works too
  for dir in /pcap /pcap-render; do
    [ -d "$dir" ] || continue
    echo "importing pcaps from $dir ..."
    /opt/arkime/bin/capture -c $CONF -n arkime -R "$dir" --copy
  done
  curl -sf -XPOST "$DB/_refresh" >/dev/null
  touch /opt/arkime/raw/.imported
fi

cd /opt/arkime/viewer
exec /opt/arkime/bin/node viewer.js -c $CONF -n arkime

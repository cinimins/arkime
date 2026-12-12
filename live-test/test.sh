#!/bin/bash
# Playwright render tests against the stack. Exit code 0 = all passed.
#   ./test.sh          test the running stack (starts it first if needed)
#   ./test.sh --clean  fresh stack, test, then remove everything incl. data (CI)
# Results: results/junit.xml, results/html/ (Playwright report), results/arkime.log
set -u
cd "$(dirname "$0")"
clean=0
case "${1:-}" in
  --clean) clean=1 ;;
  "") ;;
  *) echo "usage: $0 [--clean]"; exit 2 ;;
esac
rm -rf results && mkdir -p results
[ $clean = 1 ] && docker compose down -v > /dev/null 2>&1
docker compose up -d --quiet-pull --wait --wait-timeout 300 arkime
rc=$?
if [ $rc = 0 ]; then
  docker compose run --rm --build --quiet-build tests
  rc=$?
fi
docker compose logs --no-color arkime > results/arkime.log 2>&1
[ $clean = 1 ] && docker compose down -v > /dev/null 2>&1
echo "render tests exit code: $rc"
exit $rc

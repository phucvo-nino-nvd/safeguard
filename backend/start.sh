set -e
cd "$(dirname "$0")"
mkdir -p common/data
cp -f seed/feeds_snapshot.jsonl seed/official_domains.yaml common/data/ 2>/dev/null || true
if [ ! -s common/data/scop3_intel.sqlite ]; then
  python -c "from common.threat_feeds import ThreatIntelStore; from common import settings_store as S; print(ThreatIntelStore(S.CONFIG).sync())" &
fi
exec uvicorn api.router:app --host 0.0.0.0 --port "${PORT:-8765}" --proxy-headers

set -e
cd "$(dirname "$0")"
mkdir -p core/data
cp -f seed/feeds_snapshot.jsonl seed/official_domains.yaml core/data/ 2>/dev/null || true
if [ ! -s core/data/scop3_intel.sqlite ]; then
  python -c "from common.threat_feeds import ThreatIntelStore; from core import settings_store as S; print(ThreatIntelStore(S.CONFIG).sync())" &
fi
exec uvicorn api.main:app --host 0.0.0.0 --port "${PORT:-8765}" --proxy-headers

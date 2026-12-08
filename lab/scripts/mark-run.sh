#!/usr/bin/env bash
# Usage: mark-run.sh <run_id> <START|END> [marker_zone] [s3_bucket]
# Leaves the run ID in syslog, a DNS query, a local CSV and (optionally) an S3 PutObject.
set -euo pipefail
RUN="${1:?run_id}"; PHASE="${2:?START|END}"; ZONE="${3:-marker.lab.internal}"; BUCKET="${4:-}"
[[ "$RUN" =~ ^R[0-9]{8}-[A-Z0-9]+-[A-Z0-9]+-[0-9]{2}$ ]] || { echo "run_id must look like R20261210-ARTEX-WEB-01" >&2; exit 2; }
[[ "$PHASE" == START || "$PHASE" == END ]] || { echo "phase must be START or END" >&2; exit 2; }
TS=$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)
logger -t labmarker "run_id=$RUN phase=$PHASE ts=$TS"
NAME=$(printf '%s-%s.%s' "$RUN" "$PHASE" "$ZONE" | tr 'A-Z' 'a-z')
getent hosts "$NAME" >/dev/null 2>&1 || true          # NXDOMAIN is fine: the query is the marker
echo "$TS,$RUN,$PHASE,$(hostname)" | sudo tee -a /var/log/labmarker.csv >/dev/null
if [[ -n "$BUCKET" ]]; then
  aws s3api put-object --bucket "$BUCKET" --key "$RUN/$PHASE" --body /dev/null >/dev/null
fi
echo "$TS $RUN $PHASE marked on $(hostname)"

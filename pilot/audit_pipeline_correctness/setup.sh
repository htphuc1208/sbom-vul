#!/usr/bin/env bash
# Prepare the isolated workspace used by the audit scripts. Nothing in the repository is written to.
# Usage: bash pilot/audit_pipeline_correctness/setup.sh   (then run the scripts from /tmp/sbom_audit/scripts)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; A=/tmp/sbom_audit; RT="$ROOT/.studio-data/runtime"
mkdir -p "$A"/{snap,fx,w,osv,osv_rh,sc,db,scripts}
git -C "$ROOT" archive 3b8089b sbom_recovery studio | tar -x -C "$A/snap"      # the audited code
cp "$ROOT"/pilot/audit_pipeline_correctness/scripts/*.py "$A/scripts/"
cp "$RT/osv/osv-scalibr/Maven/all.zip" "$A/osv/"
cp "$ROOT/pilot/work/direct_audit/latest/osv/osv-scalibr/Maven/all.zip" "$A/osv_rh/"  # the Red Hat trial used another snapshot
cp "$RT/references/norm_watchlist_prod.db" "$RT/references/method_forms.json" "$A/sc/"
[ -d "$A/sc/trivy" ] || cp -al "$RT/trivy-cache" "$A/sc/trivy"                 # hard links: needs the same file system
[ -d "$A/sc/grype" ] || cp -al "$RT/grype-cache" "$A/sc/grype"
cat <<'T'
Order (run from /tmp/sbom_audit/scripts with .studio-venv/bin/python -B):
  d1_norm  d2_verdict  d2b_real  d2c_real  d4b_absence  d8a_osv  d8c_ondemand  d9_studio  d15_scen
  d3_replay dev 0..2 3 ; d3_replay redhat 0..3 4 ; d3_an ; d7_ver 0..2 ; d7_an      (d7 needs the caches made by d3)
  d5_vex S1|S2|S3 ; d5r_vex S1r
  d6_inventory ; d6_cand 0..5 6 50 ; d6m_cand 0..3 4 52 ; d6m_merge ; d6_an ; d6m_an  (time budget: JAR counts vary by machine)
  d11_r4real  d12_hidden  d13  d14_netty
T

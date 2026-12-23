#!/bin/bash
# usage: f06_uber.sh JARSTEM before|after : real scan-image command, offline, on one uber-JAR of census study 3
W=/tmp/sbom_fix_data/f06/uber/$1; M=$2; P=/home/phucht/project/recovery_sbom2/.venv/bin/python; [ $M = before ] && S=/tmp/sbom_fix_data/base5 || S=/tmp/sbom_fix
rm -rf $W/$M; mkdir -p $W/root $W/$M/cache; cp -n /home/phucht/project/recovery_sbom2/pilot/work/census_s3/uber_jars/$1.jar $W/root/ 2>/dev/null
cp /tmp/sbom_fix_data/f06/verify/forms_cache.db $W/$M/cache/; ln -s /home/phucht/project/recovery_sbom2/pilot/work/census_s3/ondemand_cache/maven_meta $W/$M/cache/maven_meta 2>/dev/null; echo '{"forms": []}' > $W/seed.json
cd /tmp; T=$(date +%s); PYTHONPATH=$S nice -n 15 $P -B -m sbom_recovery.cli scan-image $W/root --watchlist /tmp/sbom_audit/sc/norm_watchlist_prod.db --osv-zip /tmp/sbom_fix_data/f06/osv/all.zip --seed-forms $W/seed.json --cache-dir $W/$M/cache --offline --no-reachability --emit-dir $W/$M/out > $W/$M/log.txt 2>&1; echo "$1 $M exit $? $(( $(date +%s)-T )) s"

cd /e/Projects/XeniaBridge/XeniaBridgePlugin/tests
P="powershell -NoProfile -ExecutionPolicy Bypass -File"
$P run.ps1 -Kind devkit -Port 36100 > ../build/d.txt 2>&1 &
$P run.ps1 -Kind retail -Port 36200 > ../build/r.txt 2>&1 &
$P run.ps1 -Kind https -Port 36300 > ../build/h.txt 2>&1 &
$P tls.ps1 > ../build/t.txt 2>&1 &
wait
cd ../build; grep -aE "FAIL|failed" d.txt r.txt h.txt; tail -n 12 h.txt; cat t.txt | tail -n 14; sort tests/https/proxy.log | uniq -c

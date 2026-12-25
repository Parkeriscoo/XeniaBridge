# Tests dist\devkit\XeniaBridge.xex, or the retail one with -Kind retail, on a PC, against a real web server using its own
# port. The server always uses a database named xenia, so the test starts a private
# MongoDB instead of the installed one. Needs MongoDB, a built Xenia-WebServices and Visual Studio.
param(
  [string]$Server = (Join-Path $PSScriptRoot "..\..\Xenia-WebServices"),
  [string]$XexTool = "E:\Projects\GTA-Main\GTAClient\gtaME\xextool.exe",
  [string]$Mongod = "",
  [ValidateSet("devkit", "retail", "https")][string]$Kind = "devkit",
  [int]$Port = 36100
)
$ErrorActionPreference = "Stop"
$work = Join-Path $PSScriptRoot "..\build\tests\$Kind"
New-Item -ItemType Directory -Force "$work\hdd" | Out-Null
$work = (Resolve-Path $work).Path
$ini = @()
if ($Kind -eq "https") {   # The same plugin code, but it trusts an authority made here.
  $openssl = Join-Path $env:ProgramFiles "Git\usr\bin\openssl.exe"
  $env:MSYS_NO_PATHCONV = "1"
  Set-Content "$work\leaf.txt" "subjectAltName=DNS:localhost"
  cmd /c "cd /d `"$work`" && `"$openssl`" req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj `"/CN=XeniaBridge test`" 2>nul && `"$openssl`" req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj /CN=localhost 2>nul && `"$openssl`" x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile leaf.txt -out leaf.pem 2>nul"
  if ($LASTEXITCODE) { throw "The test certificates were not made" }
  & node "$PSScriptRoot\..\tools\anchors.js" "$work\ca.pem" "$work\test_anchors.inc" 2>$null | Out-Null
  & "$PSScriptRoot\..\build.ps1" -TestAnchors "$work\test_anchors.inc" | Out-Null
  $xex = (Resolve-Path "$PSScriptRoot\..\build\https\devkit\XeniaBridge.xex").Path
  $ini = @("https://localhost:$($Port + 2)")
} else {
  $xex = (Resolve-Path "$PSScriptRoot\..\dist\$Kind\XeniaBridge.xex").Path
}
& $XexTool -b "$work\base.bin" $xex | Out-Null
if ($LASTEXITCODE) { throw "xextool failed" }
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>nul && cl /nologo /O2 /EHsc /std:c++17 /W3 /Fo`"$work\\`" /Fe`"$work\test.exe`" `"$PSScriptRoot\test.cpp`" `"$PSScriptRoot\machine.cpp`" ws2_32.lib"
if ($LASTEXITCODE) { throw "The test program did not compile" }
if (!$Mongod) { $Mongod = (Get-ChildItem "$env:ProgramFiles\MongoDB\Server\*\bin\mongod.exe" | Select-Object -Last 1).FullName }
$data = Join-Path $work "db-$PID"
New-Item -ItemType Directory $data | Out-Null
$db = Start-Process $Mongod -ArgumentList "--dbpath `"$data`" --port $($Port + 1) --bind_ip 127.0.0.1" -PassThru -WindowStyle Hidden -RedirectStandardOutput "$work\mongo.log"
$env:PORT = "$Port"; $env:API_PORT = "$Port"; $env:MONGO_URI = "mongodb://127.0.0.1:$($Port + 1)/"
$node = Start-Process node -ArgumentList "`"$((Resolve-Path $Server).Path)\dist\main`"" -WorkingDirectory $work -PassThru -WindowStyle Hidden -RedirectStandardOutput "$work\server.log" -RedirectStandardError "$work\server.err"
if ($ini) { $proxy = Start-Process node -ArgumentList "`"$PSScriptRoot\https_proxy.js`" $($Port + 2) $Port" -WorkingDirectory $work -PassThru -WindowStyle Hidden -RedirectStandardOutput "$work\proxy.log" -RedirectStandardError "$work\proxy.err" }
try {
  for ($i = 0; $i -lt 60; $i++) {
    try { Invoke-WebRequest "http://127.0.0.1:$Port/v1/whoami" -UseBasicParsing | Out-Null; break } catch { Start-Sleep -Milliseconds 500 }
  }
  & "$work\test.exe" "$work\base.bin" $xex "$work\hdd" $Port @ini
  $result = $LASTEXITCODE
} finally {
  if ($ini) { Stop-Process -Id $proxy.Id -Force -ErrorAction SilentlyContinue }
  Stop-Process -Id $node.Id, $db.Id -Force -ErrorAction SilentlyContinue
  Wait-Process -Id $db.Id -ErrorAction SilentlyContinue
  for ($i = 0; (Test-Path $data) -and $i -lt 20; $i++) {   # Files stay locked for a moment.
    Remove-Item -Recurse -Force $data -ErrorAction SilentlyContinue
    if (Test-Path $data) { Start-Sleep -Milliseconds 250 }
  }
}
exit $result

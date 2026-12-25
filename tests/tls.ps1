# Tests the https code on the PC against real servers. Needs the internet and Visual Studio.
param([string[]]$Servers = @("openxbl.org", "xenia-netplay-2a0298c0e3f4.herokuapp.com"))
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..").Path; $work = "$root\build\tls"
New-Item -ItemType Directory -Force $work | Out-Null
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$days = 719528 + [int][Math]::Floor(((Get-Date).ToUniversalTime() - [datetime]"1970-01-01").TotalDays)
Get-ChildItem "$root\third_party\bearssl\src" -Recurse -Filter *.c | ForEach-Object { '"' + $_.FullName.Replace('\', '/') + '"' } | Set-Content "$work\files.rsp"
cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>nul && cd /d `"$work`" && (if not exist bearssl.lib (cl /nologo /MP6 /c /O2 /W0 /I`"$root\third_party\bearssl\inc`" /I`"$root\third_party\bearssl\src`" @files.rsp >nul && lib /nologo /OUT:bearssl.lib *.obj >nul 2>nul)) && cl /nologo /O2 /EHsc /W3 /DBUILD_DAYS=$days /D_CRT_SECURE_NO_WARNINGS /I`"$root\third_party\bearssl\inc`" `"$PSScriptRoot\tls_test.cpp`" `"$root\core\tls.cpp`" /Fe:tls_test.exe bearssl.lib advapi32.lib"
if ($LASTEXITCODE) { throw "The test program did not compile" }
& "$work\tls_test.exe" @Servers
exit $LASTEXITCODE

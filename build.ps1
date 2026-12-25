# Builds XeniaBridge.xex in dist\devkit and dist\retail. Needs the Xbox 360 SDK, and xextool.
param(
  [string]$Sdk = $(if ($env:XEDK) { $env:XEDK } else { "C:\Program Files (x86)\Microsoft Xbox 360 SDK" }),
  [string]$XexTool = "E:\Projects\GTA-Main\GTAClient\gtaME\xextool.exe",
  [string]$TestAnchors = ""   # For tests only: a test_anchors.inc with other authorities, and output in build\https.
)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$bin = Join-Path $Sdk "bin\win32"
$obj = Join-Path $root $(if ($TestAnchors) { "build\https" } else { "build" })
$dist = if ($TestAnchors) { $obj } else { Join-Path $root "dist" }
$bear = Join-Path $root "third_party\bearssl"
$bearLib = Join-Path $root "build\bearssl.lib"
New-Item -ItemType Directory -Force $obj, $dist | Out-Null
$env:INCLUDE = Join-Path $Sdk "include\xbox"
$env:LIB = Join-Path $Sdk "lib\xbox"
$env:PATH = "$bin;$env:PATH"
function Invoke-Tool([string]$Exe, [string[]]$Arguments) {
  & $Exe @Arguments | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "$(Split-Path $Exe -Leaf) failed with exit code $LASTEXITCODE" }
}
if (!(Test-Path $bearLib)) {
  $bearObj = Join-Path $root "build\bearssl"
  New-Item -ItemType Directory -Force $bearObj | Out-Null
  Get-ChildItem "$bear\src" -Recurse -Filter *.c | ForEach-Object { '"' + $_.FullName + '"' } | Set-Content "$bearObj\files.rsp"
  Invoke-Tool "$bin\cl.exe" @("/nologo", "/MP6", "/c", "/O2", "/W1", "/MT", "/Gy", "/D_XBOX", "/DNDEBUG", "/Dinline=__inline",
    "/DBR_USE_WIN32_RAND=0", "/DBR_USE_WIN32_TIME=0", "/DBR_USE_UNIX_TIME=0", "/DBR_USE_URANDOM=0", "/DBR_USE_GETENTROPY=0",
    "/I$bear\inc", "/I$bear\src", "/Fo$bearObj\", "@$bearObj\files.rsp")
  Get-ChildItem $bearObj -Filter *.obj | ForEach-Object { '"' + $_.FullName + '"' } | Set-Content "$bearObj\lib.rsp"
  Invoke-Tool "$bin\lib.exe" @("/nologo", "/OUT:$bearLib", "@$bearObj\lib.rsp")
}
$days = 719528 + [int][Math]::Floor(((Get-Date).ToUniversalTime() - [datetime]"1970-01-01").TotalDays)
$anchors = if ($TestAnchors) { @("/DTEST_ANCHORS", "/I$(Split-Path (Resolve-Path $TestAnchors).Path)") } else { @() }
$sources = @(Get-ChildItem "$root\src\*.cpp", "$root\core\*.cpp" | ForEach-Object FullName)
Invoke-Tool "$bin\cl.exe" (@("/nologo", "/c", "/O2", "/W3", "/WX", "/MT", "/GR-", "/D_XBOX", "/DNDEBUG",
  "/D_CRT_SECURE_NO_WARNINGS", "/DBUILD_DAYS=$days", "/I$bear\inc", "/Fo$obj\") + $anchors + $sources)
$objects = @($sources | ForEach-Object { "$obj\" + [IO.Path]::GetFileNameWithoutExtension($_) + ".obj" })
Invoke-Tool "$bin\link.exe" (@("/nologo", "/DLL", "/ENTRY:_DllMainCRTStartup", "/XEX:NO",
  "/OPT:REF", "/MAP:$obj\XeniaBridge.map", "/OUT:$obj\XeniaBridge.dll") + $objects +
  @("xapilib.lib", "xboxkrnl.lib", "xnet.lib", "libcmt.lib", $bearLib))
Invoke-Tool "$bin\imagexex.exe" @("/nologo", "/in:$obj\XeniaBridge.dll", "/out:$obj\XeniaBridge.xex", "/config:$root\xex.xml")
if (!(Test-Path $XexTool)) { throw "xextool was not found, pass its path with -XexTool" }
# Which signature a console accepts depends on its kernel, so both are made.
foreach ($kind in @(@("devkit", "d"), @("retail", "r"))) {
  $out = Join-Path $dist $kind[0]
  New-Item -ItemType Directory -Force $out | Out-Null
  Copy-Item "$obj\XeniaBridge.xex" "$out\XeniaBridge.xex" -Force
  Invoke-Tool $XexTool @("-m", $kind[1], "-r", "a", "-e", "e", "-c", "c", "$out\XeniaBridge.xex")
}

# XeniaBridge

XeniaBridge is a plugin for modded Xbox 360 consoles. It sends a game's online traffic to a Xenia-WebServices server instead of Xbox LIVE, allowing connections from Xbox 360 to Xenia Netplay

It is experimental: current games tested are CS:GO, Left 4 Dead 2, Payday 2, and N+. Other games may work or fail.

## Installation

You need a modded console (RGH, JTAG, or BadUpdate with XeUnshackle).

1. Put both `XeniaBridge.xex` and `XeniaBridge.ini` in your Xbox 360 plugins folder.
2. In `launch.ini`, turn on `sockpatch` (without this you will not be able to connect with other players):
   ```ini
   [Settings]
   sockpatch = true
   ```
3. Restart the console, load the XeniaBridge.xex module, and start a game. "XeniaBridge: connected" appears when it works.

**Note: if your console is running SNet disable that plugin as it interferes with our plugin and will cause your console to crash.**

## Tips

Pressing Back + LB opens the overlay where you can join Friends and View All Sessions in the game you are playing.
![Overlay](https://raw.githubusercontent.com/Parkeriscoo/github/refs/heads/main/XeniaBridge/image.png)

If you want to play on different TU edit your `XeniaBridge.ini` and set `BlockLive` to `1`. Once you launch a game it will block all Xbox Live connections which also kills the Update Prompt while still allowing XeniaBridge to work.

## Compile

You need Windows, the Xbox 360 SDK and xextool. From this folder, run:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -XexTool "C:\path\to\xextool.exe"
```

The plugin is created as `dist\devkit\XeniaBridge.xex` and `dist\retail\XeniaBridge.xex`.

## Credits
- [BearSSL](https://www.bearssl.org) by Thomas Pornin, used for https (MIT license)

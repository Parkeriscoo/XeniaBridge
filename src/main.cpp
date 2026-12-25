// Plugin entry point, title changes and sign-in to the web services.
#include "bridge.h"

enum { HEADER_EXECUTION_ID = 0x00040006, RETRY_MS = 15000 };
struct ExecutionId { DWORD mediaId, version, baseVersion, titleId; };

static u64 s_offline[MAX_USERS];   // Players the server knows about.
static bool s_cleaned, s_reported;
static DWORD s_nextTry;
static Lock s_beginLock;
static HANDLE s_begun;             // The title that titleBegin last ran for.
static DWORD s_begunId;
static u8 s_leftMac[6];            // Set when a title quit while it was online.
static volatile bool s_left, s_leaving;

// Retail titles have two letters in front of the number, such as "MS". This
// leaves out the dashboard and homebrew.
static bool isGame(DWORD titleId) {
  const char a = (char)(titleId >> 24), b = (char)(titleId >> 16);
  return a >= 'A' && a <= 'Z' && b >= 'A' && b <= 'Z';
}

static const ExecutionId* executionId(HANDLE module) {
  void* header = module ? ((ModuleEntry*)module)->xexHeader : 0;
  if (!header || !MmIsAddressValid(header)) return 0;
  return (ExecutionId*)RtlImageXexHeaderField(header, HEADER_EXECUTION_ID);
}

void titleBegin(HANDLE module) {
  Guard guard(s_beginLock);
  const ExecutionId* id = executionId(module);
  s_begun = module;
  s_begunId = id ? id->titleId : 0;
  // The watcher may be using the network. It is given a moment to finish.
  for (int i = 0; s_leaving && i < 40; ++i) Sleep(50);
  s_left = false;
  if (g_title.online || upnpAnyOpen()) {
    memcpy(s_leftMac, g_title.mac, 6);
    s_left = !id || !isGame(id->titleId);   // Games do this themselves when they sign in.
  }
  // The previous title's threads are gone, so nothing holds these anymore.
  httpReset();
  workersReset();
  sessionsReset();
  menuReset();
  xnetReset();
  upnpReset();
  hooksNewTitle();
  memset(&g_title, 0, sizeof(g_title));
  memset(s_offline, 0, sizeof(s_offline));
  s_cleaned = s_reported = false;
  s_nextTry = GetTickCount();

  if (!id || !isGame(id->titleId)) {
    liveBlock(false);
    logf("Title %08X is not a game, leaving it alone", s_begunId);
    return;
  }
  if (!settingsLoad()) {
    liveBlock(false);
    notifyUser(L"XeniaBridge: XeniaBridge.ini not found");
    return;
  }
  liveBlock(g_settings.enabled && g_settings.blockLive);
  if (!g_settings.enabled) {
    logf("Turned off for %08X, by Enabled = 0 or a wrong Server", id->titleId);
    return;
  }
  g_title.titleId = id->titleId;
  g_title.mediaId = id->mediaId;
  g_title.version = id->version;
  logf("Title %08X, media %08X, version %08X, server %s%s:%u", id->titleId, id->mediaId, id->version,
       g_settings.secure ? "https://" : "", g_settings.host, g_settings.port);
  if (hooksPatchTitle(module) <= 0) notifyUser(L"XeniaBridge: could not hook this game");
}

static void deleteSessions(const u8* mac) {
  char path[48];
  _snprintf(path, sizeof(path), "DeleteSessions/%02x%02x%02x%02x%02x%02x", mac[0], mac[1], mac[2],
            mac[3], mac[4], mac[5]);
  Reply reply;
  httpRequest("DELETE", path, 0, 0, false, &reply);
}

void titleBroadcast(DWORD id, ULONG_PTR param) {
  typedef void (*BroadcastFn)(DWORD, ULONG_PTR);
  BroadcastFn fn = (BroadcastFn)xamExport(0x28E);
  if (fn) fn(id, param);
}

static bool registerPlayer(DWORD user, u64 xuid) {
  core::PlayerInfo player;
  memset(&player, 0, sizeof(player));
  player.xuid = xuid;
  player.machineId = 0xFA;
  player.machineId <<= 8;
  for (int i = 0; i < 6; ++i) player.machineId = (player.machineId << 8) | g_title.mac[i];
  strcpy(player.hostAddress, g_title.ipText);
  memcpy(player.mac, g_title.mac, 6);
  XUSER_SIGNIN_INFO info;
  if (XamUserGetSigninInfo(user, 0, &info) != 0) return false;
  strncpy(player.gamertag, info.szUserName, sizeof(player.gamertag) - 1);
  char text[384];
  core::Writer w(text, sizeof(text));
  core::writePlayer(w, player);
  Reply reply;
  return httpJson("players", w, &reply);
}

static bool findAddress() {
  Reply reply;
  if (!httpRequest("GET", "whoami", 0, 0, false, &reply)) return false;
  char ip[16];
  if (!reply.json().get("address").str(ip, sizeof(ip)) || !core::parseIpv4(ip, g_title.ip)) {
    logf("The server did not return an IPv4 address");
    return false;
  }
  strcpy(g_title.ipText, ip);
  XNADDR address;
  memset(&address, 0, sizeof(address));
  for (int i = 0; i < 50 && NetDll_XNetGetTitleXnAddr(CALLER_SYSTEM, &address) == XNET_GET_XNADDR_PENDING; ++i) Sleep(100);
  memcpy(g_title.mac, address.abEnet, 6);
  memcpy(g_title.lan, &address.ina, 4);
  const u8 none[6] = {0};
  if (memcmp(g_title.mac, none, 6) == 0) {
    logf("The console's MAC address is not available yet");
    return false;
  }
  return true;
}

static void loadPorts() {
  char path[48];
  _snprintf(path, sizeof(path), "title/%08X/ports", g_title.titleId);
  Reply reply;
  if (!httpRequest("GET", path, 0, 0, false, &reply)) return;
  g_title.bindPorts.load(reply.json().get("bind"));
  g_title.connectPorts.load(reply.json().get("connect"));
}

// Runs about once a second on the session thread.
void titleOnline() {
  u64 now[MAX_USERS];
  bool changed = false;
  DWORD mask = 0;
  for (DWORD u = 0; u < MAX_USERS; ++u) {
    XUID xuid = 0;
    if (!XamUserGetSigninState(u) || FAILED(XamUserGetXUID(u, 1, &xuid))) xuid = 0;
    now[u] = xuid;
    if (xuid) mask |= 1 << u;
    if (now[u] != s_offline[u]) changed = true;
  }
  if (!changed || (LONG)(GetTickCount() - s_nextTry) < 0) return;
  s_nextTry = GetTickCount() + RETRY_MS;

  if (!g_title.online && mask) {
    if (!findAddress()) {
      if (!s_reported) notifyUser(L"XeniaBridge: server not reachable");
      s_reported = true;
      return;
    }
    if (!s_cleaned) {
      // Sessions left over from a crash or a reboot.
      deleteSessions(g_title.mac);
      loadPorts();
      s_cleaned = true;
    }
  }
  bool any = false;
  for (DWORD u = 0; u < MAX_USERS; ++u) {
    if (now[u] != s_offline[u]) {
      const u64 xuid = now[u] ? core::deriveOnlineXuid(now[u]) : 0;
      g_title.xuid[u] = 0;
      if (xuid && !registerPlayer(u, xuid)) continue;   // Tried again later.
      g_title.xuid[u] = xuid;
      s_offline[u] = now[u];
    }
    any |= g_title.xuid[u] != 0;
  }
  const bool was = g_title.online;
  __lwsync();
  g_title.online = any;
  if (any && !was) {
    logf("Online as %s", g_title.ipText);
    notifyUser(L"XeniaBridge: connected");
  }
  if (any != was) titleBroadcast(XN_LIVE_CONNECTIONCHANGED,
      any ? XONLINE_S_LOGON_CONNECTION_ESTABLISHED : XONLINE_S_LOGON_DISCONNECTED);
  titleBroadcast(XN_SYS_SIGNINCHANGED, mask);
  s_nextTry = GetTickCount() + (any ? 2000 : RETRY_MS);
}

// Shows that the plugin is there, and catches titles that the launch hook missed.
// Those are hooked a moment after they start.
static DWORD WINAPI watchTitles(void*) {
  HANDLE last = 0;
  DWORD lastId = 0;
  bool shown = false;
  const DWORD start = GetTickCount();
  for (;;) {
    Sleep(100);
    bool leave;
    {
      Guard guard(s_beginLock);
      leave = s_leaving = s_left;
      s_left = false;
    }
    if (leave) {   // Back on the dashboard: don't leave sessions behind.
      deleteSessions(s_leftMac);
      upnpTidy();
      s_leaving = false;
    }
    if (!shown && GetTickCount() - start > 8000) {   // The dashboard is up by now.
      shown = true;
      notifyUser(L"XeniaBridge loaded");
    }
    HANDLE module = *XexExecutableModuleHandle;
    const ExecutionId* id = executionId(module);
    const DWORD titleId = id ? id->titleId : 0;
    // Seen twice in a row, so it isn't in the middle of loading.
    const bool settled = module && titleId && module == last && titleId == lastId &&
                         XamGetCurrentTitleId() == titleId;
    last = module;
    lastId = titleId;
    if (!settled) continue;
    bool missed;
    {
      Guard guard(s_beginLock);
      missed = s_begun != module || s_begunId != titleId;
    }
    if (missed) {
      logf("Title %08X was found running", titleId);
      titleBegin(module);
    }
  }
}

BOOL APIENTRY DllMain(HANDLE, DWORD reason, void*) {
  if (reason != DLL_PROCESS_ATTACH) return TRUE;
  logInit();
  s_beginLock.init();
  logf("XeniaBridge 1.9 loaded");
  logf("Launch hook: %s", hooksInstallLaunch() ? "installed" : "not available, watching titles");
  HANDLE thread = 0;
  DWORD id = 0;
  LONG status = ExCreateThread(&thread, 64 * 1024, &id, 0, watchTitles, 0, 2);   // Outlives titles.
  if (status < 0) logf("ERROR: no watcher thread (%08X)", status);
  if (thread) NtClose(thread);
  return TRUE;
}

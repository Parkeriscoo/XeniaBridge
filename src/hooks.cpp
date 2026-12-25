// Import patching, and the replacements for sockets, sign-in and messages.
#include "bridge.h"

// xnet.cpp
DWORD hkXNetGetTitleXnAddr(int, XNADDR*);
int hkXNetXnAddrToInAddr(int, const XNADDR*, const XNKID*, IN_ADDR*);
int hkXNetInAddrToXnAddr(int, IN_ADDR, XNADDR*, XNKID*);
int hkXNetXnAddrToMachineId(int, const XNADDR*, ULONGLONG*);
int hkXNetGetXnAddrPlatform(int, const XNADDR*, DWORD*);
int hkXNetRegisterKey(int, const XNKID*, const XNKEY*);
int hkXNetUnregisterKey(int, const XNKID*);
int hkXNetReplaceKey(int, const XNKID*, const XNKID*);
int hkXNetConnect(int, IN_ADDR);
DWORD hkXNetGetConnectStatus(int, IN_ADDR);
int hkXNetUnregisterInAddr(int, IN_ADDR);
int hkXNetServerToInAddr(int, IN_ADDR, DWORD, IN_ADDR*);
int hkXNetInAddrToServer(int, IN_ADDR, IN_ADDR*);
int hkXNetTsAddrToInAddr(int, const TSADDR*, DWORD, const XNKID*, IN_ADDR*);
int hkXNetQosListen(int, const XNKID*, const BYTE*, UINT, DWORD, DWORD);
int hkXNetQosLookup(int, UINT, const XNADDR*[], const XNKID*[], const XNKEY**, UINT, const IN_ADDR*,
                    const DWORD*, UINT, DWORD, DWORD, HANDLE, XNQOS**);
int hkXNetQosServiceLookup(int, DWORD, HANDLE, XNQOS**);
int hkXNetQosRelease(int, XNQOS*);
int hkXNetQosGetListenStats(int, const XNKID*, XNQOSLISTENSTATS*);

// ---- Sockets ------------------------------------------------------------------
static volatile LONG s_xnetStarted;
static volatile LONG s_insecureReported;

static void insecureParams(const XNetStartupParams* in, XNetStartupParams* out) {
  memset(out, 0, sizeof(*out));
  if (in) memcpy(out, in, min((DWORD)in->cfgSizeOfStruct, sizeof(*out)));
  out->cfgSizeOfStruct = sizeof(*out);
  out->cfgFlags |= XNET_STARTUP_BYPASS_SECURITY;
}

static int hkXNetStartup(int caller, const XNetStartupParams* in) {
  workersEnsure();
  XNetStartupParams params;
  insecureParams(in, &params);
  int result = NetDll_XNetStartup(caller, &params);
  if (result != 0) {
    logf("ERROR: insecure networking was refused (%d)", result);
    result = NetDll_XNetStartup(caller, in);
  }
  if (result == 0) s_xnetStarted = 1;
  logf("XNetStartup: %d", result);
  return result;
}

static int hkXNetStartupEx(int caller, const XNetStartupParams* in, DWORD version) {
  workersEnsure();
  XNetStartupParams params;
  insecureParams(in, &params);
  int result = NetDll_XNetStartupEx(caller, &params, version);
  if (result != 0) {
    logf("ERROR: insecure networking was refused (%d)", result);
    result = NetDll_XNetStartupEx(caller, in, version);
  }
  if (result == 0) s_xnetStarted = 1;
  logf("XNetStartupEx: %d", result);
  return result;
}

// WSAStartup starts XNet with default, secure settings if the title didn't.
static void startInsecure(int caller) {
  workersEnsure();
  if (!s_xnetStarted) hkXNetStartup(caller, 0);
}
static int hkWSAStartup(int caller, WORD version, WSADATA* data) {
  startInsecure(caller);
  return NetDll_WSAStartup(caller, version, data);
}
static int hkWSAStartupEx(int caller, WORD version, WSADATA* data, DWORD xdk) {
  startInsecure(caller);
  return NetDll_WSAStartupEx(caller, version, data, xdk);
}

// The first packet to and from each address is logged, and the others are
// counted. It shows whether players can reach each other.
struct Peer { volatile DWORD ip; volatile LONG sent, received; };
static Peer s_peers[16];

void peersReset() { memset(s_peers, 0, sizeof(s_peers)); }

void peersReport() {
  for (int i = 0; i < ARRAYSIZE(s_peers); ++i) {
    Peer& p = s_peers[i];
    const DWORD address = p.ip;
    if (!address || address == INADDR_BROADCAST) continue;
    const u8* ip = (const u8*)&address;
    logf("Packets with %u.%u.%u.%u: %d sent, %d received%s", ip[0], ip[1], ip[2], ip[3], p.sent, p.received,
         p.sent && !p.received ? ". That player never answered, their ports may be closed" : "");
  }
}

static void peer(bool sent, const sockaddr* a) {
  const sockaddr_in* in = (const sockaddr_in*)a;
  if (!in || !in->sin_addr.s_addr || in->sin_addr.s_addr == INADDR_LOOPBACK) return;
  const DWORD address = in->sin_addr.s_addr;
  for (int i = 0; i < ARRAYSIZE(s_peers); ++i) {
    Peer& p = s_peers[i];
    if (p.ip != address && (p.ip || InterlockedCompareExchange((volatile LONG*)&p.ip, address, 0) != 0) &&
        p.ip != address) continue;
    if (InterlockedIncrement(sent ? &p.sent : &p.received) == 1) {
      const u8* ip = (const u8*)&in->sin_addr;
      logf("First packet %s %u.%u.%u.%u:%u", sent ? "to" : "from", ip[0], ip[1], ip[2], ip[3], ntohs(in->sin_port));
    }
    return;
  }
}

// TCP sockets, everything else is UDP.
static SOCKET s_streams[32];
static bool isStream(SOCKET s) {
  for (int i = 0; i < ARRAYSIZE(s_streams); ++i) if (s_streams[i] == s) return true;
  return false;
}
static void noteSocket(SOCKET s, bool stream) {
  int slot = -1;
  for (int i = 0; i < ARRAYSIZE(s_streams); ++i) {
    if (s_streams[i] == s) s_streams[i] = 0;   // The handle was used before.
    if (!s_streams[i]) slot = i;
  }
  if (stream && slot >= 0) s_streams[slot] = s;
}

static SOCKET hkSocket(int caller, int family, int type, int protocol) {
  if (protocol == PROTO_VDP) {
    // The title already writes the VDP length prefix, so plain UDP carries the
    // same bytes that Xenia sends.
    type = SOCK_DGRAM;
    protocol = IPPROTO_UDP;
  }
  SOCKET s = NetDll_socket(caller, family, type, protocol);
  if (s == INVALID_SOCKET) return s;
  noteSocket(s, type == SOCK_STREAM || (!type && protocol != IPPROTO_UDP));
  BOOL on = TRUE;
  if (NetDll_setsockopt(caller, s, SOL_SOCKET, OPT_MARK_INSECURE, (char*)&on, sizeof(on)) != 0) {
    if (!InterlockedExchange(&s_insecureReported, 1)) {
      logf("ERROR: insecure sockets are refused (error %d). Set sockpatch = true in launch.ini",
           NetDll_WSAGetLastError());
      notifyUser(L"XeniaBridge: enable sockpatch in launch.ini");
    }
  } else if (!InterlockedExchange(&s_insecureReported, 1)) {
    logf("Insecure sockets work");
  }
  return s;
}

static const sockaddr* mapped(const core::PortMap& map, const sockaddr* in, sockaddr_in* copy) {
  if (!in || !map.count) return in;
  *copy = *(const sockaddr_in*)in;
  copy->sin_port = htons(map.map(ntohs(copy->sin_port)));
  return (const sockaddr*)copy;
}
static int hkBind(int caller, SOCKET s, const sockaddr* a, int size) {
  sockaddr_in copy;
  int result = NetDll_bind(caller, s, mapped(g_title.bindPorts, a, &copy), size);
  if (a) {
    const int error = result ? NetDll_WSAGetLastError() : 0;
    logf("bind port %u: %d", ntohs(((const sockaddr_in*)a)->sin_port), error);
    if (result) WSASetLastError(error);
    else upnpWant(g_title.bindPorts.map(ntohs(((const sockaddr_in*)a)->sin_port)), !isStream(s));
  }
  return result;
}
static int hkConnect(int caller, SOCKET s, const sockaddr* a, int size) {
  sockaddr_in copy;
  return NetDll_connect(caller, s, mapped(g_title.connectPorts, a, &copy), size);
}
static int hkSendTo(int caller, SOCKET s, const char* data, int size, int flags, const sockaddr* to, int toSize) {
  sockaddr_in copy;
  peer(true, to);
  return NetDll_sendto(caller, s, data, size, flags, mapped(g_title.bindPorts, to, &copy), toSize);
}
static int hkWSASendTo(int caller, SOCKET s, WSABUF* buffers, DWORD count, DWORD* sent, DWORD flags,
                       const sockaddr* to, int toSize, WSAOVERLAPPED* o, void* routine) {
  sockaddr_in copy;
  peer(true, to);
  return NetDll_WSASendTo(caller, s, buffers, count, sent, flags,
                          mapped(g_title.bindPorts, to, &copy), toSize, o, routine);
}

static int hkRecvFrom(int caller, SOCKET s, char* data, int size, int flags, sockaddr* from, int* fromSize) {
  const int result = NetDll_recvfrom(caller, s, data, size, flags, from, fromSize);
  if (result >= 0) peer(false, from);
  return result;
}
static int hkWSARecvFrom(int caller, SOCKET s, WSABUF* buffers, DWORD count, DWORD* received, DWORD* flags,
                         sockaddr* from, int* fromSize, WSAOVERLAPPED* o, void* routine) {
  const int result = NetDll_WSARecvFrom(caller, s, buffers, count, received, flags, from, fromSize, o, routine);
  if (result == 0) peer(false, from);
  return result;
}

// ---- Sign-in ---------------------------------------------------------------------
static bool onlineUser(DWORD user) { return g_title.online && user < MAX_USERS && g_title.xuid[user]; }

static DWORD hkSigninState(DWORD user) {
  workersEnsure();
  DWORD state = XamUserGetSigninState(user);
  return state && onlineUser(user) ? eXUserSigninState_SignedInToLive : state;
}
static DWORD hkSigninInfo(DWORD user, DWORD flags, XUSER_SIGNIN_INFO* info) {
  workersEnsure();
  if (!onlineUser(user) || !info || (flags & XUSER_GET_SIGNIN_INFO_OFFLINE_XUID_ONLY)) {
    DWORD result = XamUserGetSigninInfo(user, flags, info);
    if (result == 0 && info && onlineUser(user)) {
      info->UserSigninState = eXUserSigninState_SignedInToLive;
      info->dwInfoFlags |= XUSER_INFO_FLAG_LIVE_ENABLED;
    }
    return result;
  }
  DWORD result = XamUserGetSigninInfo(user, 0, info);
  if (result == 0) {
    info->xuid = g_title.xuid[user];
    info->UserSigninState = eXUserSigninState_SignedInToLive;
    info->dwInfoFlags |= XUSER_INFO_FLAG_LIVE_ENABLED;
  }
  return result;
}
static DWORD hkGetXuid(DWORD user, DWORD type, XUID* xuid) {
  enum { XUID_ONLINE = 2 };
  if (xuid && onlineUser(user) && (type & XUID_ONLINE) && XamUserGetSigninState(user)) {
    *xuid = g_title.xuid[user];
    return S_OK;
  }
  return XamUserGetXUID(user, type, xuid);
}
static DWORD hkIndexFromXuid(XUID xuid, DWORD flags, DWORD* index) {
  for (DWORD user = 0; xuid && index && user < MAX_USERS; ++user) {
    if (onlineUser(user) && g_title.xuid[user] == xuid) {
      *index = user;
      return S_OK;
    }
  }
  return XamUserGetIndexFromXUID(xuid, flags, index);
}
static BOOL hkIsOnlineEnabled(DWORD user) {
  typedef BOOL (*EnabledFn)(DWORD);
  if (onlineUser(user)) return TRUE;
  EnabledFn native = (EnabledFn)xamExport(0x221);
  return native && native(user);
}
static DWORD hkCheckPrivilege(DWORD user, DWORD privilege, BOOL* granted) {
  if (!onlineUser(user) || !granted) return XamUserCheckPrivilege(user, privilege, granted);
  typedef BOOL (*ParentalFn)(DWORD);
  ParentalFn parental = (ParentalFn)xamExport(0x256);
  *granted = privilege != XPRIVILEGE_PURCHASE_CONTENT && !(parental && parental(user));
  return ERROR_SUCCESS;
}
static DWORD hkMembershipTier(DWORD user) {
  typedef DWORD (*TierFn)(DWORD);
  if (onlineUser(user)) return 6;   // Gold, needed for multiplayer.
  TierFn native = (TierFn)xamExport(0x21B);
  return native ? native(user) : 0;
}
static DWORD hkMembershipTierXuid(XUID xuid) {
  typedef DWORD (*TierFn)(XUID);
  for (DWORD user = 0; xuid && user < MAX_USERS; ++user) {
    if (onlineUser(user) && g_title.xuid[user] == xuid) return 6;
  }
  TierFn native = (TierFn)xamExport(0x217);
  return native ? native(xuid) : 0;
}
static DWORD hkCachedUserFlags(DWORD user) {
  typedef DWORD (*FlagsFn)(DWORD);
  FlagsFn native = (FlagsFn)xamExport(0x222);
  const DWORD flags = native ? native(user) : 0;
  return onlineUser(user) ? (flags & ~0x00F00000) | (6 << 20) : flags;   // The membership is in these bits.
}
static BOOL hkNotifyGetNext(HANDLE listener, DWORD filter, DWORD* id, ULONG_PTR* param) {
  workersEnsure();
  BOOL result = XNotifyGetNext(listener, filter, id, param);
  // The console itself is offline, but this title is online.
  if (result && id && param && *id == XN_LIVE_CONNECTIONCHANGED && g_title.online) {
    *param = (ULONG_PTR)XONLINE_S_LOGON_CONNECTION_ESTABLISHED;
  }
  return result;
}

static DWORD hkInputGetState(DWORD user, DWORD flags, XINPUT_STATE* state) {
  const DWORD result = XamInputGetState(user, flags, state);
  if (result == ERROR_SUCCESS && state) menuButtons(user, state);
  return result;
}

// ---- Messages ----------------------------------------------------------------------
enum { APP_XGI = 0xFB, APP_LIVE = 0xFC };

// The questions titles ask to find out whether they can play online.
static bool liveCall(DWORD msg, void* buffer, DWORD arguments, DWORD* result) {
  if (!g_title.online) return false;
  switch (msg) {
    case 0x58003:   // Logon status.
      *result = (DWORD)XONLINE_S_LOGON_CONNECTION_ESTABLISHED;
      return true;
    case 0x58004:   // Logon ID.
      if (buffer) *(DWORD*)buffer = 1;
      break;
    case 0x58006:   // NAT type.
      if (buffer) *(DWORD*)buffer = XONLINE_NAT_OPEN;
      break;
    case 0x58037:   // Presence set up, which some titles require at sign-in.
    case 0x58046:
    case 0x58056:
      break;
    case 0x58023: {   // XInviteGetAcceptedInfo. Each argument is a size and a 64-bit value.
      const DWORD* list = (const DWORD*)arguments;
      if (!list || list[0x80] != 2 || !list[3]) return false;
      if (!menuTakeInvite(*(const DWORD*)list[3], (XINVITE_INFO*)list[7])) return false;
      break;
    }
    default:
      return false;
  }
  *result = S_OK;
  return true;
}

static DWORD hkInProcessCall(DWORD app, DWORD msg, void* a, DWORD b) {
  if (app == APP_XGI) {
    if (xgiHandles(msg)) return xgiCall(msg, a);
    xgiObserve(msg, a);
  }
  DWORD result;
  if (app == APP_LIVE && liveCall(msg, a, b, &result)) return result;
  return XMsgInProcessCall((HXAMAPP)app, msg, (UINT_PTR)a, b);
}
static DWORD hkStartIO(DWORD app, DWORD msg, XOVERLAPPED* o, void* buffer, DWORD size) {
  if (app == APP_XGI) {
    if (xgiHandles(msg)) return xgiStart(msg, o, buffer, size);
    xgiObserve(msg, buffer);
  }
  return XMsgStartIORequest((HXAMAPP)app, msg, o, buffer, size);
}
static DWORD hkStartIOEx(DWORD app, DWORD msg, XOVERLAPPED* o, void* buffer, DWORD size, void* task) {
  if (app == APP_XGI) {
    if (xgiHandles(msg)) return xgiStart(msg, o, buffer, size);
    xgiObserve(msg, buffer);
  }
  return XMsgStartIORequestEx((HXAMAPP)app, msg, o, buffer, size, task);
}
static DWORD hkCancelIO(XOVERLAPPED* o, DWORD wait) {
  if (!xgiCancel(o)) return XMsgCancelIORequest(o, wait);
  while (wait && xgiOwns(o)) Sleep(5);
  return ERROR_SUCCESS;
}
static DWORD hkOverlappedResult(XOVERLAPPED* o, DWORD* size, DWORD wait) {
  while (xgiOwns(o)) {
    if (!wait) return ERROR_IO_INCOMPLETE;
    Sleep(5);
  }
  return XamGetOverlappedResult(o, size, wait);
}

// ---- Import patching ---------------------------------------------------------------
static LONG hkLoadImage(const char* name, DWORD type, DWORD version, HANDLE* handle) {
  LONG status = XexLoadImage(name, type, version, handle);
  // This may have loaded other DLLs as well, so all of them are checked.
  if (status >= 0 && g_title.hooked) hooksPatchTitle(*XexExecutableModuleHandle);
  return status;
}
static LONG hkLoadExecutable(const char* name, const char* commandLine, DWORD type, DWORD version) {
  LONG status = XexLoadExecutable(name, commandLine, type, version);
  HANDLE module = *XexExecutableModuleHandle;
  logf("Launch: %s (%08X)", name ? name : "", status);
  if (status >= 0 && module) titleBegin(module);   // It is loaded but hasn't run yet.
  return status;
}

struct Hook { const char* library; DWORD ordinal; void* target; };
static const Hook kTitleHooks[] = {
    {"xam.xex", 0x01, hkWSAStartup}, {"xam.xex", 0x24, hkWSAStartupEx},
    {"xam.xex", 0x33, hkXNetStartup}, {"xam.xex", 0x50, hkXNetStartupEx},
    {"xam.xex", 0x03, hkSocket}, {"xam.xex", 0x0B, hkBind}, {"xam.xex", 0x0C, hkConnect},
    {"xam.xex", 0x14, hkRecvFrom}, {"xam.xex", 0x15, hkWSARecvFrom},
    {"xam.xex", 0x18, hkSendTo}, {"xam.xex", 0x19, hkWSASendTo},
    {"xam.xex", 0x37, hkXNetRegisterKey}, {"xam.xex", 0x38, hkXNetUnregisterKey},
    {"xam.xex", 0x39, hkXNetXnAddrToInAddr}, {"xam.xex", 0x3A, hkXNetServerToInAddr},
    {"xam.xex", 0x3B, hkXNetTsAddrToInAddr}, {"xam.xex", 0x3C, hkXNetInAddrToXnAddr},
    {"xam.xex", 0x3D, hkXNetInAddrToServer}, {"xam.xex", 0x3F, hkXNetUnregisterInAddr},
    {"xam.xex", 0x40, hkXNetXnAddrToMachineId}, {"xam.xex", 0x41, hkXNetConnect},
    {"xam.xex", 0x42, hkXNetGetConnectStatus}, {"xam.xex", 0x45, hkXNetQosListen},
    {"xam.xex", 0x46, hkXNetQosLookup}, {"xam.xex", 0x47, hkXNetQosServiceLookup}, {"xam.xex", 0x48, hkXNetQosRelease},
    {"xam.xex", 0x49, hkXNetGetTitleXnAddr}, {"xam.xex", 0x4D, hkXNetQosGetListenStats},
    {"xam.xex", 0x51, hkXNetReplaceKey}, {"xam.xex", 0x52, hkXNetGetXnAddrPlatform},
    {"xam.xex", 0x1F4, hkInProcessCall}, {"xam.xex", 0x1F7, hkStartIO},
    {"xam.xex", 0x1F8, hkCancelIO}, {"xam.xex", 0x1FC, hkStartIOEx},
    {"xam.xex", 0x20A, hkGetXuid}, {"xam.xex", 0x210, hkSigninState},
    {"xam.xex", 0x212, hkCheckPrivilege}, {"xam.xex", 0x21B, hkMembershipTier},
    {"xam.xex", 0x227, hkSigninInfo}, {"xam.xex", 0x28B, hkNotifyGetNext},
    {"xam.xex", 0x1FB, hkOverlappedResult}, {"xam.xex", 0x211, hkIndexFromXuid},
    {"xam.xex", 0x221, hkIsOnlineEnabled}, {"xam.xex", 0x191, hkInputGetState},
    {"xam.xex", 0x217, hkMembershipTierXuid}, {"xam.xex", 0x222, hkCachedUserFlags},
    {"xboxkrnl.exe", 0x199, hkLoadImage},
};
// Only launches are hooked in xam. The images it loads itself are system ones.
static const Hook kLaunchHooks[] = {{"xboxkrnl.exe", 0x198, hkLoadExecutable}};

static __declspec(naked) void invalidateCode(void*) {
  __emit(0x7C001FAC);   // icbi 0, r3
  __emit(0x4E800020);   // blr
}
static void flushCode(void* address, int size) {
  __dcbst(0, address);
  __dcbst(size - 1, address);
  __sync();
  invalidateCode(address);
  invalidateCode((BYTE*)address + size - 1);
  __sync();
  __isync();
}

// Imports are a pointer followed by a four instruction stub. The loader has
// already filled in both, so they are recognized by the address they hold.
static int patchImports(HANDLE module, const Hook* hooks, int hookCount) {
  void* targets[64];
  for (int i = 0; i < hookCount; ++i) {
    HANDLE library;
    targets[i] = 0;
    if (XexGetModuleHandle(hooks[i].library, &library) < 0 ||
        XexGetProcedureAddress(library, hooks[i].ordinal, &targets[i]) < 0) {
      targets[i] = 0;
    }
  }
  void* header = ((ModuleEntry*)module)->xexHeader;
  if (!header || !MmIsAddressValid(header)) return -1;
  const DWORD* imports = (const DWORD*)RtlImageXexHeaderField(header, 0x000103FF);
  if (!imports) return -1;

  // A library with many imports has several records, so the number of names in
  // imports[2] is not the number of records.
  const BYTE* library = (const BYTE*)(imports + 3) + imports[1];
  const BYTE* end = (const BYTE*)imports + imports[0];
  int patched = 0;
  while (library + 0x28 <= end) {
    const DWORD size = *(const DWORD*)library;
    const WORD count = *(const WORD*)(library + 0x26);
    DWORD* const* entries = (DWORD* const*)(library + 0x28);
    for (WORD i = 0; i < count; ++i) {
      DWORD* slot = entries[i];
      if (!MmIsAddressValid(slot)) continue;
      for (int h = 0; h < hookCount; ++h) {
        if (!targets[h] || *slot != (DWORD)targets[h]) continue;
        const DWORD target = (DWORD)hooks[h].target;
        *slot = target;
        flushCode(slot, 4);
        if (i + 1 < count && MmIsAddressValid(entries[i + 1])) {
          DWORD* stub = entries[i + 1];
          stub[0] = 0x3D600000 | (target >> 16);     // lis   r11, high
          stub[1] = 0x616B0000 | (target & 0xFFFF);  // ori   r11, r11, low
          stub[2] = 0x7D6903A6;                      // mtctr r11
          stub[3] = 0x4E800420;                      // bctr
          flushCode(stub, 16);
        }
        ++patched;
        break;
      }
    }
    if (!size) break;
    library += size;
  }
  return patched;
}

int hooksPatchTitle(HANDLE executable) {
  int total = 0;
  ModuleEntry* const first = (ModuleEntry*)executable;
  ModuleEntry* m = first;
  for (int i = 0; m && i < 128 && MmIsAddressValid(m); ++i) {
    // Title code is loaded in this range. System modules are outside of it.
    if (m == first || (m->imageBase >= 0x82000000 && m->imageBase < 0x90000000)) {
      const int patched = patchImports(m, kTitleHooks, ARRAYSIZE(kTitleHooks));
      if (patched > 0) {
        logf("Module at %08X: %d imports redirected", m->imageBase, patched);
        total += patched;
      }
    }
    m = m->next;
    if (m == first) break;
  }
  g_title.hooked = true;
  return total;
}

void hooksNewTitle() {
  s_xnetStarted = s_insecureReported = 0;
  peersReset();
  memset(s_streams, 0, sizeof(s_streams));
}

bool hooksInstallLaunch() {
  HANDLE xam;
  if (XexGetModuleHandle("xam.xex", &xam) < 0) return false;
  return patchImports(xam, kLaunchHooks, ARRAYSIZE(kLaunchHooks)) > 0;
}

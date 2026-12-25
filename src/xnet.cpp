// Replaces XNet addressing and QoS for the title. Players are reached at plain
// IP addresses, which is how Xenia sends its packets.
#include "bridge.h"

struct Known { XNADDR address; XNKID session; bool hasSession; DWORD time; };
enum { kKnown = 64, kLookups = 16, kLookupTargets = 64 };
struct Lookup { XNQOS* result; bool released; bool running; };
struct LookupJob {
  XNQOS* result;
  HANDLE event;
  UINT sessions, total;
  WORD probes;
  XNKID ids[kLookupTargets];
};
struct ListenJob { XNKID id; int size; u8 data[2048]; };

static Lock s_lock;
static Known s_known[kKnown];
static Lookup s_lookups[kLookups];
static const u8 kLoopback[4] = {127, 0, 0, 1};

void xnetReset() {
  s_lock.init();
  memset(s_known, 0, sizeof(s_known));
  memset(s_lookups, 0, sizeof(s_lookups));
}

static Known* knownFind(const void* ip) {
  for (int i = 0; i < kKnown; ++i) {
    if (s_known[i].time && memcmp(&s_known[i].address.inaOnline, ip, 4) == 0) return &s_known[i];
  }
  return 0;
}

void xnetRemember(const XNADDR& address, const XNKID* session) {
  XNADDR a = address;
  if (!a.inaOnline.s_addr) a.inaOnline = a.ina;
  if (!a.inaOnline.s_addr) return;
  Guard guard(s_lock);
  Known* k = knownFind(&a.inaOnline);
  if (!k) {
    k = &s_known[0];
    for (int i = 1; i < kKnown; ++i) {
      if (s_known[i].time < k->time) k = &s_known[i];
    }
    memset(k, 0, sizeof(*k));
  }
  k->address = a;
  k->time = GetTickCount() | 1;
  if (session) {
    k->session = *session;
    k->hasSession = true;
  }
}

void xnetForgetSessions() {
  Guard guard(s_lock);
  for (int i = 0; i < kKnown; ++i) s_known[i].hasSession = false;
}

static void markXbox360(XNADDR* a) {
  a->abOnline[16] = XNET_XNADDR_PLATFORM_XBOX360;
}

void fillLocalAddress(XNADDR* out) {
  NetDll_XNetGetTitleXnAddr(CALLER_TITLE, out);
  memcpy(out->abEnet, g_title.mac, 6);
  if (g_title.online) {
    memcpy(&out->ina, g_title.ip, 4);
    memcpy(&out->inaOnline, g_title.ip, 4);
    out->wPortOnline = BRIDGE_PORT;
  }
  markXbox360(out);
}

void fillRemoteAddress(const core::SessionInfo& s, XNADDR* out) {
  memset(out, 0, sizeof(*out));
  core::parseIpv4(s.hostAddress, (u8*)&out->ina);
  out->inaOnline = out->ina;
  out->wPortOnline = s.port;
  memcpy(out->abEnet, s.mac, 6);
  markXbox360(out);
}

// ---- Replacements, called by the title ---------------------------------------
DWORD hkXNetGetTitleXnAddr(int caller, XNADDR* out) {
  DWORD status = NetDll_XNetGetTitleXnAddr(caller, out);
  if (status == XNET_GET_XNADDR_PENDING || !out || !g_title.online) return status;
  fillLocalAddress(out);
  return status | XNET_GET_XNADDR_ONLINE;
}

int hkXNetXnAddrToInAddr(int, const XNADDR* address, const XNKID* session, IN_ADDR* out) {
  if (!address || !out) return WSAEINVAL;
  if (memcmp(address->abEnet, g_title.mac, 6) == 0) {
    memcpy(out, kLoopback, 4);
    return 0;
  }
  *out = address->inaOnline.s_addr ? address->inaOnline : address->ina;
  if (!out->s_addr) return WSAEINVAL;
  xnetRemember(*address, session);
  return 0;
}

int hkXNetInAddrToXnAddr(int, IN_ADDR in, XNADDR* address, XNKID* session) {
  if (address) memset(address, 0, sizeof(*address));
  if (session) memset(session, 0, sizeof(*session));
  if (memcmp(&in, kLoopback, 4) == 0 || in.s_addr == INADDR_BROADCAST ||
      memcmp(&in, g_title.ip, 4) == 0) {
    if (address) fillLocalAddress(address);
    return 0;
  }
  {
    Guard guard(s_lock);
    Known* k = knownFind(&in);
    if (k && (k->hasSession || !session || !g_title.online)) {
      if (address) *address = k->address;
      if (session && k->hasSession) *session = k->session;
      return 0;
    }
  }

  // Someone contacted us first. The server knows which console has this address.
  XNADDR found;
  memset(&found, 0, sizeof(found));
  found.ina = found.inaOnline = in;
  found.wPortOnline = BRIDGE_PORT;
  markXbox360(&found);
  XNKID id;
  memset(&id, 0, sizeof(id));
  const u8* b = (const u8*)&in;
  bool known = false;
  if (g_title.online) {
    char text[64], mac[20];
    core::Writer w(text, sizeof(text));
    w.fmt("{\"hostAddress\":\"%u.%u.%u.%u\"}", b[0], b[1], b[2], b[3]);
    Reply reply;
    if (httpJson("players/find", w, &reply)) {
      const core::Json player = reply.json();
      known = player.get("macAddress").str(mac, sizeof(mac)) && core::parseMac(mac, found.abEnet);
      u64ToKid(player.get("sessionId").hex64(), &id);
    }
  }
  const bool hasSession = kidToU64(id) != 0;
  if (known) xnetRemember(found, hasSession ? &id : 0);
  if (address) *address = found;
  if (session) *session = id;
  return 0;
}

int hkXNetXnAddrToMachineId(int, const XNADDR* address, ULONGLONG* id) {
  if (!id) return WSAEINVAL;
  *id = 0;
  if (!address || !address->inaOnline.s_addr) return WSAEINVAL;
  u64 v = 0xFA;
  v <<= 8;
  for (int i = 0; i < 6; ++i) v = (v << 8) | address->abEnet[i];
  *id = v;
  return 0;
}

int hkXNetGetXnAddrPlatform(int, const XNADDR* address, DWORD* platform) {
  if (!address || !platform) return WSAEINVAL;
  *platform = address->abOnline[16];
  return 0;
}

// Keys and security associations only matter for encrypted traffic.
int hkXNetRegisterKey(int, const XNKID*, const XNKEY*) { return 0; }
int hkXNetUnregisterKey(int, const XNKID*) { return 0; }
int hkXNetReplaceKey(int, const XNKID*, const XNKID*) { return 0; }
int hkXNetConnect(int, IN_ADDR) {
  Sleep(150);   // As in Xenia: some games fail when the connection is ready at once.
  return 0;
}
DWORD hkXNetGetConnectStatus(int, IN_ADDR) { return XNET_CONNECT_STATUS_CONNECTED; }
int hkXNetUnregisterInAddr(int, IN_ADDR) { return 0; }

int hkXNetServerToInAddr(int, IN_ADDR server, DWORD, IN_ADDR* out) {
  if (!out || !server.s_addr) return WSAEINVAL;
  *out = server;
  return 0;
}
int hkXNetInAddrToServer(int, IN_ADDR in, IN_ADDR* out) {
  if (!in.s_addr) return WSAEINVAL;
  if (out) *out = in;
  return 0;
}
int hkXNetTsAddrToInAddr(int, const TSADDR* address, DWORD, const XNKID*, IN_ADDR* out) {
  if (!address || !out || !address->inaOnline.s_addr) return WSAEINVAL;
  *out = address->inaOnline;
  return 0;
}

// ---- QoS: the server stores each host's data -----------------------------------
static void qosPath(char* out, int cap, const XNKID& id) {
  _snprintf(out, cap, "title/%08X/sessions/%016I64x/qos", g_title.titleId, kidToU64(id));
  out[cap - 1] = 0;
}

static void runListen(void* data) {
  const ListenJob& job = *(ListenJob*)data;
  if (!g_title.online) return;
  char path[96];
  qosPath(path, sizeof(path), job.id);
  Reply reply;
  httpRequest("POST", path, job.data, job.size, false, &reply);
}

int hkXNetQosListen(int, const XNKID* id, const BYTE* data, UINT size, DWORD, DWORD flags) {
  if (!id) return WSAEINVAL;
  if (!(flags & XNET_QOS_LISTEN_SET_DATA) || !data || !size) return 0;
  ListenJob job;
  if (size > sizeof(job.data)) return WSAEMSGSIZE;
  job.id = *id;
  job.size = size;
  memcpy(job.data, data, size);
  workersEnsure();
  workerPost(1, runListen, &job, sizeof(job) - sizeof(job.data) + size);
  return 0;
}

static void freeResult(XNQOS* q) {
  for (UINT i = 0; i < q->cxnqos; ++i) {
    if (q->axnqosinfo[i].pbData) ExFreePool(q->axnqosinfo[i].pbData);
  }
  ExFreePool(q);
}

static Lookup* lookupFind(XNQOS* q) {
  for (int i = 0; i < kLookups; ++i) {
    if (s_lookups[i].result == q) return &s_lookups[i];
  }
  return 0;
}

static void runLookup(void* data) {
  const LookupJob& job = *(LookupJob*)data;
  XNQOS* q = job.result;
  for (UINT i = 0; i < job.total; ++i) {
    {
      Guard guard(s_lock);
      Lookup* lookup = lookupFind(q);
      if (!lookup || lookup->released) break;
    }
    XNQOSINFO& info = q->axnqosinfo[i];
    if (i < job.sessions && g_title.online) {
      char path[96];
      qosPath(path, sizeof(path), job.ids[i]);
      Reply reply;
      if (httpRequest("GET", path, 0, 0, false, &reply) && reply.size > 0 && reply.size < 0xFFFF) {
        BYTE* copy = (BYTE*)ExAllocatePoolWithTag(reply.size, 'XnBq');
        if (copy) {
          memcpy(copy, reply.body, reply.size);
          info.pbData = copy;
          info.cbData = (WORD)reply.size;
          info.bFlags |= XNET_XNQOSINFO_DATA_RECEIVED;
        }
      }
    }
    // The probes themselves aren't sent, so report a good connection as Xenia does.
    info.cProbesXmit = max(job.probes, (WORD)1);
    info.cProbesRecv = job.probes;
    info.wRttMinInMsecs = info.wRttMedInMsecs = 10;
    info.dwUpBitsPerSec = info.dwDnBitsPerSec = 5 * 1024 * 1024;
    __lwsync();
    info.bFlags |= XNET_XNQOSINFO_COMPLETE | XNET_XNQOSINFO_TARGET_CONTACTED;
    --q->cxnqosPending;
  }
  bool release = false;
  {
    Guard guard(s_lock);
    Lookup* lookup = lookupFind(q);
    if (lookup) {
      release = lookup->released;
      lookup->running = false;
      if (release) memset(lookup, 0, sizeof(*lookup));
    }
  }
  if (release) freeResult(q);
  else if (job.event) SetEvent(job.event);
}

int hkXNetQosLookup(int, UINT count, const XNADDR* addresses[], const XNKID* ids[], const XNKEY**,
                    UINT gateways, const IN_ADDR*, const DWORD*, UINT probes, DWORD, DWORD,
                    HANDLE event, XNQOS** out) {
  if (!out || count > kLookupTargets || gateways > kLookupTargets) return WSAEINVAL;
  LookupJob job;
  memset(&job, 0, sizeof(job));
  job.total = count + gateways;
  job.sessions = ids ? count : 0;
  job.event = event;
  job.probes = (WORD)probes;
  for (UINT i = 0; i < job.sessions; ++i) {
    if (!ids[i]) return WSAEINVAL;
    job.ids[i] = *ids[i];
    if (addresses && addresses[i]) xnetRemember(*addresses[i], ids[i]);
  }
  const DWORD size = sizeof(XNQOS) + sizeof(XNQOSINFO) * job.total;
  XNQOS* q = (XNQOS*)ExAllocatePoolWithTag(size, 'XnBq');
  if (!q) return WSAENOBUFS;
  memset(q, 0, size);
  q->cxnqos = q->cxnqosPending = job.total;
  job.result = q;
  {
    Guard guard(s_lock);
    Lookup* lookup = lookupFind(0);
    if (!lookup) {
      ExFreePool(q);
      return WSAENOBUFS;
    }
    lookup->result = q;
    lookup->running = true;
    lookup->released = false;
  }
  *out = q;
  if (event) ResetEvent(event);
  workersEnsure();
  // Without probes the title expects the answer right away.
  if (!probes || !workerPost(1, runLookup, &job, sizeof(job))) runLookup(&job);
  return 0;
}

// Titles use this to test the connection to LIVE.
int hkXNetQosServiceLookup(int caller, DWORD flags, HANDLE event, XNQOS** out) {
  if (!g_title.online) return NetDll_XNetQosServiceLookup(caller, flags, event, out);
  return hkXNetQosLookup(caller, 0, 0, 0, 0, 1, 0, 0, 4, 0, 0, event, out);
}

int hkXNetQosRelease(int caller, XNQOS* q) {
  if (!q) return WSAEINVAL;
  {
    Guard guard(s_lock);
    Lookup* lookup = lookupFind(q);
    if (!lookup) return NetDll_XNetQosRelease(caller, q);
    if (lookup->running) {
      lookup->released = true;   // The worker frees it.
      return 0;
    }
    memset(lookup, 0, sizeof(*lookup));
  }
  freeResult(q);
  return 0;
}

int hkXNetQosGetListenStats(int, const XNKID*, XNQOSLISTENSTATS* stats) {
  if (!stats) return WSAEINVAL;
  const DWORD size = stats->dwSizeOfStruct;
  memset(stats, 0, sizeof(*stats));
  stats->dwSizeOfStruct = size;
  return 0;
}

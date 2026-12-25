// Opens the game's ports on the router with UPnP, as Xenia does, so players on
// other internet connections can reach this console.
#include "bridge.h"

enum { kEntries = 24, kLease = 3600, kRenewMs = 30 * 60 * 1000, kRetryMs = 60 * 1000,
       kSearchAgainMs = 5 * 60 * 1000 };
static const char kName[] = "XeniaBridge";

struct Entry {
  u16 port;          // 0 when unused.
  bool udp;
  bool wanted;       // The running title has it bound.
  bool open;         // The router sends it here.
  DWORD next;        // When to open, renew or retry it.
  int reported;      // The last error that was logged.
  char client[16];   // This console, when open is set.
};
struct Router {
  bool found;
  sockaddr_in address;
  char service[80], path[128];
};

static Lock s_lock;
static Entry s_entries[kEntries];
static Router s_router;
static DWORD s_nextSearch;
static bool s_missing;

// Entries that are open stay in the list, so upnpTick can close them.
void upnpReset() {
  s_lock.init();
  for (int i = 0; i < kEntries; ++i) s_entries[i].wanted = false;
  s_nextSearch = GetTickCount();
  s_missing = false;
}

void upnpWant(u16 port, bool udp) {
  // The system uses 3074 and opens it itself.
  if (!port || port == 3074) return;
  Guard guard(s_lock);
  Entry* use = 0;
  for (int i = 0; i < kEntries; ++i) {
    Entry& e = s_entries[i];
    if (e.port == port && e.udp == udp) {
      e.wanted = true;
      return;
    }
    if (!e.port && !use) use = &e;
  }
  if (!use) return;
  memset(use, 0, sizeof(*use));
  use->port = port;
  use->udp = udp;
  use->wanted = true;
  use->next = GetTickCount();
}

bool upnpAnyOpen() {
  for (int i = 0; i < kEntries; ++i) {
    if (s_entries[i].open) return true;
  }
  return false;
}

// ---- Finding the router ----------------------------------------------------------
static bool describe(const sockaddr_in& at, const char* path) {
  char header[256];
  core::Writer w(header, sizeof(header));
  const u8* ip = (const u8*)&at.sin_addr;
  w.fmt("GET %s HTTP/1.1\r\nHost: %u.%u.%u.%u:%u\r\nConnection: close\r\n\r\n", path, ip[0], ip[1],
        ip[2], ip[3], ntohs(at.sin_port));
  Reply reply;
  if (!w.ok() || !httpExchange(at, w, 0, 0, &reply) || !reply.ok()) return false;
  Router r;
  memset(&r, 0, sizeof(r));
  char control[160];
  if (!core::igdParse(reply.body, reply.size, r.service, sizeof(r.service), control, sizeof(control))) return false;
  r.address = at;
  if (strncmp(control, "http://", 7) == 0) {
    char host[64];
    u16 port;
    if (!core::parseServer(control, host, sizeof(host), &port, r.path, sizeof(r.path))) return false;
    r.address.sin_port = htons(port);   // Always the same machine.
  } else {
    _snprintf(r.path, sizeof(r.path) - 1, "%s%s", control[0] == '/' ? "" : "/", control);
  }
  r.found = true;
  s_router = r;
  logf("Router found at %u.%u.%u.%u:%u", ip[0], ip[1], ip[2], ip[3], ntohs(r.address.sin_port));
  return true;
}

static bool ask() {
  SOCKET s = NetDll_socket(CALLER_SYSTEM, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s == INVALID_SOCKET) return false;
  BOOL on = TRUE;
  NetDll_setsockopt(CALLER_SYSTEM, s, SOL_SOCKET, OPT_MARK_INSECURE, (char*)&on, sizeof(on));
  NetDll_setsockopt(CALLER_SYSTEM, s, SOL_SOCKET, SO_BROADCAST, (char*)&on, sizeof(on));
  u_long nonblocking = 1;
  NetDll_ioctlsocket(CALLER_SYSTEM, s, FIONBIO, &nonblocking);
  static const char search[] =
      "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
      "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
  // The usual multicast address first. The console may not allow it, so the
  // search is also sent to everyone and to the most likely router address.
  const u8 targets[3][4] = {{239, 255, 255, 250}, {255, 255, 255, 255},
                            {g_title.lan[0], g_title.lan[1], g_title.lan[2], 1}};
  bool found = false;
  for (int round = 0; round < 2 && !found; ++round) {
    for (int i = 0; i < 3; ++i) {
      sockaddr_in to;
      memset(&to, 0, sizeof(to));
      to.sin_family = AF_INET;
      to.sin_port = htons(1900);
      memcpy(&to.sin_addr, targets[i], 4);
      NetDll_sendto(CALLER_SYSTEM, s, search, sizeof(search) - 1, 0, (sockaddr*)&to, sizeof(to));
    }
    for (int answers = 0; answers < 8 && !found && httpWait(s, false, 2); ++answers) {
      char text[1024], url[160], host[64], path[128];
      sockaddr_in from;
      int fromSize = sizeof(from);
      const int n = NetDll_recvfrom(CALLER_SYSTEM, s, text, sizeof(text), 0, (sockaddr*)&from, &fromSize);
      if (n <= 0) continue;
      u16 port;
      u8 ip[4];
      if (!core::httpHeader(text, n, "location", url, sizeof(url)) ||
          !core::parseServer(url, host, sizeof(host), &port, path, sizeof(path)) ||
          !core::parseIpv4(host, ip) || memcmp(ip, &from.sin_addr, 4) != 0) continue;
      from.sin_port = htons(port);
      found = describe(from, path[0] ? path : "/");
    }
  }
  NetDll_closesocket(CALLER_SYSTEM, s);
  return found;
}

static bool findRouter() {
  if (s_router.found) return true;
  if ((LONG)(GetTickCount() - s_nextSearch) < 0) return false;
  bool found = ask();
  if (!found) {   // Many routers use this address for it.
    sockaddr_in at;
    memset(&at, 0, sizeof(at));
    at.sin_family = AF_INET;
    memcpy(&at.sin_addr, g_title.lan, 3);
    ((u8*)&at.sin_addr)[3] = 1;
    at.sin_port = htons(1900);
    found = describe(at, "/rootDesc.xml");
    at.sin_port = htons(5000);
    found = found || describe(at, "/rootDesc.xml");
  }
  if (found) return true;
  s_nextSearch = GetTickCount() + kSearchAgainMs;
  if (!s_missing) {
    s_missing = true;
    logf("ERROR: no router with UPnP was found. Turn UPnP on, or forward the ports above to %u.%u.%u.%u",
         g_title.lan[0], g_title.lan[1], g_title.lan[2], g_title.lan[3]);
    notifyUser(L"XeniaBridge: router ports are not open");
  }
  return false;
}

// ---- Requests to the router --------------------------------------------------------
enum { NO_REPLY = -1, NO_ENTRY = 714, LEASE_NOT_SUPPORTED = 725 };

// Returns 0, or the router's error code.
static int soap(const char* action, const core::Writer& arguments, Reply* reply) {
  char body[1024], header[512];
  core::Writer b(body, sizeof(body)), h(header, sizeof(header));
  b.fmt("<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
        "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
        "<u:%s xmlns:u=\"%s\">%s</u:%s></s:Body></s:Envelope>",
        action, s_router.service, arguments.p, action);
  const u8* ip = (const u8*)&s_router.address.sin_addr;
  h.fmt("POST %s HTTP/1.1\r\nHost: %u.%u.%u.%u:%u\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPAction: \"%s#%s\"\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
        s_router.path, ip[0], ip[1], ip[2], ip[3], ntohs(s_router.address.sin_port), s_router.service,
        action, b.len);
  if (!arguments.ok() || !b.ok() || !h.ok()) return NO_REPLY;
  if (!httpExchange(s_router.address, h, body, b.len, reply)) {
    s_router.found = false;   // It may have restarted, look for it again.
    return NO_REPLY;
  }
  if (reply->ok()) return 0;
  char code[8];
  if (core::xmlText(reply->body, reply->size, "errorCode", code, sizeof(code))) return atoi(code);
  return reply->status;
}

static void portArguments(core::Writer& w, const Entry& e) {
  w.fmt("<NewRemoteHost></NewRemoteHost><NewExternalPort>%u</NewExternalPort><NewProtocol>%s</NewProtocol>",
        e.port, e.udp ? "UDP" : "TCP");
}
static void findOwner(const Entry& e, char* owner, int ownerCap, char* name, int nameCap) {
  char text[256];
  core::Writer w(text, sizeof(text));
  portArguments(w, e);
  Reply reply;
  owner[0] = name[0] = 0;
  if (soap("GetSpecificPortMappingEntry", w, &reply) != 0) return;
  core::xmlText(reply.body, reply.size, "NewInternalClient", owner, ownerCap);
  core::xmlText(reply.body, reply.size, "NewPortMappingDescription", name, nameCap);
}
static int removePort(const Entry& e) {
  char text[256];
  core::Writer w(text, sizeof(text));
  portArguments(w, e);
  Reply reply;
  const int error = soap("DeletePortMapping", w, &reply);
  return error == NO_ENTRY ? 0 : error;
}
static int addPort(const Entry& e, const char* lan, int lease) {
  char text[640];
  core::Writer w(text, sizeof(text));
  portArguments(w, e);
  w.fmt("<NewInternalPort>%u</NewInternalPort><NewInternalClient>%s</NewInternalClient>"
        "<NewEnabled>1</NewEnabled><NewPortMappingDescription>%s</NewPortMappingDescription>"
        "<NewLeaseDuration>%d</NewLeaseDuration>", e.port, lan, kName, lease);
  Reply reply;
  return soap("AddPortMapping", w, &reply);
}

static void openPort(Entry* e) {
  char lan[16], owner[40], name[80];
  _snprintf(lan, sizeof(lan), "%u.%u.%u.%u", g_title.lan[0], g_title.lan[1], g_title.lan[2], g_title.lan[3]);
  const char* kind = e->udp ? "UDP" : "TCP";
  int error;
  findOwner(*e, owner, sizeof(owner), name, sizeof(name));
  if (!s_router.found) return;
  const bool mine = strcmp(owner, lan) == 0, wasOpen = e->open;
  // A port can only go to one device. Xenia leaves its ports behind when it is
  // closed by force, so those are taken over. Others are left alone.
  if (owner[0] && !mine && strncmp(name, "Xenia", 5) != 0) {
    if (e->reported != 1) logf("ERROR: router port %u (%s) belongs to %s, \"%s\"", e->port, kind, owner, name);
    error = 1;
  } else {
    // Noted before asking the router, because the title can end at any moment.
    strcpy(e->client, lan);
    e->open = true;
    error = owner[0] ? removePort(*e) : 0;   // Renewing needs this too.
    if (!error) error = addPort(*e, lan, kLease);
    if (error == LEASE_NOT_SUPPORTED) error = addPort(*e, lan, 0);
    if (error && e->reported != error) {
      logf("ERROR: the router refused port %u (%s), error %d%s%s", e->port, kind, error,
           owner[0] && !mine ? ". It is still in use by Xenia on " : "", mine ? "" : owner);
    }
    if (!error && !wasOpen) {
      logf("Router port %u (%s) now goes to this console%s%s", e->port, kind,
           owner[0] && !mine ? ", it went to Xenia on " : "", mine ? "" : owner);
    }
  }
  if (error && !e->reported) notifyUser(L"XeniaBridge: router port in use, see the log");
  e->reported = error;
  e->open = error == 0;
  e->next = GetTickCount() + (error ? kRetryMs : kRenewMs);
}

// Closes what is no longer needed. Safe without a title.
void upnpTidy() {
  for (int i = 0; i < kEntries; ++i) {
    Entry e;
    {
      Guard guard(s_lock);
      e = s_entries[i];
      if (!e.port || e.wanted) continue;
      memset(&s_entries[i], 0, sizeof(Entry));
    }
    if (!e.open || !s_router.found) continue;
    char owner[40], name[80];
    findOwner(e, owner, sizeof(owner), name, sizeof(name));
    if (strcmp(owner, e.client) == 0) removePort(e);
  }
}

// Runs about once a second on its own worker.
void upnpTick() {
  upnpTidy();
  // Without a router in between, the server sees the console's own address.
  if (!g_title.online || memcmp(g_title.ip, g_title.lan, 4) == 0) return;
  for (int i = 0; i < kEntries; ++i) {
    // Only this thread changes an entry that is in use.
    Entry& e = s_entries[i];
    if (!e.port || !e.wanted || (LONG)(GetTickCount() - e.next) < 0) continue;
    if (!findRouter()) return;
    openPort(&e);
  }
}

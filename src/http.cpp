// A small HTTP client for the web services. It runs on the system side of the
// network stack, so it works even before the title starts its own networking.
#include "bridge.h"

enum { kConnectTimeout = 4, kReplyTimeout = 15, kMaxReply = 96 * 1024, kMaxOpen = 8 };

static Lock s_lock;
static bool s_started;
static u8 s_serverIp[4];
static bool s_resolved;
static SOCKET s_open[kMaxOpen];   // Closed on title change if a thread was killed.

void httpReset() {
  static bool initialized;
  if (!initialized) {
    initialized = true;
    for (int i = 0; i < kMaxOpen; ++i) s_open[i] = INVALID_SOCKET;
  }
  s_lock.init();
  for (int i = 0; i < kMaxOpen; ++i) {
    if (s_open[i] != INVALID_SOCKET) NetDll_closesocket(CALLER_SYSTEM, s_open[i]);
    s_open[i] = INVALID_SOCKET;
  }
  s_resolved = false;
}

static bool start() {
  Guard guard(s_lock);
  if (!s_started) {
    XNetStartupParams params;
    memset(&params, 0, sizeof(params));
    params.cfgSizeOfStruct = sizeof(params);
    params.cfgFlags = XNET_STARTUP_BYPASS_SECURITY;
    int xnet = NetDll_XNetStartup(CALLER_SYSTEM, &params);
    WSADATA data;
    int wsa = NetDll_WSAStartup(CALLER_SYSTEM, MAKEWORD(2, 2), &data);
    s_started = wsa == 0;
    if (!s_started) logf("Network start failed: XNet %d, Winsock %d", xnet, wsa);
  }
  return s_started;
}

static bool resolve(u8 ip[4]) {
  {
    Guard guard(s_lock);
    if (s_resolved) {
      memcpy(ip, s_serverIp, 4);
      return true;
    }
  }
  if (!core::parseIpv4(g_settings.host, ip)) {
    XNDNS* dns = 0;
    if (NetDll_XNetDnsLookup(CALLER_SYSTEM, g_settings.host, 0, &dns) != 0 || !dns) return false;
    for (int i = 0; i < 100 && dns->iStatus == WSAEINPROGRESS; ++i) Sleep(50);
    const bool found = dns->iStatus == 0 && dns->cina > 0;
    if (found) memcpy(ip, &dns->aina[0], 4);
    NetDll_XNetDnsRelease(CALLER_SYSTEM, dns);
    if (!found) {
      logf("Could not find the server name %s", g_settings.host);
      return false;
    }
  }
  Guard guard(s_lock);
  memcpy(s_serverIp, ip, 4);
  s_resolved = true;
  return true;
}

static void track(SOCKET from, SOCKET to) {
  Guard guard(s_lock);
  for (int i = 0; i < kMaxOpen; ++i) {
    if (s_open[i] == from) {
      s_open[i] = to;
      return;
    }
  }
}

bool httpWait(SOCKET s, bool write, int seconds) {
  fd_set ready, failed;
  FD_ZERO(&ready);
  FD_ZERO(&failed);
  ready.fd_count = 1;
  ready.fd_array[0] = s;
  failed = ready;
  timeval time = {seconds, 0};
  int n = NetDll_select(CALLER_SYSTEM, 0, write ? 0 : &ready, write ? &ready : 0, &failed, &time);
  return n > 0 && NetDll___WSAFDIsSet(s, &ready);
}

// One connection. Without tls the data is sent as it is.
struct Stream { SOCKET s; void* tls; };

static int socketSend(void* p, const u8* data, size_t size) {
  const SOCKET s = ((Stream*)p)->s;
  for (;;) {
    if (!httpWait(s, true, kReplyTimeout)) return -1;
    const int n = NetDll_send(CALLER_SYSTEM, s, (const char*)data, (int)size, 0);
    if (n > 0) return n;
    if (n == 0 || NetDll_WSAGetLastError() != WSAEWOULDBLOCK) return -1;
  }
}
// 0 when the other side closed the connection.
static int socketRecv(SOCKET s, char* data, int size) {
  for (;;) {
    if (!httpWait(s, false, kReplyTimeout)) return -1;
    const int n = NetDll_recv(CALLER_SYSTEM, s, data, size, 0);
    if (n >= 0 || NetDll_WSAGetLastError() != WSAEWOULDBLOCK) return n;
  }
}
static int tlsSocketRecv(void* p, u8* data, size_t size) {
  const int n = socketRecv(((Stream*)p)->s, (char*)data, (int)size);
  return n > 0 ? n : -1;
}

static bool sendAll(Stream& stream, const char* data, int size) {
  if (stream.tls) return core::tlsSend(stream.tls, data, size);
  while (size > 0) {
    const int n = socketSend(&stream, (const u8*)data, size);
    if (n <= 0) return false;
    data += n;
    size -= n;
  }
  return true;
}

static bool secure(Stream& stream, const char* host) {
  stream.tls = ExAllocatePoolWithTag(core::tlsSize(), 'XnBt');
  if (!stream.tls) return false;
  u8 seed[32];
  XeCryptRandom(seed, sizeof(seed));
  LARGE_INTEGER time;   // In 100 ns since 1601.
  KeQuerySystemTime(&time);
  const u64 seconds = (u64)time.QuadPart / 10000000;
  const core::TlsTime now = {(u32)(seconds / 86400) + 584754, (u32)(seconds % 86400)};
  const core::TlsIo io = {&stream, socketSend, tlsSocketRecv};
  core::tlsStart(stream.tls, host, io, seed, sizeof(seed), now);
  return true;
}

static bool receive(Stream& stream, Reply* reply) {
  char* data = (char*)ExAllocatePoolWithTag(kMaxReply, 'XnBr');
  if (!data) return false;
  reply->memory = data;
  int size = 0;
  for (;;) {
    core::HttpResponse parsed;
    if (core::httpParse(data, size, false, &parsed)) {
      reply->status = parsed.status;
      reply->body = parsed.body;
      reply->size = parsed.bodySize;
      return true;
    }
    if (size == kMaxReply) return false;
    const int n = stream.tls ? core::tlsRecv(stream.tls, data + size, kMaxReply - size)
                             : socketRecv(stream.s, data + size, kMaxReply - size);
    if (n < 0) return false;
    if (n == 0) {
      if (!core::httpParse(data, size, true, &parsed)) return false;
      reply->status = parsed.status;
      reply->body = parsed.body;
      reply->size = parsed.bodySize;
      return true;
    }
    size += n;
  }
}

bool httpExchange(const sockaddr_in& address, const core::Writer& header, const void* body, int size,
                  Reply* reply, const char* secureHost) {
  if (!start()) return false;
  SOCKET s = NetDll_socket(CALLER_SYSTEM, AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s == INVALID_SOCKET) {
    logf("HTTP: no socket, error %d", NetDll_WSAGetLastError());
    return false;
  }
  track(INVALID_SOCKET, s);
  BOOL on = TRUE;
  NetDll_setsockopt(CALLER_SYSTEM, s, SOL_SOCKET, OPT_MARK_INSECURE, (char*)&on, sizeof(on));
  u_long nonblocking = 1;
  NetDll_ioctlsocket(CALLER_SYSTEM, s, FIONBIO, &nonblocking);

  bool done = NetDll_connect(CALLER_SYSTEM, s, (sockaddr*)&address, sizeof(address)) == 0;
  if (!done) {
    done = NetDll_WSAGetLastError() == WSAEWOULDBLOCK && httpWait(s, true, kConnectTimeout);
  }
  Stream stream = {s, 0};
  if (!done) {
    Guard guard(s_lock);
    s_resolved = false;   // A name can have several addresses, or move.
  }
  done = done && (!secureHost || secure(stream, secureHost)) && sendAll(stream, header.p, header.len) &&
         (!body || sendAll(stream, (const char*)body, size)) && receive(stream, reply);
  if (stream.tls) {
    const int error = core::tlsError(stream.tls);
    if (!done && error) logf("ERROR: https to %s failed (%d): %s", secureHost, error, core::tlsErrorText(error));
    ExFreePool(stream.tls);
  }
  track(s, INVALID_SOCKET);
  NetDll_closesocket(CALLER_SYSTEM, s);

  return done;
}

bool httpRequest(const char* method, const char* path, const void* body, int size, bool isJson,
                 Reply* reply) {
  reply->status = 0;
  sockaddr_in address;
  memset(&address, 0, sizeof(address));
  address.sin_family = AF_INET;
  address.sin_port = htons(g_settings.port);
  if (!start() || !resolve((u8*)&address.sin_addr)) return false;

  char header[640], port[8] = "";
  if (g_settings.port != (g_settings.secure ? 443 : 80)) _snprintf(port, sizeof(port), ":%u", g_settings.port);
  core::Writer w(header, sizeof(header));
  w.fmt("%s %s/v1/%s HTTP/1.1\r\nHost: %s%s\r\nUser-Agent: XeniaBridge/1.0 (Xbox 360)\r\n"
        "Accept: application/json\r\nConnection: close\r\n",
        method, g_settings.path, path, g_settings.host, port);
  if (body) {
    w.fmt("Content-Type: %s\r\nContent-Length: %d\r\n",
          isJson ? "application/json" : "application/x-www-form-urlencoded", size);
  }
  w.fmt("\r\n");
  if (!w.ok()) return false;

  const bool done = httpExchange(address, w, body, size, reply, g_settings.secure ? g_settings.host : 0);
  if (!done) logf("%s %s: no reply from the server", method, path);
  else if (reply->status >= 301 && reply->status <= 308) {
    logf("%s %s: HTTP %d. The server moved. If it uses https, write Server = https://...", method, path, reply->status);
  } else if (!reply->ok()) logf("%s %s: HTTP %d %.*s", method, path, reply->status,
                              min(reply->size, 160), reply->body);
  else LOGV("%s %s: HTTP %d", method, path, reply->status);
  return done && reply->ok();
}

bool httpJson(const char* path, const core::Writer& body, Reply* reply) {
  if (!body.ok()) {
    logf("POST %s: request too large", path);
    return false;
  }
  return httpRequest("POST", path, body.p, body.len, true, reply);
}

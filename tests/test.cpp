// Runs the compiled plugin against a real Xenia-WebServices server. The "game"
// calls the same functions a title would, and the other player behaves like
// Xenia: same requests, plain UDP, its own address.
#include "machine.h"
#include <algorithm>
#include <mutex>
#include <thread>

static int s_checks, s_failed;
static void check(bool ok, const char* what, const std::string& got = "") {
  ++s_checks;
  if (!ok) ++s_failed;
  printf("  %s %s%s%s\n", ok ? "ok  " : "FAIL", what, !ok && !got.empty() ? " got: " : "", ok ? "" : got.substr(0, 400).c_str());
}
static std::string hex(u64 v, int n) { char t[20]; sprintf(t, "%0*llx", n, v); return t; }
static std::string upper(std::string s) { for (auto& c : s) c = (char)toupper(c); return s; }

// ---- The Xenia player -------------------------------------------------------------
static const char* kXeniaIp = "127.0.0.2";
static const u64 kXeniaXuid = 0x0009000012345678ull;
static u16 s_port;
static std::string s_server, s_named;   // As written in the ini.
struct Http { int status = 0; std::string body; };
static Http http(const std::string& method, const std::string& path, const std::string& body = "", const char* type = "application/json") {
  Http out;
  SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  sockaddr_in from = {}, to = {}; from.sin_family = to.sin_family = AF_INET;
  from.sin_addr.s_addr = inet_addr(kXeniaIp); to.sin_addr.s_addr = inet_addr("127.0.0.1"); to.sin_port = htons(s_port);
  bind(s, (sockaddr*)&from, sizeof(from));
  if (connect(s, (sockaddr*)&to, sizeof(to))) die("the server is not running on port %u", s_port);
  std::string q = method + " /v1/" + path + " HTTP/1.0\r\nHost: test\r\nConnection: close\r\n";
  if (!body.empty()) q += std::string("Content-Type: ") + type + "\r\nContent-Length: " + std::to_string(body.size()) + "\r\n";
  q += "\r\n" + body;
  send(s, q.data(), (int)q.size(), 0);
  std::string r; char b[8192]; int n;
  while ((n = recv(s, b, sizeof(b), 0)) > 0) r.append(b, n);
  closesocket(s);
  if (r.size() > 12) out.status = atoi(r.c_str() + 9);
  size_t at = r.find("\r\n\r\n"); if (at != std::string::npos) out.body = r.substr(at + 4);
  return out;
}
static bool has(const Http& h, const std::string& text) { return h.body.find(text) != std::string::npos; }
static std::string base64(const std::string& d) {
  const char* t = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; std::string o;
  for (size_t i = 0; i < d.size(); i += 3) { u32 v = (u8)d[i] << 16; if (i + 1 < d.size()) v |= (u8)d[i + 1] << 8; if (i + 2 < d.size()) v |= (u8)d[i + 2];
    o += t[v >> 18]; o += t[(v >> 12) & 63]; o += i + 1 < d.size() ? t[(v >> 6) & 63] : '='; o += i + 2 < d.size() ? t[v & 63] : '='; }
  return o;
}
static std::string prop32(u32 id, u32 v) {   // Same bytes as Property::SerializeToBase64 in Xenia.
  std::string d(20, 0); memcpy(&d[0], &id, 4); d[4] = (char)(id >> 28); v = _byteswap_ulong(v); memcpy(&d[12], &v, 4); return "\"" + base64(d) + "\"";
}

// ---- A router with UPnP -------------------------------------------------------------
struct Mapping { std::string client, name, lease; };
static std::mutex s_routerLock;
static std::map<std::string, Mapping> s_mappings;   // "UDP 27015"
static int s_routerCalls; static bool s_refuseDelete, s_permanentOnly;
static std::string tag(const std::string& x, const std::string& t) { size_t b = x.find("<" + t + ">"); if (b == std::string::npos) return ""; b += t.size() + 2; return x.substr(b, x.find("</", b) - b); }
static std::string routerAnswer(const std::string& q) {
  std::lock_guard<std::mutex> guard(s_routerLock); ++s_routerCalls;
  int status = 200; std::string body;
  auto fail = [&](int code) { status = 500; body = "<s:Fault><errorCode>" + std::to_string(code) + "</errorCode></s:Fault>"; };
  if (q.compare(0, 18, "GET /rootDesc.xml ") == 0) body = "<root><serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service></serviceList>"
      "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>x</serviceId><controlURL>/ctl/IPConn</controlURL></service></root>";
  else if (q.compare(0, 17, "POST /ctl/IPConn ") || q.find("SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#") == std::string::npos) status = 404;
  else {
    const std::string key = tag(q, "NewProtocol") + " " + tag(q, "NewExternalPort"); auto at = s_mappings.find(key);
    if (q.find("#GetSpecific") != std::string::npos) { if (at == s_mappings.end()) fail(714); else body = "<NewInternalClient>" + at->second.client + "</NewInternalClient><NewPortMappingDescription>" + at->second.name + "</NewPortMappingDescription>"; }
    else if (q.find("#Delete") != std::string::npos) { if (at == s_mappings.end()) fail(714); else if (s_refuseDelete) fail(606); else s_mappings.erase(at); }
    else if (at != s_mappings.end()) fail(718);
    else if (s_permanentOnly && tag(q, "NewLeaseDuration") != "0") fail(725);
    else if (tag(q, "NewInternalPort") != tag(q, "NewExternalPort")) fail(402);
    else s_mappings[key] = {tag(q, "NewInternalClient"), tag(q, "NewPortMappingDescription"), tag(q, "NewLeaseDuration")};
  }
  return "HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
}
static void startRouter() {
  static SOCKET u, t; sockaddr_in a = {}; a.sin_family = AF_INET; a.sin_addr.s_addr = inet_addr("127.0.0.9"); int n = sizeof(a);
  u = socket(AF_INET, SOCK_DGRAM, 0); bind(u, (sockaddr*)&a, n); getsockname(u, (sockaddr*)&a, &n); g_ssdpPort = ntohs(a.sin_port);
  a.sin_port = 0; t = socket(AF_INET, SOCK_STREAM, 0); bind(t, (sockaddr*)&a, n); listen(t, 8); getsockname(t, (sockaddr*)&a, &n); const u16 web = ntohs(a.sin_port);
  std::thread([web] { for (;;) { char b[2048]; sockaddr_in f; int fl = sizeof(f); int got = recvfrom(u, b, sizeof(b), 0, (sockaddr*)&f, &fl); if (got <= 0 || std::string(b, got).find("M-SEARCH") != 0) continue;
    std::string r = "HTTP/1.1 200 OK\r\nST: x\r\nLOCATION: http://127.0.0.9:" + std::to_string(web) + "/rootDesc.xml\r\n\r\n"; sendto(u, r.data(), (int)r.size(), 0, (sockaddr*)&f, fl); } }).detach();
  std::thread([] { for (;;) { SOCKET c = accept(t, 0, 0); if (c == INVALID_SOCKET) continue; std::string q; char b[2048]; int got;
    for (;;) { size_t h = q.find("\r\n\r\n"); if (h != std::string::npos) { size_t l = q.find("Content-Length: "); if (l == std::string::npos || q.size() >= h + 4 + atoi(q.c_str() + l + 16)) break; }
      if ((got = recv(c, b, sizeof(b), 0)) <= 0) break; q.append(b, got); }
    std::string r = routerAnswer(q); send(c, r.data(), (int)r.size(), 0); shutdown(c, SD_SEND); recv(c, b, sizeof(b), 0); closesocket(c); } }).detach();
}
static std::string mappedTo(const std::string& key) { std::lock_guard<std::mutex> g(s_routerLock); auto i = s_mappings.find(key); return i == s_mappings.end() ? "" : i->second.client; }

// ---- The game --------------------------------------------------------------------
static const u32 kTitle = 0x4D5307E6;
static const std::string kSessions = "title/4D5307E6/sessions";
static const u64 kXuid = 0x0009000000AABBCCull;   // From offline XUID E00000AABBCC.
static Module s_game;
static u32 X(u32 ord, std::vector<u64> args) { return (u32)call(thunk(s_game, XAM, ord), args); }
static bool wait(std::function<bool()> done, int ms = 6000) {
  u64 end = GetTickCount64() + ms;
  while (!done()) { if (GetTickCount64() > end) return false; yield(); }
  return true;
}
static u32 dwords(std::vector<u32> v) { u32 a = alloc((u32)v.size() * 4); for (size_t i = 0; i < v.size(); ++i) w32(a + (u32)i * 4, v[i]); return a; }
static u32 s_last;   // Extended error of the last asynchronous call.
static u32 async(u32 msg, u32 buffer, u32 size) {
  u32 o = alloc(28), event = createEvent(false); memset(g_mem + o, 0, 28); w32(o + 12, event);
  u32 r = X(0x1F7, {0xFB, msg, o, buffer, size});
  if (r) { s_last = r; return r; }
  memset(g_mem + buffer, 0xEE, size);   // Titles reuse the stack right away.
  if (!wait([&] { return eventSet(event); }, 15000)) die("message %X never finished", msg);
  s_last = r32(o + 24);
  return X(0x1FB, {o, 0, 1});
}
static u32 sync(u32 msg, u32 buffer, u32 size) { return X(0x1F7, {0xFB, msg, 0, buffer, size}); }
static std::string ipAt(u32 a) { in_addr i; memcpy(&i, g_mem + a, 4); return inet_ntoa(i); }

static const std::vector<Import> kImports = {
  {XAM,1},{XAM,0x24},{XAM,0x33},{XAM,0x50},{XAM,3},{XAM,4},{XAM,0xB},{XAM,0xC},{XAM,0x14},{XAM,0x15},{XAM,0x18},{XAM,0x19},{XAM,0x37},{XAM,0x38},{XAM,0x39},{XAM,0x3A},
  {XAM,0x3C},{XAM,0x3F},{XAM,0x40},{XAM,0x41},{XAM,0x42},{XAM,0x45},{XAM,0x46},{XAM,0x47},{XAM,0x48},{XAM,0x49},{XAM,0x4D},{XAM,0x51},{XAM,0x52},{XAM,0x1F4},{XAM,0x1F7},{XAM,0x1F8},
  {XAM,0x1FB},{XAM,0x1FC},{XAM,0x20A},{XAM,0x210},{XAM,0x211},{XAM,0x212},{XAM,0x21B},{XAM,0x221},{XAM,0x227},{XAM,0x28B},{XAM,0x36},{XAM,0x191},{XAM,0x217},{XAM,0x222},{KRNL,0x199}};

static void launch(u32 base, u32 titleId) {
  g_titleContext = false;
  g_events.clear(); g_native.clear();
  g_next = makeModule(base, "default.xex", titleId, kImports);
  u32 name = alloc(64), args = alloc(16); strcpy((char*)g_mem + name, "default.xex"); strcpy((char*)g_mem + args, "-map de_dust");
  call(thunk(g_xam, KRNL, 0x198), {name, args, 0, 0});
  if (g_commandLine != "-map de_dust" || rstr(args) != "-map de_dust") die("the launch lost the title's command line");
  s_game = g_next; g_titleContext = true;
}
static bool patched(u32 ord) { return r32(thunk(s_game, XAM, ord) - 16) != trap(XAM, ord); }
static bool online() { return wait([] { return X(0x210, {0}) == 2; }); }

static void writeIni(const std::string& dir, const std::string& text) {
  FILE* f = fopen((dir + "\\XeniaBridge.ini").c_str(), "wb"); fwrite(text.data(), 1, text.size(), f); fclose(f);
}
static u32 hostSession(u32 obj, u32 flags, u32 info, u32 nonce) {
  return async(0xB0010, dwords({obj, flags, 6, 2, 0, info, nonce}), 0x1C);
}
static std::string searchBody(u32 mode, u32 type) {
  return "{\"searchIndex\":0,\"resultsCount\":10,\"numUsers\":1,\"searcher_xuid\":\"" + upper(hex(kXeniaXuid, 16)) + "\",\"filters\":[" + prop32(0x800B, mode) + "," + prop32(0x800A, type) + "]}";
}
static void setContext(u32 id, u32 value) {
  u32 b = dwords({0, 0, 0, 0, id, value});
  X(0x1F4, {0xFB, 0xB0006, b, 0});
}

static std::string readLog(const std::string& dir) {
  std::string s; FILE* f = fopen((dir + "\\XeniaBridge.log").c_str(), "rb"); if (!f) return s;
  char b[4096]; size_t n; while ((n = fread(b, 1, sizeof(b), f)) > 0) s.append(b, n); fclose(f); return s;
}
static bool logged(const std::string& dir, const char* text) { return readLog(dir).find(text) != std::string::npos; }
// A launch that doesn't go through the hooked function.
static void launchUnseen(u32 base, u32 titleId) {
  endTitle(); g_events.clear(); g_native.clear();
  g_next = makeModule(base, "default.xex", titleId, kImports);
  w32(g_exeVar, g_next.entry); s_game = g_next; g_titleContext = true;
}
static u32 pluginEntry() {   // Entry point field of the XEX header.
  u32 h = g_plugin.header;
  for (u32 i = 0; i < r32(h + 0x14); ++i) if (r32(h + 0x18 + i * 8) == 0x00010100) return r32(h + 0x1C + i * 8);
  die("no entry point");
}

int main(int argc, char** argv) {
  if (argc < 5) { printf("test basefile xex workdir port\n"); return 2; }
  s_port = (u16)atoi(argv[4]);
  const std::string dir = argv[3];
  s_server = argc > 5 ? argv[5] : "127.0.0.1:" + std::to_string(s_port); s_named = argc > 5 ? argv[5] : "localhost:" + std::to_string(s_port);
  remove((dir + "\\Plugins\\XeniaBridge.ini").c_str());   // Left by a run that was stopped.
  machineInit(argv[1], argv[2], argv[3]);
  g_xam = makeModule(0x81600000, "xam.xex", 0, {{KRNL, 0x198}, {KRNL, 0x199}});
  g_signin[0] = 1; g_offlineXuid[0] = 0xE000000000AABBCCull; strcpy(g_gamertag[0], "ConsolePlayer");
  writeIni(dir, "; test\r\nServer = " + s_server + "\r\nVerbose = 1\r\n");
  startRouter();
  std::thread([] { Sleep(170000); printf("FAIL the test hangs\n"); fflush(stdout); TerminateProcess(GetCurrentProcess(), 3); }).detach();
  http("DELETE", "DeleteSessions/002248112233"); http("DELETE", "DeleteSessions/00155d010203");

  printf("Loading and title launches\n");
  check(call(pluginEntry(), {g_plugin.entry, 1, 0}) == 1, "DllMain succeeds");
  check(logged(dir, "XeniaBridge 1.9 loaded"), "the log exists as soon as the plugin loads", readLog(dir));
  check(r32(thunk(g_xam, KRNL, 0x198) - 16) != trap(KRNL, 0x198), "xam's launch call is hooked");
  check(r32(thunk(g_xam, KRNL, 0x199) - 16) == trap(KRNL, 0x199), "xam's own image loads are left alone");
  launch(0x82000000, 0xFFFE07D1);
  check(wait([] { return std::find(g_events.begin(), g_events.end(), "notify XeniaBridge loaded") != g_events.end(); }, 10000), "the dashboard shows that the plugin is loaded");
  check(!patched(3) && !patched(0x1F7), "the dashboard is not touched");
  launch(0x83000000, kTitle);
  int left = 0; std::string which;
  for (auto& i : kImports) if (i.lib == XAM && !patched(i.ordinal)) { ++left; which += std::to_string(i.ordinal) + " "; }
  check(left == 2 && which == "4 54 ", "every planned import is redirected", which);

  printf("Sign-in\n");
  check(g_liveblock == 1 && logged(dir, "Xbox LIVE is blocked while"), "the real LIVE is blocked before the game runs");
  X(0x33, {1, 0});
  check((g_lastStartupFlags & 1) != 0, "XNet starts without security");
  X(1, {1, 0x0202, alloc(0x200)});
  const u64 before = g_instructions;
  check(online(), "the title sees a player signed in to LIVE");
  printf("       signing in ran %llu million instructions\n", (g_instructions - before) / 1000000);
  u32 xuid = alloc(8);
  X(0x20A, {0, 2, xuid}); check(r64(xuid) == kXuid, "online XUID is derived", hex(r64(xuid), 16));
  X(0x20A, {0, 1, xuid}); check(r64(xuid) == g_offlineXuid[0], "offline XUID is unchanged");
  u32 index = dwords({9}); X(0x211, {kXuid, 0, index}); check(r32(index) == 0, "XUID maps back to the user");
  u32 granted = dwords({0}); X(0x212, {0, 254, granted}); check(r32(granted) == 1, "multiplayer is allowed");
  g_parental[0] = true; X(0x212, {0, 254, granted}); check(r32(granted) == 0, "parental controls still block it"); g_parental[0] = false;
  check(X(0x21B, {0}) == 6 && X(0x217, {kXuid}) == 6 && X(0x222, {0}) == 0x00600001, "a profile without Gold has it in the game");
  check(X(0x21B, {1}) == 0 && X(0x217, {kXeniaXuid}) == 0 && X(0x222, {1}) == 0x00300001, "other players are left alone");
  u32 nat = dwords({0}); check(X(0x1F4, {0xFC, 0x58006, nat, 0}) == 0 && r32(nat) == 1, "NAT type is open");
  check(X(0x1F4, {0xFC, 0x58003, 0, 0}) == 0x001510F0, "logon status is connected");
  check(wait([] { return std::find(g_events.begin(), g_events.end(), "notify XeniaBridge: connected") != g_events.end(); }), "the player is told about it");
  Http p = http("POST", "players/find", "{\"hostAddress\":\"127.0.0.3\"}");
  check(has(p, "ConsolePlayer") || has(p, "0009000000AABBCC"), "the server knows the console", p.body);
  u32 xn = alloc(36); u32 st = X(0x49, {1, xn});
  check((st & 0x80) && ipAt(xn + 4) == "127.0.0.3" && r16(xn + 8) == 36000 && r8(xn + 32) == 1, "XNADDR is an online one", hex(st, 8) + " " + ipAt(xn + 4) + " " + std::to_string(r8(xn + 32)));

  u32 sq = alloc(4), se = createEvent(false);
  check(X(0x47, {1, 0, se, sq}) == 0 && wait([&] { return eventSet(se); }) && r32(r32(sq) + 4) == 0 && (r8(r32(sq) + 8) & 3) == 3, "XNetQosServiceLookup reports a working service");
  X(0x48, {1, r32(sq)});

  printf("The console hosts, Xenia finds it\n");
  // Another Xenia player hosted this title before, so the server has its queries.
  http("POST", "players", "{\"xuid\":\"0009000099999999\",\"gamertag\":\"Earlier\",\"machineId\":\"fa0000155d010299\",\"hostAddress\":\"127.0.0.4\",\"macAddress\":\"00155d010299\",\"settings\":{}}");
  Http earlier = http("POST", kSessions, "{\"sessionId\":\"80aabbccddeeff99\",\"xuid\":\"0009000099999999\",\"title\":\"Test\",\"mediaId\":\"1234ABCD\",\"version\":\"2\",\"flags\":47,\"publicSlotsCount\":8,\"privateSlotsCount\":0,\"userIndex\":0,\"hostAddress\":\"127.0.0.4\",\"macAddress\":\"00155d010299\",\"port\":36000,\"xlast_src\":\"H4sIAAAAAAAC/52R3QqCQBCFz6OIL7BX3VkQQd1UFHXRbZaZ/VikRb19365GShIR4u7OzDdzDruBFgp10l1DJbop0kxXMkeijC+hlmqiC/uO6kq5Ogo00BImUs/VN3BxAzWCyom2sEvtoVI4W5miEsEnrFkt85BHdq22fLX4PaYXXEr2QH1calvCKpzZ7YQ+1AE9OyX7yHicImbllcknem3UdqvndGLcVplX1xzlc6naJc4dHeLazq93V9kJDi+l48KJL+PcmQbHpnIP9fh9U+bLvZofX8b89e5PNZtgVi4CAAA=\"}");
  check(earlier.status == 201, "an earlier Xenia host sent the title's queries", earlier.body);
  http("POST", "players", "{\"xuid\":\"" + upper(hex(kXeniaXuid, 16)) + "\",\"gamertag\":\"XeniaPlayer\",\"machineId\":\"fa0000155d010203\",\"hostAddress\":\"127.0.0.2\",\"macAddress\":\"00155d010203\",\"settings\":{}}");
  setContext(0x800B, 3); setContext(0x800A, 1); setContext(5, 77);
  u32 info = alloc(60), nonce = alloc(8); memset(g_mem + info, 0, 60);
  check(hostSession(0x1000, 0x2F, info, nonce) == 0, "XSessionCreate as host", hex(s_last, 8));
  const std::string id = hex(r64(info), 16);
  check(id.substr(0, 2) == "80" && r64(nonce) != 0, "session ID is an online one", id);
  Http h = http("POST", kSessions + "/search", searchBody(3, 1));
  check(h.status == 201 && has(h, id) && has(h, "127.0.0.3") && has(h, "002248112233"), "Xenia's search finds it", h.body);
  check(!has(http("POST", kSessions + "/search", searchBody(4, 1)), id), "another game mode does not");
  auto mapSearch = [&](u32 map) { std::string b = searchBody(3, 1); b.replace(b.find("\"searchIndex\":0"), 15, "\"searchIndex\":5"); b.insert(b.size() - 2, "," + prop32(5, map)); return http("POST", kSessions + "/search", b); };
  check(has(mapSearch(77), id) && !has(mapSearch(78), id), "the title's own filters apply to the console's session");
  h = http("GET", kSessions + "/" + id + "/properties/0");
  check(has(h, prop32(5, 77)) && has(h, prop32(0x800B, 3)), "Xenia reads the title's contexts", h.body);
  u32 users = dwords({0}), priv = dwords({0});
  check(async(0xB0012, dwords({0x1000, 1, 0, users, priv}), 0x14) == 0, "XSessionJoinLocal", hex(s_last, 8));
  u32 remote = alloc(8); w64(remote, kXeniaXuid);
  check(async(0xB0012, dwords({0x1000, 1, remote, 0, priv}), 0x14) == 0, "XSessionJoinRemote for Xenia's player", hex(s_last, 8));
  h = http("GET", kSessions + "/" + id + "/details");
  check(has(h, upper(hex(kXeniaXuid, 16))) && has(h, "0009000000AABBCC"), "both players are in the session", h.body);
  u32 size = dwords({0x80 + 0x10 * 8}), det = alloc(0x80 + 0x10 * 8);
  check(sync(0xB001D, dwords({0x1000, size, det}), 12) == 0 && r32(det + 0x20) == 2 && r32(det + 0x18) == 4, "XSessionGetDetails", std::to_string(r32(det + 0x20)) + " " + std::to_string(r32(det + 0x18)));
  check(async(0xB0018, dwords({0x1000, 0x2F | 0x200, 4, 2}), 16) == 0, "XSessionModify", hex(s_last, 8));
  h = http("GET", kSessions + "/" + id);
  check(has(h, "\"publicSlotsCount\":4"), "the server has the new slots", h.body);
  setContext(5, 78);
  check(wait([&] { return has(http("GET", kSessions + "/" + id + "/properties/0"), prop32(5, 78)); }, 5000), "later context changes reach the server");
  u32 blob = alloc(100); for (int i = 0; i < 100; ++i) w8(blob + i, (u8)(i * 7));
  X(0x45, {1, info, blob, 100, 0, 5});
  std::string want((char*)g_mem + blob, 100); Http qos;
  wait([&] { qos = http("GET", kSessions + "/" + id + "/qos"); return qos.status == 200; });
  check(qos.body == want, "Xenia reads the console's QoS data", std::to_string(qos.status));
  check(async(0xB0013, dwords({0x1000, 1, remote, 0, 0}), 0x14) == 0, "XSessionLeaveRemote", hex(s_last, 8));
  check(!has(http("GET", kSessions + "/" + id + "/details"), upper(hex(kXeniaXuid, 16))), "Xenia's player has left");
  check(async(0xB0014, dwords({0x1000, 0, 0, 0}), 16) == 0 && async(0xB0015, dwords({0x1000, 0, 0, 0}), 16) == 0, "XSessionStart and End", hex(s_last, 8));
  check(async(0xB0011, dwords({0x1000, 0, 0, 0}), 16) == 0, "XSessionDelete");
  check(!has(http("POST", kSessions + "/search", searchBody(3, 1)), id), "Xenia no longer finds it");

  printf("Xenia hosts, the console finds and joins it\n");
  const std::string xid = "80aabbccddeeff01";
  http("DELETE", kSessions + "/" + xid);
  h = http("POST", kSessions, "{\"sessionId\":\"" + xid + "\",\"xuid\":\"" + upper(hex(kXeniaXuid, 16)) + "\",\"title\":\"Test\",\"mediaId\":\"1234ABCD\",\"version\":\"2\",\"flags\":47,\"publicSlotsCount\":8,\"privateSlotsCount\":0,\"userIndex\":0,\"hostAddress\":\"127.0.0.2\",\"macAddress\":\"00155d010203\",\"port\":36000}");
  check(h.status == 201, "Xenia creates a session", h.body);
  std::string name(20, 0); u32 nid = 0x40008109, nsize = _byteswap_ulong(12); memcpy(&name[0], &nid, 4); name[4] = 4; memcpy(&name[8], &nsize, 4); name += std::string("\0X\0e\0n\0i\0a\0\0", 12);
  h = http("POST", kSessions + "/" + xid + "/properties", "{\"properties\":[" + prop32(0x800B, 3) + "," + prop32(0x800A, 1) + "," + prop32(0x10000002, 1234) + ",\"" + base64(name) + "\"]}");
  check(h.status == 201, "with its properties", h.body);
  http("POST", kSessions + "/" + xid + "/qos", "xenia-qos", "application/x-www-form-urlencoded");
  u32 ctx = dwords({0x800B, 3, 0x800A, 1}), out = alloc(4096);
  std::vector<u32> sm = {0, 0, 10, 0x00000002, 0, ctx, 4096, out};
  check(async(0xB0016, dwords(sm), 0x20) == 0, "XSessionSearch", hex(s_last, 8));
  u32 res = r32(out + 4);
  check(r32(out) == 1 && hex(r64(res), 16) == xid, "finds exactly that session", std::to_string(r32(out)));
  check(ipAt(res + 8 + 4) == "127.0.0.2" && r32(res + 60) == 8, "with address and slots", ipAt(res + 12) + " " + std::to_string(r32(res + 60)));
  u32 nprops = r32(res + 76), nctx = r32(res + 80), pp = r32(res + 84), pc = r32(res + 88); bool num = false, str = false, mode = false;
  for (u32 i = 0; i < nprops; ++i) { u32 q = pp + i * 24; if (r32(q) == 0x10000002 && r8(q + 8) == 1 && r32(q + 16) == 1234) num = true; if (r32(q) == 0x40008109 && r32(q + 16) == 12 && rwstr(r32(q + 20)) == "Xenia") str = true; }
  for (u32 i = 0; i < nctx; ++i) if (r32(pc + i * 8) == 0x800B && r32(pc + i * 8 + 4) == 3) mode = true;
  check(num && str && mode, "with contexts, numbers and strings", std::to_string(nprops) + "/" + std::to_string(nctx) + " " + std::to_string(num) + std::to_string(str) + std::to_string(mode));
  u32 tiny = alloc(16); sm[6] = 16; sm[7] = tiny; async(0xB0016, dwords(sm), 0x20);
  check(s_last == 0x80155206 || (s_last & 0xFFFF0000) == 0x80150000 || s_last == 0x80155006, "a small buffer is refused safely", hex(s_last, 8));
  u32 ids = alloc(4096); u32 mid = dwords({0, (u32)(r64(res) >> 32), (u32)r64(res), 4096, ids});
  check(async(0xB001B, mid, 0x14) == 0 && r32(ids) == 1, "XSessionSearchByID", hex(s_last, 8));
  u32 in = alloc(4); check(X(0x39, {1, res + 8, res, in}) == 0 && ipAt(in) == "127.0.0.2", "XNetXnAddrToInAddr gives Xenia's address", ipAt(in));
  check(X(0x41, {1, r32(in)}) == 0 && X(0x42, {1, r32(in)}) == 2, "the connection is ready");
  u32 list = dwords({res + 8}), kids = dwords({res}), keys = dwords({res + 44}), pq = alloc(4), qe = createEvent(false);
  X(0x46, {1, 1, list, kids, keys, 0, 0, 0, 8, 0, 0, qe, pq});
  wait([&] { return eventSet(qe); }); u32 q = r32(pq);
  check(r32(q + 4) == 0 && (r8(q + 8) & 0xB) == 0xB, "XNetQosLookup completes", hex(r8(q + 8), 2));
  std::string qd; for (u32 i = 0; i < 9; ++i) if (r32(q + 16)) qd += (char)r8(r32(q + 16) + i);
  check(qd == "xenia-qos", "with the host's data", qd);
  check(X(0x48, {1, q}) == 0, "XNetQosRelease");
  u32 join = alloc(60); memcpy(g_mem + join, g_mem + res, 60);
  check(async(0xB0010, dwords({0x2000, 0x2E, 8, 0, 0, join, nonce}), 0x1C) == 0, "XSessionCreate as guest", hex(s_last, 8));
  check(async(0xB0012, dwords({0x2000, 1, 0, users, 0}), 0x14) == 0, "XSessionJoinLocal as guest", hex(s_last, 8));

  printf("Game traffic\n");
  SOCKET xs = socket(AF_INET, SOCK_DGRAM, 0); sockaddr_in xa = {}; xa.sin_family = AF_INET; xa.sin_addr.s_addr = inet_addr(kXeniaIp); bind(xs, (sockaddr*)&xa, sizeof(xa)); int xl = sizeof(xa); getsockname(xs, (sockaddr*)&xa, &xl);
  u32 gs = X(3, {1, 2, 2, 254});
  check(gs != ~0u && g_insecureCount > 0, "a VDP socket becomes insecure UDP");
  u32 sa = alloc(16); w16(sa, 2); w16(sa + 2, 0); w32(sa + 4, 0); X(0xB, {1, gs, sa, 16});
  w16(sa, 2); memcpy(g_mem + sa + 2, &xa.sin_port, 2); memcpy(g_mem + sa + 4, g_mem + in, 4);
  u32 data = alloc(5); memcpy(g_mem + data, "\0\3abc", 5);
  check(X(0x18, {1, gs, data, 5, 0, sa, 16}) == 5, "sendto");
  char buf[64]; sockaddr_in who = {}; int wl = sizeof(who); DWORD tmo = 2000; setsockopt(xs, SOL_SOCKET, SO_RCVTIMEO, (char*)&tmo, 4);
  int got = recvfrom(xs, buf, 64, 0, (sockaddr*)&who, &wl);
  check(got == 5 && !memcmp(buf, "\0\3abc", 5) && std::string(inet_ntoa(who.sin_addr)) == "127.0.0.3", "Xenia receives the packet unchanged");
  check(logged(dir, "First packet to 127.0.0.2:"), "the first packet sent is logged");
  sendto(xs, "hello", 5, 0, (sockaddr*)&who, wl); u32 rb = alloc(64), rf = alloc(16), rl = dwords({16});
  check((X(0x14, {1, gs, rb, 64, 0, rf, rl}) == 5) && ipAt(rf + 4) == "127.0.0.2" && logged(dir, "First packet from 127.0.0.2:"), "and the first one received");
  sendto(xs, "again", 5, 0, (sockaddr*)&who, wl); u32 wb = dwords({64, rb}), wn = alloc(4), wf = dwords({0});
  check(X(0x15, {1, gs, wb, 1, wn, wf, rf, rl, 0, 0}) == 0 && r32(wn) == 5 && !memcmp(g_mem + rb, "again", 5), "WSARecvFrom");
  u32 back = alloc(36), bk = alloc(8); u32 addr = r32(in);
  check(X(0x3C, {1, addr, back, bk}) == 0 && r64(bk) == r64(res) && !memcmp(g_mem + back + 10, "\x00\x15\x5d\x01\x02\x03", 6), "the sender's address maps back to the player", hex(r64(bk), 16));

  check(logged(dir, ("Joining session " + xid + ", flags 2E, host 127.0.0.2").c_str()), "a join logs the host's address");
  u32 two = dwords({0, 1});
  check(async(0xB0013, dwords({0x2000, 2, 0, two, 0}), 0x14) == 0, "leaving with an empty second player works", hex(s_last, 8));
  size = dwords({0x80 + 0x10 * 8}); sync(0xB001D, dwords({0x2000, size, det}), 12);
  check(r32(det + 0x20) == 0, "and the first player has left", std::to_string(r32(det + 0x20)));
  printf("Menu\n");
  const std::string friends = dir + "\\XeniaBridge.friends.txt"; remove(friends.c_str());
  auto file = [&] { std::string s; FILE* f = fopen(friends.c_str(), "rb"); if (!f) return s; char b[4096]; s.assign(b, fread(b, 1, sizeof(b), f)); fclose(f); return s; };
  auto saw = [](const std::string& title, const std::string& text) { bool ok = wait([&] { return g_box.open && g_box.title == title && g_box.text.find(text) != std::string::npos; }, 8000);
    if (!ok) printf("       on screen: %d '%s' '%s'\n", g_box.open, g_box.title.c_str(), g_box.text.c_str()); return ok; };
  auto press = [](const std::string& name) { for (size_t i = 0; i < g_box.buttons.size(); ++i) if (g_box.buttons[i] == name) { answer((int)i); return true; } printf("       no button %s\n", name.c_str()); return false; };
  u32 pad = alloc(16);
  auto held = [&](u16 b) { g_buttons = b; X(0x191, {0, 1, pad}); return r16(pad + 4); };
  auto openMenu = [&] { wait([] { return false; }, 250); held(0x120); held(0); return saw("XeniaBridge", "Join someone"); };
  auto takeInvite = [&](u32 user, u32 to) { u32 args = alloc(0x208), u = dwords({user}); memset(g_mem + args, 0, 0x208); w32(args, 4); w64(args + 8, u); w32(args + 16, 4); w64(args + 24, to); w32(args + 0x200, 2); return X(0x1F4, {0xFC, 0x58023, alloc(64), args}); };
  u32 inv = alloc(88); g_events.clear();
  check(held(0x1000) == 0x1000 && held(0x20) == 0x20 && held(0x100) == 0x100 && held(0) == 0, "other buttons reach the game");
  check(takeInvite(0, inv) == 0x80004005, "without a join there is no invite");
  check(held(0x1120) == 0x1000 && held(0x1020) == 0x1000 && held(0) == 0 && held(0x20) == 0x20, "Back + LB is kept from the game until both are released"); held(0);
  check(saw("XeniaBridge", "Join someone") && g_box.buttons == std::vector<std::string>({"Friends", "Sessions"}), "and opens the menu");
  g_boxRefusals = 3; press("Friends");
  check(saw("Friends", "No friends yet"), "an empty friends list, also when the console is still busy");
  press("Add friend"); check(saw("Add friend", "gamertag") && g_box.keyboard, "adding a friend shows the keyboard");
  answer(0, "Nobody Here"); check(saw("XeniaBridge", "No player with that gamertag"), "an unknown gamertag is reported"); press("OK");
  saw("Friends", ""); press("Add friend"); saw("Add friend", ""); answer(0, "ConsolePlayer"); check(saw("XeniaBridge", "That is you"), "players can't add themselves"); press("OK");
  saw("Friends", ""); press("Add friend"); saw("Add friend", ""); answer(0, "XeniaPlayer"); check(saw("XeniaBridge", "XeniaPlayer was added") && file() == "0009000012345678 XeniaPlayer\r\n", "a friend is found and saved", file()); press("OK");
  saw("Friends", ""); press("Add friend"); saw("Add friend", ""); answer(-1); check(saw("Friends", "XeniaPlayer"), "B on the keyboard goes back");
  answer(-1); check(!wait([] { return g_box.open; }, 300), "B closes the menu");
  http("POST", kSessions + "/" + xid + "/leave", "{\"xuids\":[\"0009000012345678\"]}");
  openMenu(); press("Friends"); check(saw("Friends", "XeniaPlayer: not in a session"), "a friend without a session");
  press("XeniaPlayer"); check(saw("XeniaPlayer", "not in a session") && g_box.buttons.size() == 1, "can't be joined"); answer(-1); saw("Friends", ""); answer(-1);
  http("POST", kSessions + "/" + xid + "/prejoin", "{\"xuids\":[\"0009000012345678\"]}");
  http("POST", "players/setpresence", "{\"presence\":[{\"xuid\":\"0009000012345678\",\"richPresence\":\"Dark Carnival\\nIn a lobby\"}]}");
  openMenu(); press("Friends"); check(saw("Friends", "XeniaPlayer: Dark Carnival In a lobby"), "a friend in a session, with what they are doing");
  press("XeniaPlayer"); saw("XeniaPlayer", ""); press("Join session"); check(saw("XeniaBridge", "already in this session"), "not joined twice"); press("OK");
  check(async(0xB0011, dwords({0x2000, 0, 0, 0}), 16) == 0, "leaving that session");
  openMenu(); press("Friends"); saw("Friends", "XeniaPlayer"); press("XeniaPlayer"); saw("XeniaPlayer", ""); press("Join session");
  check(wait([] { return std::find(g_events.begin(), g_events.end(), "broadcast 02000002 00000000") != g_events.end(); }), "joining tells the game that an invite was accepted");
  check(takeInvite(1, inv) == 0x80004005, "only for the player who joined");
  check(takeInvite(0, inv) == 0 && r64(inv) == kXuid && r64(inv + 8) == kXeniaXuid && r32(inv + 16) == kTitle, "the game reads who and which game");
  check(!memcmp(g_mem + inv + 24, g_mem + res, 60) || !memcmp(g_mem + inv + 20, g_mem + res, 60), "with the same address a search gives");
  check(wait([&] { return logged(dir, "Menu: the game took the invite"); }), "which is logged");
  openMenu(); press("Sessions"); check(saw("Sessions", "XeniaPlayer: ") && g_box.text.find("/8, Dark Carnival In a lobby") != std::string::npos, "the session list shows host, players and presence", g_box.text);
  press("XeniaPlayer"); check(saw("XeniaPlayer", "/8") && g_box.buttons.size() == 1, "a friend isn't offered as a new one");
  http("DELETE", kSessions + "/" + xid); g_events.clear(); press("Join session"); check(saw("XeniaBridge", "no longer open") && g_events.empty(), "a session that just closed is reported"); press("OK");
  for (int i = 0; i < 4; ++i) { const std::string n = std::to_string(i), x = "000900006666666" + n, s = "80aabbccddee660" + n, ip = "127.0.0.1" + n, m = "00155d01060" + n;
    http("POST", "players", "{\"xuid\":\"" + x + "\",\"gamertag\":\"Host " + n + "\",\"machineId\":\"fa00" + m + "\",\"hostAddress\":\"" + ip + "\",\"macAddress\":\"" + m + "\",\"settings\":{}}");
    http("POST", kSessions, "{\"sessionId\":\"" + s + "\",\"xuid\":\"" + x + "\",\"title\":\"T\",\"mediaId\":\"1234ABCD\",\"version\":\"2\",\"flags\":" + (i == 3 ? "515" : "47") + ",\"publicSlotsCount\":" + (i == 2 ? "0" : "4") + ",\"privateSlotsCount\":0,\"userIndex\":0,\"hostAddress\":\"" + ip + "\",\"macAddress\":\"" + m + "\",\"port\":36000}");
    http("POST", kSessions + "/" + s + "/properties", "{\"properties\":[" + prop32(0x800B, 3) + "," + prop32(0x800A, 1) + "," + prop32(0x10000002, 1) + "]}"); }
  auto page = [&](const std::string& name) { for (int i = 0; i < 4; ++i) { if (!saw("Sessions", "")) return false; for (auto& b : g_box.buttons) if (b == name) return press(name); std::string was = g_box.text; press("More"); } return false; };
  openMenu(); press("Sessions"); check(saw("Sessions", "Host ") && g_box.buttons.size() == 3 && g_box.buttons[2] == "More", "a long list is split into pages", g_box.text);
  check(page("Host 2") && saw("Host 2", "0/0"), "every host can be reached"); press("Join session"); check(saw("XeniaBridge", "session is full"), "a full session is reported"); press("OK");
  openMenu(); press("Sessions"); check(!page("Host 3") || (saw("Host 3", "") && press("Join session") && saw("XeniaBridge", "can't be joined")), "a session closed to friends isn't joined"); answer(-1); wait([] { return g_box.open; }, 300); if (g_box.open) answer(-1);
  openMenu(); press("Sessions"); page("Host 1"); saw("Host 1", ""); press("Add friend"); check(saw("XeniaBridge", "Host 1 was added") && file() == "0009000012345678 XeniaPlayer\r\n0009000066666661 Host 1\r\n", "a host can be added as a friend", file()); press("OK"); saw("Sessions", ""); answer(-1);
  openMenu(); press("Friends"); saw("Friends", "XeniaPlayer"); press("XeniaPlayer"); saw("XeniaPlayer", ""); press("Remove friend"); check(saw("Friends", "Host 1") && file() == "0009000066666661 Host 1\r\n", "and removed again", file()); answer(-1);
  g_events.clear(); openMenu(); press("Sessions"); page("Host 0"); saw("Host 0", ""); press("Join session");
  check(wait([] { return std::find(g_events.begin(), g_events.end(), "notify XeniaBridge: this game didn't react, try its own menu") != g_events.end(); }, 14000), "a game that ignores the join is reported");
  openMenu(); { FILE* f = fopen(friends.c_str(), "wb"); std::string big(5000, 'x'); fwrite(big.data(), 1, big.size(), f); fclose(f); }
  press("Friends"); check(saw("XeniaBridge", "could not be read") && file().size() == 4096, "an unexpected friends file is left alone"); press("OK"); remove(friends.c_str());
  for (int i = 0; i < 4; ++i) http("DELETE", kSessions + "/80aabbccddee660" + std::to_string(i));
  // Back to a guest session for the next part.
  http("POST", kSessions, "{\"sessionId\":\"" + xid + "\",\"xuid\":\"" + upper(hex(kXeniaXuid, 16)) + "\",\"title\":\"Test\",\"mediaId\":\"1234ABCD\",\"version\":\"2\",\"flags\":47,\"publicSlotsCount\":8,\"privateSlotsCount\":0,\"userIndex\":0,\"hostAddress\":\"127.0.0.2\",\"macAddress\":\"00155d010203\",\"port\":36000}");
  check(async(0xB0010, dwords({0x2000, 0x2E, 8, 0, 0, join, nonce}), 0x1C) == 0, "the session can be joined again", hex(s_last, 8));

  printf("Migration, weighted search and guest exit\n");
  u32 mi = alloc(60); memcpy(g_mem + mi, g_mem + join, 60);
  check(async(0xB001E, dwords({0x2000, mi, 0}), 12) == 0 && r64(mi) != r64(join), "XSessionMigrateHost to the console", hex(s_last, 8));
  h = http("GET", kSessions + "/" + hex(r64(mi), 16));
  check(h.status == 200 && has(h, "127.0.0.3"), "the server shows the console as host", h.body);
  check(async(0xB0011, dwords({0x2000, 0, 0, 0}), 16) == 0, "XSessionDelete");
  check(logged(dir, "Packets with 127.0.0.2: 1 sent, 2 received"), "the packets of a session are counted");
  check(sync(0xB0011, dwords({0x7777, 0, 0, 0}), 16) != 0, "unknown sessions are an error");
  u32 lan = alloc(60); check(async(0xB0010, dwords({0x3000, 0x21, 4, 0, 0, lan, nonce}), 0x1C) == 0, "XSessionCreate for system link", hex(s_last, 8));
  check(http("GET", kSessions + "/" + hex(r64(lan), 16)).status == (r8(lan) == 0x80 ? 200 : 404), "stays off the server");

  printf("Sign-out, server outage and restart\n");
  g_signin[0] = 0;
  check(wait([] { return X(0x210, {0}) == 0; }), "signing out is seen at once");
  g_signin[0] = 1; check(wait([] { return X(0x210, {0}) == 2; }, 8000), "signing in again works");
  writeIni(dir, "Server = 127.0.0.1:9\r\n");
  launch(0x84000000, kTitle);
  X(1, {1, 0x0202, alloc(0x200)});
  check(wait([] { for (auto& e : g_events) if (e == "notify XeniaBridge: server not reachable") return true; return false; }, 9000), "an unreachable server is reported");
  check(X(0x210, {0}) == 1, "the player stays local");
  hostSession(0x1000, 0x2F, info, nonce); check(s_last == 0x80155204 || (s_last >> 16) == 0x8015, "online sessions fail cleanly", hex(s_last, 8));
  check(X(0x1F4, {0xFC, 0x58003, 0, 0}) == 0x80004005, "logon status comes from the console again");
  writeIni(dir, "Server = " + s_server + "\r\nEnabled = 0\r\n");
  launch(0x85000000, kTitle); check(!patched(3) && g_liveblock == 0, "Enabled = 0 leaves titles and LIVE alone");
  g_insecureRefused = true;
  writeIni(dir, "Server = " + s_named + "\r\n");
  launch(0x86000000, kTitle); X(1, {1, 0x0202, alloc(0x200)}); X(3, {1, 2, 2, 17});
  check(std::find(g_events.begin(), g_events.end(), "notify XeniaBridge: enable sockpatch in launch.ini") != g_events.end(), "a missing sockpatch is reported");
  check(online(), "the server can be given by name");
  g_insecureRefused = false;

  printf("Launch hook missed, settings missing\n");
  launchUnseen(0x87000000, kTitle);
  check(wait([] { return patched(3); }) && online(), "a game that was not caught at launch still gets online");
  remove((dir + "\\XeniaBridge.ini").c_str());
  launchUnseen(0x88000000, 0x4D530802);
  check(wait([&] { return logged(dir, "XeniaBridge.ini was not found"); }) && !patched(3), "a missing ini is logged");
  auto shown = [](const char* text) { return wait([&] { return std::find(g_events.begin(), g_events.end(), text) != g_events.end(); }, 9000); };
  check(shown("notify XeniaBridge: XeniaBridge.ini not found"), "and shown on screen");
  CreateDirectoryA((dir + "\\Plugins").c_str(), 0);
  writeIni(dir + "\\Plugins", "Server = " + s_server + "\r\n");
  launch(0x89000000, kTitle); X(1, {1, 0x0202, alloc(0x200)});
  check(patched(3) && online(), "the ini can be in the Plugins folder");
  remove((dir + "\\Plugins\\XeniaBridge.ini").c_str());

  printf("Games that keep their networking in DLLs\n");
  writeIni(dir, "Server = " + s_server + "\r\n");
  g_titleContext = false; g_events.clear();
  g_next = makeModule(0x8A000000, "default.xex", 0x5841125A, {{KRNL, 0x199}});
  call(thunk(g_xam, KRNL, 0x198), {alloc(8), 0, 0, 0});
  g_titleContext = true;
  g_dll = makeModule(0x8B000000, "engine.dll", 0, kImports);
  u32 dll = alloc(4);
  call(thunk(g_next, KRNL, 0x199), {alloc(8), 8, 0, dll});
  s_game = g_dll;
  check(r32(dll) == g_dll.entry && patched(3) && patched(0x28B), "a DLL is redirected when the game loads it");
  check(online(), "and the game gets online through it");
  const std::string cs = "title/5841125A/sessions/";
  check(hostSession(0x4000, 0x2F, info, nonce) == 0 && http("GET", cs + hex(r64(info), 16)).status == 200, "the game hosts a session", hex(s_last, 8));
  const std::string quitId = cs + hex(r64(info), 16);
  check(g_liveblock == 1, "LIVE is blocked for it");
  launch(0x8E000000, 0xFFFE07D1);
  check(g_liveblock == 0, "and allowed again on the dashboard");
  check(wait([&] { return http("GET", quitId).status == 404; }), "quitting to the dashboard removes it from the server");
  Module launcher = makeModule(0x8C000000, "default.xex", 0x5841125A, {{KRNL, 0x199}});
  Module engine = makeModule(0x8D000000, "engine.dll", 0, kImports), hud = makeModule(0x913E0000, "hud.xex", 0, kImports);
  endTitle(); g_next = launcher; linkModules({launcher, engine, hud}); w32(g_exeVar, launcher.entry);
  s_game = engine; check(wait([] { return patched(3); }), "DLLs that were already loaded are redirected too");
  s_game = hud; check(!patched(3), "system modules are left alone");

  printf("Router ports\n");
  check(s_routerCalls == 0, "the router is left alone when no router is in between");
  const u16 p1 = s_port + 10, p2 = s_port + 11, p3 = s_port + 12; const std::string k1 = "UDP " + std::to_string(p1), k2 = "UDP " + std::to_string(p2), k3 = "TCP " + std::to_string(p3);
  auto bindPort = [&](u16 port, bool tcp) { u32 s = X(3, {1, 2, tcp ? 1u : 2u, tcp ? 6u : 254u}), at = alloc(16); w16(at, 2); w16(at + 2, port); return X(0xB, {1, s, at, 16}) == 0 ? s : ~0u; };
  auto game = [&](u32 base) { launch(base, kTitle); g_events.clear(); X(1, {1, 0x0202, alloc(0x200)}); return online(); };
  g_lanIp = "127.0.0.50";
  s_mappings[k1] = {"192.168.1.20", "Xenia Canary Netplay", "3600"}; s_mappings[k2] = {"192.168.1.30", "Other program", "0"};
  check(game(0x83000000), "a console behind a router gets online");
  u32 b1 = bindPort(p1, false), b2 = bindPort(p2, false), b3 = bindPort(p3, true); bindPort(0, false);
  check(b1 != ~0u && b2 != ~0u && b3 != ~0u, "the game opens its ports");
  check(wait([&] { return mappedTo(k1) == "127.0.0.50"; }), "a port left behind by Xenia now goes to the console", mappedTo(k1));
  check(wait([&] { return mappedTo(k3) == "127.0.0.50"; }) && s_mappings[k3].name == "XeniaBridge" && s_mappings[k3].lease == "3600", "a TCP port is opened as TCP");
  check(mappedTo(k2) == "192.168.1.30" && shown("notify XeniaBridge: router port in use, see the log") && logged(dir, "belongs to 192.168.1.30"), "another program's port is left alone and reported");
  check(s_mappings.size() == 3, "nothing else is opened");
  for (u32 s : {b1, b2, b3}) X(4, {1, s});
  launch(0x84000000, 0xFFFE07D1);
  check(wait([&] { return mappedTo(k1).empty() && mappedTo(k3).empty(); }) && mappedTo(k2) == "192.168.1.30", "quitting closes only the console's ports");
  g_multicastBlocked = true; s_permanentOnly = true;
  game(0x85000000); b1 = bindPort(p1, false);
  check(wait([&] { return mappedTo(k1) == "127.0.0.50"; }) && s_mappings[k1].lease == "0", "a router with only permanent entries works");
  X(4, {1, b1}); launch(0x86000000, 0xFFFE07D1); wait([&] { return mappedTo(k1).empty(); });
  s_refuseDelete = true; s_mappings[k1] = {"192.168.1.20", "Xenia Canary Netplay", "3600"};
  game(0x87000000); b1 = bindPort(p1, false);
  check(wait([&] { return logged(dir, "still in use by Xenia on 192.168.1.20"); }) && mappedTo(k1) == "192.168.1.20", "a refused takeover is reported");
  X(4, {1, b1});
  launch(0x88000000, 0xFFFE07D1); g_liveblock = 1; launch(0x8C000000, kTitle); launch(0x89000000, 0xFFFE07D1);
  check(g_liveblock == 1 && logged(dir, "already blocked by launch.ini"), "liveblock from launch.ini stays on");
  g_liveblock = 0; writeIni(dir, "Server = " + s_server + "\r\nBlockLive = 0\r\n"); launch(0x8A000000, kTitle);
  check(g_liveblock == 0 && patched(3), "BlockLive = 0 leaves it off");
  g_liveblock = -1; writeIni(dir, "Server = " + s_server + "\r\n"); launch(0x8B000000, kTitle);
  check(patched(3) && logged(dir, "needs Dashlaunch 3"), "without Dashlaunch everything else still works");
  printf("\n%d checks, %d failed\n", s_checks, s_failed);
  return s_failed != 0;

}

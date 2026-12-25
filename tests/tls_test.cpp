// Checks core/tls.cpp against real servers: tls_test name... Needs the internet.
// Only asks for the caller's own address, nothing is stored on the server.
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string>
#include <vector>
#include "../core/tls.h"
#pragma comment(lib, "ws2_32") 
#pragma comment(lib, "bcrypt")
static int s_failed;
static void check(bool ok, const char* what, const std::string& got) { if (!ok) ++s_failed; printf("  %s %s (%s)\n", ok ? "ok  " : "FAIL", what, got.c_str()); }
static int tsend(void* p, const u8* d, size_t n) { int r = send((SOCKET)p, (const char*)d, (int)n, 0); return r > 0 ? r : -1; }
static int trecv(void* p, u8* d, size_t n) { int r = recv((SOCKET)p, (char*)d, (int)n, 0); return r > 0 ? r : -1; }
static int trecvBad(void* p, u8* d, size_t n) { static size_t total; int r = trecv(p, d, n); if (r > 0) { total += r; if (total > 3000) d[r - 1] ^= 1; } return r; }
static core::TlsTime today() { FILETIME f; GetSystemTimeAsFileTime(&f); u64 s = (((u64)f.dwHighDateTime << 32) | f.dwLowDateTime) / 10000000; core::TlsTime t = {(u32)(s / 86400) + 584754, (u32)(s % 86400)}; return t; }
static int get(const char* connectTo, const char* name, core::TlsTime now, std::string* body, bool damage = false) {
  addrinfo hint = {}, *a = 0; hint.ai_family = AF_INET; hint.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(connectTo, "443", &hint, &a)) return -2;
  SOCKET s = socket(AF_INET, SOCK_STREAM, 0); DWORD t = 15000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char*)&t, 4);
  if (connect(s, a->ai_addr, (int)a->ai_addrlen)) return -3;
  std::vector<u8> memory(core::tlsSize()); u8 seed[32]; BCryptGenRandom(0, seed, 32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  core::TlsIo io = {(void*)s, tsend, damage ? trecvBad : trecv};
  core::tlsStart(memory.data(), name, io, seed, 32, now);
  std::string q = std::string("GET /v1/whoami HTTP/1.1\r\nHost: ") + name + "\r\nUser-Agent: XeniaBridge/1.0 (Xbox 360)\r\nConnection: close\r\n\r\n";
  char b[4096]; int n = -1; body->clear();
  if (core::tlsSend(memory.data(), q.data(), (int)q.size())) while ((n = core::tlsRecv(memory.data(), b, sizeof(b))) > 0) body->append(b, n);
  closesocket(s); int e = core::tlsError(memory.data());
  return e ? e : n;
}
int main(int argc, char** argv) {
  WSADATA w; WSAStartup(0x202, &w); std::string b;
  for (int i = 1; i < argc; ++i) { int e = get(argv[i], argv[i], today(), &b); check(e == 0 && b.find("HTTP/1.1 ") == 0, argv[i], std::to_string(e) + " " + b.substr(0, 15) + (b.find("\"address\"") != std::string::npos ? " whoami" : "")); }
  const char* h = argv[1]; auto text = [](int e) { return std::to_string(e) + " " + core::tlsErrorText(e); };
  int e = get(h, "example.com", today(), &b); check(e > 0 && b.empty(), "a certificate for another name is refused", text(e));
  core::TlsTime t = today(); t.days += 4000; e = get(h, h, t, &b); check(e == 54 && b.empty(), "an expired certificate is refused", text(e));
  t.days = 732000; e = get(h, h, t, &b); check(e == 0 && !b.empty(), "a clock that was never set still works", std::to_string(e));
  t = today(); t.days += 0; e = get(h, h, t, &b, true); check(e != 0, "changed data is refused", text(e));
  e = get("wrong.host.badssl.com", "wrong.host.badssl.com", today(), &b); check(e == 56 && b.empty(), "a wrong name in the certificate is refused", text(e));
  e = get("self-signed.badssl.com", "self-signed.badssl.com", today(), &b); check(e > 0 && b.empty(), "a self-signed certificate is refused", text(e));
  e = get("untrusted-root.badssl.com", "untrusted-root.badssl.com", today(), &b); check(e > 0 && b.empty(), "an unknown authority is refused", text(e));
  printf("%d failed\n", s_failed); return s_failed;
}

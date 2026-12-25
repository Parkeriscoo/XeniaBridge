// Shared declarations for the Xbox 360 side of XeniaBridge.
#pragma once
#include <xtl.h>
#include <xonline.h>
#include <xam.h>
#include <stdio.h>
#include <string.h>

#include "../core/core.h"
#include "../core/tls.h"

// ---- Kernel and xam declarations missing from the public headers -----------
extern "C" {
typedef struct { USHORT Length, MaximumLength; PCHAR Buffer; } XB_STRING;
typedef struct { HANDLE RootDirectory; XB_STRING* ObjectName; ULONG Attributes; } XB_OBJECT_ATTRIBUTES;
typedef struct { LONG Status; ULONG Information; } XB_IO_STATUS;
typedef struct { DWORD Header[4]; } XB_KEVENT;

LONG NtCreateFile(HANDLE*, ACCESS_MASK, XB_OBJECT_ATTRIBUTES*, XB_IO_STATUS*, LARGE_INTEGER*,
                  ULONG attributes, ULONG share, ULONG disposition, ULONG options);
LONG NtReadFile(HANDLE, HANDLE, void*, void*, XB_IO_STATUS*, void*, ULONG, LARGE_INTEGER*);
LONG NtWriteFile(HANDLE, HANDLE, void*, void*, XB_IO_STATUS*, const void*, ULONG, LARGE_INTEGER*);
LONG NtFlushBuffersFile(HANDLE, XB_IO_STATUS*);
LONG NtClose(HANDLE);
LONG NtQueueApcThread(HANDLE, void*, void*, void*, void*);
void RtlInitAnsiString(XB_STRING*, const char*);
void KeInitializeEvent(XB_KEVENT*, DWORD type, DWORD state);
LONG KeSetEvent(XB_KEVENT*, LONG increment, DWORD wait);
LONG KeWaitForSingleObject(void*, DWORD reason, DWORD mode, DWORD alertable, LARGE_INTEGER*);
DWORD KeGetCurrentProcessType();
void KeQuerySystemTime(LARGE_INTEGER*);
void XeCryptRandom(BYTE*, DWORD);
void* ExAllocatePoolWithTag(DWORD size, DWORD tag);
void ExFreePool(void*);
BOOL MmIsAddressValid(void*);
DWORD DbgPrint(const char*, ...);

extern HANDLE* XexExecutableModuleHandle;
DWORD ExCreateThread(HANDLE*, DWORD stackSize, DWORD* id, void* startup, LPTHREAD_START_ROUTINE,
                     void* param, DWORD flags);
LONG XexGetModuleHandle(const char* name, HANDLE* handle);
LONG XexGetProcedureAddress(HANDLE module, DWORD ordinal, void** address);
LONG XexLoadExecutable(const char* name, const char* commandLine, DWORD type, DWORD version);
LONG XexLoadImage(const char*, DWORD type, DWORD version, HANDLE*);
void* RtlImageXexHeaderField(void* header, DWORD key);

int NetDll_WSAStartup(int, WORD, WSADATA*);
int NetDll_WSAStartupEx(int, WORD, WSADATA*, DWORD);
int NetDll_XNetStartup(int, const XNetStartupParams*);
int NetDll_XNetStartupEx(int, const XNetStartupParams*, DWORD);
SOCKET NetDll_socket(int, int, int, int);
int NetDll_closesocket(int, SOCKET);
int NetDll_setsockopt(int, SOCKET, int, int, const char*, int);
int NetDll_ioctlsocket(int, SOCKET, long, u_long*);
int NetDll_bind(int, SOCKET, const sockaddr*, int);
int NetDll_connect(int, SOCKET, const sockaddr*, int);
int NetDll_select(int, int, fd_set*, fd_set*, fd_set*, const timeval*);
int NetDll_recv(int, SOCKET, char*, int, int);
int NetDll_send(int, SOCKET, const char*, int, int);
int NetDll_sendto(int, SOCKET, const char*, int, int, const sockaddr*, int);
int NetDll_WSASendTo(int, SOCKET, WSABUF*, DWORD, DWORD*, DWORD, const sockaddr*, int,
                     WSAOVERLAPPED*, void*);
int NetDll_recvfrom(int, SOCKET, char*, int, int, sockaddr*, int*);
int NetDll_WSARecvFrom(int, SOCKET, WSABUF*, DWORD, DWORD*, DWORD*, sockaddr*, int*, WSAOVERLAPPED*,
                       void*);
int NetDll_WSAGetLastError();
int NetDll___WSAFDIsSet(SOCKET, fd_set*);
int NetDll_XNetDnsLookup(int, const char*, HANDLE, XNDNS**);
int NetDll_XNetDnsRelease(int, XNDNS*);
DWORD NetDll_XNetGetTitleXnAddr(int, XNADDR*);
int NetDll_XNetQosServiceLookup(int, DWORD flags, HANDLE event, XNQOS**);
int NetDll_XNetQosRelease(int, XNQOS*);

DWORD XamGetOverlappedResult(XOVERLAPPED*, DWORD*, DWORD wait);
DWORD XamGetCurrentTitleId();
DWORD XamInputGetState(DWORD user, DWORD flags, XINPUT_STATE*);
DWORD XamUserGetSigninInfo(DWORD user, DWORD flags, XUSER_SIGNIN_INFO*);
DWORD XamUserGetXUID(DWORD user, DWORD type, XUID*);
DWORD XamUserGetIndexFromXUID(XUID xuid, DWORD flags, DWORD* index);
DWORD XamUserCheckPrivilege(DWORD user, DWORD privilege, BOOL*);
}

#define __isync() __emit(0x4C00012C)

enum { CALLER_TITLE = 1, CALLER_SYSTEM = 2 };
enum { OPT_MARK_INSECURE = 0x5801, PROTO_VDP = 254 };
enum { BRIDGE_PORT = 36000, MAX_USERS = 4 };

// The fields of the loader's module entry that the plugin uses.
struct ModuleEntry {
  ModuleEntry* next;       // Circular list of all loaded modules.
  u8 unused[0x14];
  u32 imageBase;           // 0x18
  u8 unused2[0x3C];
  void* xexHeader;         // 0x58
};
C_ASSERT(sizeof(ModuleEntry) == 0x5C);

struct Lock {
  CRITICAL_SECTION cs;
  void init() { InitializeCriticalSection(&cs); }
};
struct Guard {
  Lock& l;
  explicit Guard(Lock& lock) : l(lock) { EnterCriticalSection(&l.cs); }
  ~Guard() { LeaveCriticalSection(&l.cs); }
 private:
  Guard& operator=(const Guard&);
};

// ---- State of the running title --------------------------------------------
struct Settings {
  bool enabled;
  bool verbose;
  bool blockLive;         // Keeps games away from the real Xbox LIVE.
  bool menu;              // Back + LB opens it.
  char host[128];
  char path[64];
  u16 port;
  bool secure;            // https.
};

struct TitleState {
  bool hooked;          // Import patches are in place.
  volatile bool online; // Registered with the server.
  volatile bool stopping;
  u32 titleId, mediaId, version;
  u8 ip[4];             // This console, as the server sees it.
  char ipText[16];
  u8 lan[4];            // Its address on the home network.
  u8 mac[6];
  u64 xuid[MAX_USERS];  // Derived online XUIDs. 0 when not signed in.
  core::PortMap bindPorts, connectPorts;
};

extern Settings g_settings;
extern TitleState g_title;

// platform.cpp
void logInit();
void logf(const char* format, ...);
#define LOGV(...) do { if (g_settings.verbose) logf(__VA_ARGS__); } while (0)
bool settingsLoad();             // Logs why when it fails.
void notifyUser(const wchar_t* text);
void* xamExport(DWORD ordinal);
void liveBlock(bool on);
bool friendsRead(char* text, int cap);   // Empty when there is no file yet.
bool friendsWrite(const char* text, int size);

// http.cpp
struct Reply {
  int status;             // 0 when the server could not be reached.
  char* body;
  int size;
  void* memory;
  Reply() : status(0), body(0), size(0), memory(0) {}
  ~Reply() { if (memory) ExFreePool(memory); }
  bool ok() const { return status >= 200 && status < 300; }
  core::Json json() const { return core::jsonParse(body ? body : "", size); }
 private:
  Reply(const Reply&);
  Reply& operator=(const Reply&);
};
void httpReset();
bool httpRequest(const char* method, const char* path, const void* body, int size,
                 bool isJson, Reply* reply);
bool httpJson(const char* path, const core::Writer& body, Reply* reply);

// Any HTTP server. Returns true for every complete reply, also for errors.
bool httpExchange(const sockaddr_in& address, const core::Writer& header, const void* body, int size,
                  Reply* reply, const char* secureHost = 0);
bool httpWait(SOCKET s, bool write, int seconds);

// upnp.cpp
void upnpReset();
void upnpWant(u16 port, bool udp);   // The title uses this port.
bool upnpAnyOpen();
void upnpTidy();
void upnpTick();

// worker.cpp
typedef void (*JobFn)(void* data);
void workersReset();
void workersEnsure();             // Must be called from a title thread.
bool workerPost(int queue, JobFn fn, const void* data, int size);

// session.cpp
void sessionsReset();
void sessionsTick();              // Heartbeats and property updates.
bool xgiHandles(DWORD msg);
HRESULT xgiCall(DWORD msg, void* buffer);
DWORD xgiStart(DWORD msg, XOVERLAPPED* overlapped, void* buffer, DWORD size);
void xgiObserve(DWORD msg, const void* buffer);
bool xgiOwns(const XOVERLAPPED* overlapped);
bool xgiCancel(XOVERLAPPED* overlapped);

struct ListedSession { u64 id, host; u32 filled, slots; };
int sessionsListed(ListedSession* out, int cap);   // The open ones of this title, -1 without an answer.
bool sessionJoined(u64 id);
enum { SESSION_OPEN, SESSION_GONE, SESSION_FULL, SESSION_CLOSED };
int sessionInfo(u64 id, XSESSION_INFO* out);

// menu.cpp
void menuReset();
void menuEnsure();                // Must be called from a title thread.
void menuButtons(DWORD user, XINPUT_STATE* state);
bool menuTakeInvite(DWORD user, XINVITE_INFO* out);

// xnet.cpp
void xnetReset();
void xnetRemember(const XNADDR& address, const XNKID* session);
void xnetForgetSessions();
void fillLocalAddress(XNADDR* out);
void fillRemoteAddress(const core::SessionInfo& s, XNADDR* out);

// hooks.cpp
int hooksPatchTitle(HANDLE executable);   // The title and the DLLs it has loaded.
void hooksNewTitle();
void peersReset();                // Starts counting game packets again.
void peersReport();               // Logs how many went to and came from each player.
bool hooksInstallLaunch();

// main.cpp
void titleBegin(HANDLE module);   // A new title is loaded but hasn't run yet.
void titleBroadcast(DWORD id, ULONG_PTR param);
void titleOnline();               // Signs in to the server, or keeps it up to date.

inline u64 kidToU64(const XNKID& kid) { u64 v; memcpy(&v, kid.ab, 8); return v; }
inline void u64ToKid(u64 v, XNKID* kid) { memcpy(kid->ab, &v, 8); }

// A small Xbox 360 stand-in for testing the compiled plugin on a PC. It runs the
// real PowerPC code from the XEX and provides the kernel and xam functions the
// plugin imports. Unknown instructions, imports and bad memory accesses are fatal.
#pragma once
#define NOMINMAX
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#define FD_SETSIZE 64
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <string>
#include <vector>

typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
typedef int32_t s32; typedef int64_t s64;

extern u8* g_mem;                 // 4 GB of reserved guest address space.
[[noreturn]] void die(const char* format, ...);

inline u8 r8(u32 a) { return g_mem[a]; }
inline u16 r16(u32 a) { u16 v; memcpy(&v, g_mem + a, 2); return _byteswap_ushort(v); }
inline u32 r32(u32 a) { u32 v; memcpy(&v, g_mem + a, 4); return _byteswap_ulong(v); }
inline u64 r64(u32 a) { u64 v; memcpy(&v, g_mem + a, 8); return _byteswap_uint64(v); }
inline void w8(u32 a, u8 v) { g_mem[a] = v; }
inline void w16(u32 a, u16 v) { v = _byteswap_ushort(v); memcpy(g_mem + a, &v, 2); }
inline void w32(u32 a, u32 v) { v = _byteswap_ulong(v); memcpy(g_mem + a, &v, 4); }
inline void w64(u32 a, u64 v) { v = _byteswap_uint64(v); memcpy(g_mem + a, &v, 8); }
std::string rstr(u32 a);
std::string rwstr(u32 a);

struct Cpu {
  u64 r[32]; u64 lr, ctr; u32 pc; bool ca; u8 cr[8];   // cr bits: 8 LT, 4 GT, 2 EQ, 1 SO
  u32 reserve; bool reserved;
};
struct Thread {
  Cpu cpu; void* fiber; u32 id, pcr, stack, handle; bool system, suspended, done; u32 entry; u64 args[2];
  std::vector<std::vector<u64>> apcs;
};

enum Lib { XAM = 0, KRNL = 1, DASH = 2 };
struct Import { Lib lib; u32 ordinal; };
struct Module { u32 entry, header; std::string name; };

void machineInit(const char* basefile, const char* xex, const char* dir);
u32 alloc(u32 size, u32 align = 16);
u32 trap(Lib lib, u32 ordinal);                 // Guest address of a native function.
void linkModules(const std::vector<Module>& list);  // The loader's module list.
Module makeModule(u32 base, const std::string& name, u32 titleId, const std::vector<Import>& imports);
u32 thunk(const Module& m, Lib lib, u32 ordinal);
u64 call(u32 address, std::vector<u64> args);   // Runs guest code on this thread.
void yield();
void endTitle();                                // Kills title threads.
u32 createEvent(bool set);
bool eventSet(u32 handle);

extern Module g_plugin, g_xam, g_next;          // g_next is what XexLoadExecutable returns.
extern u32 g_exeVar;
extern Module g_dll;                            // What XexLoadImage returns.
extern std::string g_commandLine;
extern bool g_titleContext;                     // Main thread acts as a title thread.
extern u32 g_signin[4];
extern u64 g_offlineXuid[4];
extern char g_gamertag[4][16];
extern bool g_parental[4];
extern bool g_insecureRefused;
extern std::string g_localIp;                   // Address the console connects from.
extern std::string g_lanIp;                     // Its address behind a router, if any.
extern u16 g_ssdpPort;                          // The test router on 127.0.0.9. 0 for none.
extern bool g_multicastBlocked;
struct Box { bool open = false, keyboard = false; std::string title, text; std::vector<std::string> buttons; u32 result = 0, overlapped = 0; };
extern Box g_box;                               // The dialog on screen.
extern int g_boxRefusals;                       // How many times the console says that it is busy.
extern int g_liveblock;                         // Dashlaunch's option, -1 without Dashlaunch.
extern u16 g_buttons;                           // Held on the controller.
void answer(int button, const std::string& typed = "");   // -1 for B.
extern std::vector<std::string> g_events;       // Notifications and broadcasts.
extern std::vector<std::string> g_native;       // Calls that reached the real functions.
extern std::vector<std::pair<u32, u32>> g_notify;
extern u32 g_lastStartupFlags;
extern int g_insecureCount;
extern u64 g_instructions;                      // Roughly how many were run.

#include "machine.h"
#include <cstdarg>
#include <algorithm>

u8* g_mem;
Module g_plugin, g_xam, g_next, g_dll;
std::string g_commandLine;
u32 g_exeVar;
bool g_titleContext;
u32 g_signin[4];
u64 g_offlineXuid[4];
char g_gamertag[4][16];
bool g_parental[4];
bool g_insecureRefused;
std::string g_localIp = "127.0.0.3";
std::vector<std::string> g_events, g_native;
std::vector<std::pair<u32, u32>> g_notify;
u32 g_lastStartupFlags;
int g_insecureCount;

static Thread* s_current;
static Thread s_main;
static std::vector<Thread*> s_threads;
static void* s_mainFiber;
static u32 s_heap = 0x40000000, s_nextId = 0x100;
static std::string s_dir;
static const u32 kTrapBase = 0x7F000000, kReturn = 0x7FFFFFF0;
static u32 s_rng = 12345;
static u32 s_wsaError;
static u32 s_clock;   // KeTimeStampBundle, which GetTickCount reads.

void die(const char* format, ...) {
  va_list a; va_start(a, format);
  fflush(stdout);
  printf("\nFATAL: "); vprintf(format, a);
  if (s_current) {
    printf("\n  thread %u pc %08X lr %08X", s_current->id, s_current->cpu.pc, (u32)s_current->cpu.lr);
    u32 sp = (u32)s_current->cpu.r[1];
    for (int i = 0; i < 12 && sp > 0x1000; ++i) { u32 next = r32(sp); if (next <= sp) break; printf("\n  caller %08X", r32(next - 8)); sp = next; }
  }
  printf("\n"); fflush(stdout);
  ExitProcess(3);
}
static LONG WINAPI onCrash(EXCEPTION_POINTERS* e) {
  u64 at = e->ExceptionRecord->NumberParameters > 1 ? e->ExceptionRecord->ExceptionInformation[1] : 0;
  if (e->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) die("bad guest access to %08llX", at - (u64)g_mem);
  die("host exception %08X", e->ExceptionRecord->ExceptionCode);
}
std::string rstr(u32 a) { return a ? std::string((char*)g_mem + a) : ""; }
std::string rwstr(u32 a) { std::string s; for (; a && r16(a); a += 2) s += (char)r16(a); return s; }
static void commit(u32 a, u32 size) { if (!VirtualAlloc(g_mem + a, size, MEM_COMMIT, PAGE_READWRITE)) die("out of memory"); }
static bool committed(u32 a) {
  MEMORY_BASIC_INFORMATION m;
  return VirtualQuery(g_mem + a, &m, sizeof(m)) && m.State == MEM_COMMIT;
}
u32 alloc(u32 size, u32 align) {
  u32 a = (s_heap + align - 1) & ~(align - 1);
  // A guard page after each block catches overruns.
  u32 pages = (size + 0xFFF) & ~0xFFF;
  a = (a + 0xFFF) & ~0xFFF;
  commit(a, pages ? pages : 0x1000);
  s_heap = a + pages + 0x2000;
  return a + ((pages - size) & ~(align - 1));
}
u32 trap(Lib lib, u32 ordinal) { return kTrapBase + lib * 0x100000 + ordinal * 4; }

// ---- Threads ------------------------------------------------------------------
static bool s_busy;   // A thread still had work when it was preempted.
u64 g_instructions;
static bool visible(Thread* t) { return !t->done && !t->suspended; }
void yield() {
  // Round robin between the main thread and the rest.
  Thread* self = s_current;
  w32(s_clock + 0x10, GetTickCount());
  std::vector<Thread*> all = s_threads;
  size_t at = std::find(all.begin(), all.end(), self) - all.begin();
  for (size_t i = 1; i <= all.size(); ++i) {
    Thread* t = all[(at + i) % all.size()];
    if (!visible(t)) continue;
    static int spins;
    if (t == &s_main) { if (!s_busy && ++spins % 4 == 0) Sleep(1); s_busy = false; }
    if (t != self) { s_current = t; SwitchToFiber(t->fiber); s_current = self; }
    while (!self->apcs.empty()) {
      auto apc = self->apcs.front(); self->apcs.erase(self->apcs.begin());
      call((u32)apc[0], {apc[1], apc[2], apc[3]});
    }
    return;
  }
}
static void initThread(Thread* t, bool system) {
  t->id = ++s_nextId; t->system = system;
  t->pcr = alloc(0x1000); t->stack = alloc(0x40000);
  u32 object = alloc(0x1000);
  memset(g_mem + t->pcr, 0, 0x1000);
  w32(t->pcr + 0x100, object);
  w32(object + 0x14C, t->id);
  t->cpu.r[1] = t->stack + 0x40000 - 0x200;
  t->cpu.r[13] = t->pcr;
}
static void CALLBACK threadMain(void* p) {
  Thread* t = (Thread*)p;
  call(t->entry, {t->args[0], t->args[1]});
  t->done = true;
  for (;;) yield();
}
void endTitle() {
  for (size_t i = 1; i < s_threads.size();) {
    if (s_threads[i]->system) { ++i; continue; }
    DeleteFiber(s_threads[i]->fiber);
    s_threads.erase(s_threads.begin() + i);
  }
}

// ---- Interpreter ----------------------------------------------------------------
static inline u32 rot32(u32 v, int n) { return n ? (v << n) | (v >> (32 - n)) : v; }
static inline u64 rot64(u64 v, int n) { return n ? (v << n) | (v >> (64 - n)) : v; }
static inline u64 mask64(int b, int e) {
  u64 m = (~0ull >> b) & (~0ull << (63 - e));
  return b <= e ? m : ((~0ull >> b) | (~0ull << (63 - e)));
}
static inline void cmpS(Cpu& c, int f, s64 a, s64 b) { c.cr[f] = a < b ? 8 : a > b ? 4 : 2; }
static inline void cmpU(Cpu& c, int f, u64 a, u64 b) { c.cr[f] = a < b ? 8 : a > b ? 4 : 2; }
static bool condition(Cpu& c, int bo, int bi) {
  if (!(bo & 4)) { --c.ctr; if (((u32)c.ctr != 0) == ((bo & 2) != 0)) return false; }
  if (!(bo & 16)) { bool bit = (c.cr[bi >> 2] >> (3 - (bi & 3))) & 1; if (bit != ((bo & 8) != 0)) return false; }
  return true;
}
static void native(Cpu& c, Lib lib, u32 ordinal);
std::string g_lanIp; u16 g_ssdpPort; bool g_multicastBlocked;

static void run(Cpu& c, u32 stop) {
  int quantum = 2000;
  while (c.pc != stop) {
    if (c.pc >= kTrapBase && c.pc < kReturn) {
      u32 pc = c.pc;
      native(c, (Lib)((pc >> 20) & 15), (pc & 0xFFFFF) / 4);
      c.pc = (u32)c.lr;
      continue;
    }
    if (--quantum <= 0) {   // Preempt at random points to shake out races.
      s_rng = s_rng * 1103515245 + 12345;
      quantum = 200 + (s_rng >> 16) % 20000; g_instructions += quantum;
      s_busy = s_current != &s_main;
      yield();
    }
    const u32 w = r32(c.pc);
    const u32 pc = c.pc;
    c.pc += 4;
    const int op = w >> 26, D = (w >> 21) & 31, A = (w >> 16) & 31, B = (w >> 11) & 31;
    const s64 simm = (int16_t)w; const u64 uimm = (u16)w;
    u64* r = c.r;
    const u64 ra0 = A ? r[A] : 0;
    const bool rc = w & 1;
#define EA_D (u32)(ra0 + simm)
#define EA_X (u32)(ra0 + r[B])
#define RC0(v) do { if (rc) cmpS(c, 0, (s32)(v), 0); } while (0)
    switch (op) {
      case 2: case 3: {
        s64 a = op == 2 ? (s64)r[A] : (s32)r[A]; u64 ua = op == 2 ? r[A] : (u32)r[A]; u64 ub = op == 2 ? (u64)simm : (u32)simm;
        if (((D & 16) && a < simm) || ((D & 8) && a > simm) || ((D & 4) && a == simm) || ((D & 2) && ua < ub) || ((D & 1) && ua > ub)) {
          // twi 31, r0, 20..27 are debug service calls, for example prints.
          if (op == 3 && D == 31) break;
          die("trap instruction %08X", w);
        }
        break;
      }
      case 7: r[D] = (u64)((s64)r[A] * simm); break;
      case 8: { u32 a = (u32)r[A]; r[D] = (u64)simm - r[A]; c.ca = a <= (u32)simm; break; }
      case 10: if (D & 1) cmpU(c, D >> 2, r[A], uimm); else cmpU(c, D >> 2, (u32)r[A], uimm); break;
      case 11: if (D & 1) cmpS(c, D >> 2, (s64)r[A], simm); else cmpS(c, D >> 2, (s32)r[A], simm); break;
      case 12: case 13: { u64 v = r[A] + (u64)simm; c.ca = (u32)v < (u32)simm; r[D] = v; if (op == 13) cmpS(c, 0, (s32)v, 0); break; }
      case 14: r[D] = ra0 + simm; break;
      case 15: r[D] = ra0 + (simm << 16); break;
      case 16: { bool t = condition(c, D, A); if (w & 1) c.lr = pc + 4; if (t) c.pc = ((w & 2) ? 0 : pc) + (s32)(int16_t)(w & 0xFFFC); break; }
      case 18: { s32 li = ((s32)(w << 6) >> 6) & ~3; if (w & 1) c.lr = pc + 4; c.pc = ((w & 2) ? 0 : pc) + li; break; }
      case 19: {
        int x = (w >> 1) & 0x3FF;
        if (x == 150) break;
        if (x != 16 && x != 528) die("unknown instruction %08X", w);
        u32 to = (u32)(x == 16 ? c.lr : c.ctr) & ~3u;
        bool t = condition(c, D, A);
        if (w & 1) c.lr = pc + 4;
        if (t) c.pc = to;
        break;
      }
      case 20: case 21: {
        int sh = B, mb = (w >> 6) & 31, me = (w >> 1) & 31;
        u64 v = rot32((u32)r[D], sh); v |= v << 32;
        u64 m = mask64(mb + 32, me + 32);
        if (mb <= me) m &= 0xFFFFFFFFull;
        r[A] = op == 21 ? v & m : (v & m) | (r[A] & ~m);
        RC0(r[A]); break;
      }
      case 23: { int mb = (w >> 6) & 31, me = (w >> 1) & 31; u64 v = rot32((u32)r[D], (int)(r[B] & 31)); v |= v << 32;
        u64 m = mask64(mb + 32, me + 32); if (mb <= me) m &= 0xFFFFFFFFull; r[A] = v & m; RC0(r[A]); break; }
      case 24: r[A] = r[D] | uimm; break;
      case 25: r[A] = r[D] | (uimm << 16); break;
      case 26: r[A] = r[D] ^ uimm; break;
      case 27: r[A] = r[D] ^ (uimm << 16); break;
      case 28: r[A] = r[D] & uimm; cmpS(c, 0, (s32)r[A], 0); break;
      case 29: r[A] = r[D] & (uimm << 16); cmpS(c, 0, (s32)r[A], 0); break;
      case 30: {
        int x = (w >> 2) & 7, sh = B | ((w & 2) << 4), mb = ((w >> 6) & 31) | (w & 0x20);
        u64 v = rot64(r[D], sh);
        if (x == 0) r[A] = v & mask64(mb, 63);
        else if (x == 1) r[A] = v & mask64(0, mb);
        else if (x == 2) r[A] = v & mask64(mb, 63 - sh);
        else if (x == 3) { u64 m = mask64(mb, 63 - sh); r[A] = (v & m) | (r[A] & ~m); }
        else die("unknown instruction %08X", w);
        RC0(r[A]); break;
      }
      case 31: {
        int x = (w >> 1) & 0x3FF;
        switch (x) {
          case 0: if (D & 1) cmpS(c, D >> 2, (s64)r[A], (s64)r[B]); else cmpS(c, D >> 2, (s32)r[A], (s32)r[B]); break;
          case 32: if (D & 1) cmpU(c, D >> 2, r[A], r[B]); else cmpU(c, D >> 2, (u32)r[A], (u32)r[B]); break;
          case 8: { u32 a = (u32)r[A], b = (u32)r[B]; r[D] = r[B] - r[A]; c.ca = b >= a; RC0(r[D]); break; }
          case 20: r[D] = r32(EA_X); c.reserve = EA_X; c.reserved = true; break;
          case 84: r[D] = r64(EA_X); c.reserve = EA_X; c.reserved = true; break;
          case 150: if (c.reserved && c.reserve == EA_X) { w32(EA_X, (u32)r[D]); c.cr[0] = 2; } else c.cr[0] = 0; c.reserved = false; break;
          case 21: r[D] = r64(EA_X); break;
          case 23: r[D] = r32(EA_X); break;
          case 87: r[D] = r8(EA_X); break;
          case 279: r[D] = r16(EA_X); break;
          case 149: w64(EA_X, r[D]); break;
          case 151: w32(EA_X, (u32)r[D]); break;
          case 215: w8(EA_X, (u8)r[D]); break;
          case 407: w16(EA_X, (u16)r[D]); break;
          case 24: { u32 s = r[B] & 63; r[A] = s > 31 ? 0 : (u32)r[D] << s; RC0(r[A]); break; }
          case 536: { u32 s = r[B] & 63; r[A] = s > 31 ? 0 : (u32)r[D] >> s; RC0(r[A]); break; }
          case 27: { u32 s = r[B] & 127; r[A] = s > 63 ? 0 : r[D] << s; RC0(r[A]); break; }
          case 26: { u32 v = (u32)r[D]; unsigned long i; r[A] = _BitScanReverse(&i, v) ? 31 - i : 32; RC0(r[A]); break; }
          case 28: r[A] = r[D] & r[B]; RC0(r[A]); break;
          case 60: r[A] = r[D] & ~r[B]; RC0(r[A]); break;
          case 124: r[A] = ~(r[D] | r[B]); RC0(r[A]); break;
          case 316: r[A] = r[D] ^ r[B]; RC0(r[A]); break;
          case 412: r[A] = r[D] | ~r[B]; RC0(r[A]); break;
          case 444: r[A] = r[D] | r[B]; RC0(r[A]); break;
          case 40: r[D] = r[B] - r[A]; RC0(r[D]); break;
          case 266: r[D] = r[A] + r[B]; RC0(r[D]); break;
          case 104: r[D] = 0 - r[A]; RC0(r[D]); break;
          case 136: { u64 wide = (u64)(u32)~r[A] + (u32)r[B] + c.ca; r[D] = ~r[A] + r[B] + c.ca; c.ca = (wide >> 32) != 0; RC0(r[D]); break; }
          case 202: { u64 v = r[A] + c.ca; c.ca = c.ca && !(u32)v; r[D] = v; RC0(v); break; }
          case 75: r[D] = (u64)(s64)(s32)(((s64)(s32)r[A] * (s32)r[B]) >> 32); RC0(r[D]); break;
          case 11: r[D] = ((u64)(u32)r[A] * (u32)r[B]) >> 32; RC0(r[D]); break;
          case 9: r[D] = __umulh(r[A], r[B]); RC0(r[D]); break;
          case 10: { u64 v = (u64)(u32)r[A] + (u32)r[B]; r[D] = r[A] + r[B]; c.ca = (v >> 32) != 0; RC0(r[D]); break; }
          case 138: { u64 v = (u64)(u32)r[A] + (u32)r[B] + c.ca; r[D] = r[A] + r[B] + c.ca; c.ca = (v >> 32) != 0; RC0(r[D]); break; }
          case 200: { u64 v = (u64)(u32)~r[A] + c.ca; r[D] = ~r[A] + c.ca; c.ca = (v >> 32) != 0; RC0(r[D]); break; }
          case 232: { u64 v = (u64)(u32)~r[A] + 0xFFFFFFFFull + c.ca; r[D] = ~r[A] + c.ca - 1; c.ca = (v >> 32) != 0; RC0(r[D]); break; }
          case 234: { u64 v = (u64)(u32)r[A] + 0xFFFFFFFFull + c.ca; r[D] = r[A] + c.ca - 1; c.ca = (v >> 32) != 0; RC0(r[D]); break; }
          case 53: { u32 e = EA_X; r[D] = r64(e); r[A] = e; break; }
          case 55: { u32 e = EA_X; r[D] = r32(e); r[A] = e; break; }
          case 119: { u32 e = EA_X; r[D] = r8(e); r[A] = e; break; }
          case 311: { u32 e = EA_X; r[D] = r16(e); r[A] = e; break; }
          case 343: r[D] = (u64)(s64)(int16_t)r16(EA_X); break;
          case 181: { u32 e = EA_X; w64(e, r[D]); r[A] = e; break; }
          case 183: { u32 e = EA_X; w32(e, (u32)r[D]); r[A] = e; break; }
          case 247: { u32 e = EA_X; w8(e, (u8)r[D]); r[A] = e; break; }
          case 439: { u32 e = EA_X; w16(e, (u16)r[D]); r[A] = e; break; }
          case 532: r[D] = _byteswap_uint64(r64(EA_X)); break;
          case 534: r[D] = _byteswap_ulong(r32(EA_X)); break;
          case 790: r[D] = _byteswap_ushort(r16(EA_X)); break;
          case 660: w64(EA_X, _byteswap_uint64(r[D])); break;
          case 662: w32(EA_X, _byteswap_ulong((u32)r[D])); break;
          case 918: w16(EA_X, _byteswap_ushort((u16)r[D])); break;
          case 284: r[A] = ~(r[D] ^ r[B]); RC0(r[A]); break;
          case 476: r[A] = ~(r[D] & r[B]); RC0(r[A]); break;
          case 539: { u32 s = r[B] & 127; r[A] = s > 63 ? 0 : r[D] >> s; RC0(r[A]); break; }
          case 792: { s32 v = (s32)r[D]; u32 s = r[B] & 63; if (s > 31) { c.ca = v < 0; r[A] = (u64)(s64)(v >> 31); } else { c.ca = v < 0 && s && (v & ((1u << s) - 1)); r[A] = (u64)(s64)(v >> s); } RC0(r[A]); break; }
          case 826: case 827: { s64 v = (s64)r[D]; u32 s = B | ((w & 2) << 4); c.ca = v < 0 && s && (v & ((1ull << s) - 1)); r[A] = (u64)(v >> s); RC0(r[A]); break; }
          case 58: { unsigned long i; r[A] = _BitScanReverse64(&i, r[D]) ? 63 - i : 64; RC0(r[A]); break; }
          case 489: r[D] = r[B] ? (u64)((s64)r[A] / (s64)r[B]) : 0; RC0(r[D]); break;
          case 233: r[D] = r[A] * r[B]; RC0(r[D]); break;
          case 235: r[D] = (u64)((s64)(s32)r[A] * (s32)r[B]); RC0(r[D]); break;
          case 457: r[D] = r[B] ? r[A] / r[B] : 0; RC0(r[D]); break;
          case 459: r[D] = (u32)r[B] ? (u32)r[A] / (u32)r[B] : 0; RC0(r[D]); break;
          case 491: r[D] = (u32)r[B] ? (u32)((s32)r[A] / (s32)r[B]) : 0; RC0(r[D]); break;
          case 824: { s32 v = (s32)r[D]; c.ca = v < 0 && B && (v & ((1u << B) - 1)); r[A] = (u64)(s64)(v >> B); RC0(r[A]); break; }
          case 922: r[A] = (u64)(s64)(int16_t)r[D]; RC0(r[A]); break;
          case 954: r[A] = (u64)(s64)(int8_t)r[D]; RC0(r[A]); break;
          case 986: r[A] = (u64)(s64)(s32)r[D]; RC0(r[A]); break;
          case 339: { int s = A | (B << 5); r[D] = s == 8 ? c.lr : s == 9 ? c.ctr : (die("mfspr %d", s), 0); break; }
          case 467: { int s = A | (B << 5); if (s == 8) c.lr = r[D]; else if (s == 9) c.ctr = r[D]; else die("mtspr %d", s); break; }
          case 371: { LARGE_INTEGER t; QueryPerformanceCounter(&t); r[D] = t.QuadPart; break; }
          case 83: r[D] = 0x8000; break;
          case 54: case 86: case 246: case 278: case 178: case 598: case 854: case 982: break;
          default: die("unknown instruction %08X (31/%d)", w, x);
        }
        break;
      }
      case 32: r[D] = r32(EA_D); break;
      case 33: { u32 a = EA_D; r[D] = r32(a); r[A] = a; break; }
      case 34: r[D] = r8(EA_D); break;
      case 35: { u32 a = EA_D; r[D] = r8(a); r[A] = a; break; }
      case 36: w32(EA_D, (u32)r[D]); break;
      case 37: { u32 a = EA_D; w32(a, (u32)r[D]); r[A] = a; break; }
      case 38: w8(EA_D, (u8)r[D]); break;
      case 39: { u32 a = EA_D; w8(a, (u8)r[D]); r[A] = a; break; }
      case 40: r[D] = r16(EA_D); break;
      case 41: { u32 a = EA_D; r[D] = r16(a); r[A] = a; break; }
      case 42: r[D] = (u64)(s64)(int16_t)r16(EA_D); break;
      case 44: w16(EA_D, (u16)r[D]); break;
      case 45: { u32 a = EA_D; w16(a, (u16)r[D]); r[A] = a; break; }
      case 58: { u32 a = (u32)(ra0 + (int16_t)(w & 0xFFFC));
        if ((w & 3) == 2) r[D] = (u64)(s64)(s32)r32(a); else { r[D] = r64(a); if (w & 1) r[A] = a; } break; }
      case 62: { u32 a = (u32)(ra0 + (int16_t)(w & 0xFFFC)); w64(a, r[D]); if (w & 1) r[A] = a; break; }
      default: die("unknown instruction %08X", w);
    }
  }
}

u64 call(u32 address, std::vector<u64> args) {
  Cpu& c = s_current->cpu;
  Cpu saved = c;
  c.r[1] = (saved.r[1] - 0x200) & ~15ull;
  w32((u32)c.r[1], 0);
  for (int i = 14; i < 32; ++i) c.r[i] = 0xBAD0000 + i;
  for (size_t i = 0; i < args.size(); ++i) {
    if (i < 8) c.r[3 + i] = args[i];
    else w32((u32)c.r[1] + 0x54 + (u32)(i - 8) * 8, (u32)args[i]);
  }
  c.lr = kReturn; c.pc = address;
  run(c, kReturn);
  for (int i = 14; i < 32; ++i) if (c.r[i] != 0xBAD0000ull + i) die("function %08X changed r%d", address, i);
  u64 result = c.r[3];
  c = saved;
  return result;
}

// ---- Modules -----------------------------------------------------------------------
static u32 loadAddress(Lib lib, u32 ordinal) {
  if (lib == KRNL) {
    if (ordinal == 403) return g_exeVar;
    if (ordinal == 173) return s_clock;
    if (ordinal == 89 || ordinal == 27 || ordinal == 342) { static u32 v = alloc(0x100); return v; }
  }
  return trap(lib, ordinal);
}
static void writeThunk(u32 at, u32 target) {
  w32(at, 0x3D600000 | (target >> 16)); w32(at + 4, 0x616B0000 | (target & 0xFFFF));
  w32(at + 8, 0x7D6903A6); w32(at + 12, 0x4E800420);
}
static u32 headerField(u32 header, u32 key) {
  u32 n = r32(header + 0x14);
  for (u32 i = 0; i < n; ++i) {
    u32 e = header + 0x18 + i * 8;
    if (r32(e) != key) continue;
    return (key & 0xFF) == 0 ? r32(e + 4) : (key & 0xFF) == 1 ? e + 4 : header + r32(e + 4);
  }
  return 0;
}
static void linkImports(u32 header) {
  u32 d = headerField(header, 0x103FF);
  if (!d) die("no import table");
  u32 names = d + 12, rec = names + r32(d + 4);
  std::vector<std::string> list;
  for (u32 p = names; p < rec;) { std::string s = rstr(p); if (!s.empty()) list.push_back(s); p += ((u32)s.size() + 4) & ~3; }
  for (u32 end = d + r32(d); rec < end;) {
    Lib lib = list.at(r16(rec + 0x24)) == "xam.xex" ? XAM : KRNL;
    u32 count = r16(rec + 0x26);
    for (u32 i = 0; i < count; ++i) {
      u32 slot = r32(rec + 0x28 + i * 4), v = r32(slot);
      u32 type = v >> 24, ordinal = v & 0xFFFF;
      if (type == 0) w32(slot, loadAddress(lib, ordinal));
      else if (type == 1) writeThunk(slot, trap(lib, ordinal));
      else die("import type %u", type);
    }
    rec += r32(rec);
  }
}
Module makeModule(u32 base, const std::string& name, u32 titleId, const std::vector<Import>& imports) {
  commit(base, 0x20000);
  memset(g_mem + base, 0, 0x20000);
  Module m; m.name = name; m.header = base; m.entry = base + 0x1000;
  w32(m.entry + 0x58, m.header); w32(m.entry, m.entry); w32(m.entry + 0x18, base);
  w32(base + 0x14, titleId ? 2 : 1);
  w32(base + 0x18, 0x103FF); w32(base + 0x1C, 0x100);
  if (titleId) { w32(base + 0x20, 0x40006); w32(base + 0x24, 0x80); }
  w32(base + 0x80, 0x1234ABCD); w32(base + 0x84, 0x00000201); w32(base + 0x8C, titleId);
  u32 d = base + 0x100;
  strcpy((char*)g_mem + d + 12, "xam.xex"); strcpy((char*)g_mem + d + 20, "xboxkrnl.exe");
  w32(d + 4, 24 + 0); u32 names = 8 + 16; w32(d + 4, names); w32(d + 8, 2);
  u32 rec = d + 12 + names, slot = base + 0x10000;
  for (int lib = 0; lib < 2; ++lib) {
    u32 n = 0;
    for (auto& i : imports) if (i.lib == lib) {
      if (n == 20) {   // Large imports are split, with the same library in each record.
        w32(rec, 0x28 + n * 4); w16(rec + 0x24, (u16)lib); w16(rec + 0x26, (u16)n);
        rec += 0x28 + n * 4; n = 0;
      }
      w32(slot, i.ordinal); w32(slot + 16, 0x01000000 | i.ordinal);
      w32(rec + 0x28 + n++ * 4, slot); w32(rec + 0x28 + n++ * 4, slot + 16);
      slot += 32;
    }
    w32(rec, 0x28 + n * 4); w16(rec + 0x24, (u16)lib); w16(rec + 0x26, (u16)n);
    rec += 0x28 + n * 4;
  }
  w32(d, rec - d);
  linkImports(m.header);
  int at = 0; slot = base + 0x10000;   // Remember ordinals for thunk().
  for (int lib = 0; lib < 2; ++lib) for (auto& i : imports) if (i.lib == lib) { w32(slot + 8, i.ordinal | (lib << 16) | 0x80000000); slot += 32; ++at; }
  return m;
}
void linkModules(const std::vector<Module>& list) {
  for (size_t i = 0; i < list.size(); ++i) w32(list[i].entry, list[(i + 1) % list.size()].entry);
}
u32 thunk(const Module& m, Lib lib, u32 ordinal) {
  for (u32 s = m.header + 0x10000; r32(s + 8); s += 32) if (r32(s + 8) == (ordinal | (lib << 16) | 0x80000000)) return s + 16;
  die("the test title does not import %d:%X", lib, ordinal);
}
static std::vector<u8> readFile(const char* path) {
  FILE* f = fopen(path, "rb"); if (!f) die("cannot open %s", path);
  fseek(f, 0, SEEK_END); std::vector<u8> d(ftell(f)); fseek(f, 0, SEEK_SET);
  fread(d.data(), 1, d.size(), f); fclose(f); return d;
}
void machineInit(const char* basefile, const char* xex, const char* dir) {
  setvbuf(stdout, 0, _IONBF, 0);
  SetUnhandledExceptionFilter(onCrash);
  WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
  s_dir = dir;
  g_mem = (u8*)VirtualAlloc(0, 0x100010000ull, MEM_RESERVE, PAGE_READWRITE);
  s_mainFiber = ConvertThreadToFiber(0);
  s_main.fiber = s_mainFiber; s_current = &s_main; s_threads.push_back(&s_main);
  initThread(&s_main, true);
  g_exeVar = alloc(4); s_clock = alloc(0x40);
  auto image = readFile(basefile), file = readFile(xex);
  u32 security = _byteswap_ulong(*(u32*)&file[16]);
  u32 base = _byteswap_ulong(*(u32*)&file[security + 0x110]);
  commit(base, (u32)image.size()); memcpy(g_mem + base, image.data(), image.size());
  u32 headers = _byteswap_ulong(*(u32*)&file[8]);
  g_plugin.header = alloc(headers); memcpy(g_mem + g_plugin.header, file.data(), headers);
  g_plugin.entry = alloc(0x100); w32(g_plugin.entry + 0x58, g_plugin.header);
  linkImports(g_plugin.header);
}

// ---- Kernel and xam -----------------------------------------------------------------
struct Event { bool set, manual; };
static std::map<u32, Event> s_handles;
static std::map<u32, HANDLE> s_files;
static std::map<u32, Thread*> s_threadHandles;
static u32 s_nextHandle = 0xF8000000;
u32 createEvent(bool set) { u32 h = s_nextHandle += 4; s_handles[h] = {set, true}; return h; }
bool eventSet(u32 h) { return s_handles.at(h).set; }

static SOCKADDR_IN getAddress(u32 a) {
  SOCKADDR_IN s = {}; s.sin_family = AF_INET;
  memcpy(&s.sin_port, g_mem + a + 2, 2); memcpy(&s.sin_addr, g_mem + a + 4, 4);
  if (r16(a) != AF_INET) die("address family %u", r16(a));
  return s;
}
Box g_box; int g_boxRefusals; u16 g_buttons; int g_liveblock;
void answer(int button, const std::string& typed) {
  if (!g_box.open) die("no dialog to answer");
  if (g_box.keyboard) for (size_t i = 0; i <= typed.size(); ++i) w16(g_box.result + (u32)i * 2, i < typed.size() ? (u8)typed[i] : 0);
  else w32(g_box.result, button);
  g_box.open = false;
  w32(g_box.overlapped, button < 0 ? 1223 : 0);
}
static u64 show(const Box& box) {
  if (s_current->system) die("a dialog from a system thread");
  if (g_boxRefusals > 0) { --g_boxRefusals; return 5; }
  if (g_box.open) return 5;
  g_box = box; g_box.open = true; w32(box.overlapped, 997); return 997;
}

static u64 sock(int result) { if (result < 0) s_wsaError = WSAGetLastError(); return (u64)(s64)result; }
static void title(const char* name) { if (s_current != &s_main) return; g_native.push_back(name); }

static void native(Cpu& c, Lib lib, u32 ord) {
  u64* r = c.r;
  u64 result = 0;
  auto a = [&](int i) { return (u32)r[3 + i]; };
  if (lib == KRNL) switch (ord) {
    case 3: break;   // DbgPrint. The same text is in the log.
    case 10: result = alloc(a(0)); memset(g_mem + result, 0xCD, a(0)); break;
    case 15: { u32 p = a(0); if (!committed(p)) die("double free of %08X", p); u32 page = p & ~0xFFF;
      DWORD size = 0; while (committed(page + size)) size += 0x1000; VirtualFree(g_mem + page, size, MEM_DECOMMIT); break; }
    case 13: {
      Thread* t = new Thread(); initThread(t, a(6) & 2);
      t->suspended = a(6) & 1;
      t->entry = a(3) ? a(3) : a(4);
      t->args[0] = a(3) ? a(4) : a(5); t->args[1] = a(5);
      t->handle = s_nextHandle += 4; s_threadHandles[t->handle] = t;
      if (!t->system && s_current->system && s_current != &s_main) die("title thread made by a system thread");
      w32(a(0), t->handle); if (a(2)) w32(a(2), t->id);
      t->fiber = CreateFiber(1 << 20, threadMain, t); s_threads.push_back(t); break;
    }
    case 245: s_threadHandles.at(a(0))->suspended = false; break;
    case 25: s_current->done = true; for (;;) yield();
    case 272: { auto t = s_threadHandles.find(a(0)); if (t == s_threadHandles.end()) die("bad object handle"); w32(a(2), r32(t->second->pcr + 0x100)); break; }
    case 267: { result = 0xC000000Bu; for (auto t : s_threads) if (t->id == a(0)) { w32(a(1), r32(t->pcr + 0x100)); result = 0; } break; }
    case 270: { for (auto t : s_threads) if (r32(t->pcr + 0x100) == a(0)) { t->handle = s_nextHandle += 4; s_threadHandles[t->handle] = t; w32(a(5) && committed(a(5)) ? a(5) : a(2), t->handle); w32(a(2) && committed(a(2)) ? a(2) : a(5), t->handle); } break; }
    case 151: case 261: break;
    case 227: { s_threadHandles.at(a(0))->apcs.push_back({r[4], r[5], r[6], r[7]}); break; }
    case 90: { s64 t = (s64)r64(a(2)); u64 end = GetTickCount64() + (u64)(-t / 10000); do yield(); while (GetTickCount64() < end); break; }
    case 102: result = s_current == &s_main ? (g_titleContext ? 1 : 2) : s_current->system ? 2 : 1; break;
    case 112: w32(a(0), a(1) << 24); w32(a(0) + 4, a(2)); break;
    case 157: result = r32(a(0) + 4); w32(a(0) + 4, 1); break;
    case 176: {
      u32 e = a(0); s64 t = a(4) ? (s64)r64(a(4)) : INT64_MIN; u64 end = GetTickCount64() + (t == INT64_MIN ? 1u << 30 : (u64)(-t / 10000));
      while (!r32(e + 4) && GetTickCount64() < end) yield();
      result = r32(e + 4) ? 0 : 0x102; if (r8(e) == 1) w32(e + 4, 0); break;
    }
    case 132: { FILETIME f; GetSystemTimeAsFileTime(&f); w32(a(0), f.dwHighDateTime); w32(a(0) + 4, f.dwLowDateTime); break; }
    case 394: for (u32 i = 0; i < a(1); ++i) w8(a(0) + i, (u8)(rand() >> 3)); break;
    case 206: s_handles.at(a(0)).set = false; break;
    case 246: s_handles.at(a(0)).set = true; break;
    case 207: { u32 h = a(0); if (s_files.count(h)) { CloseHandle(s_files[h]); s_files.erase(h); } else if (s_threadHandles.count(h)) s_threadHandles.erase(h); else die("closing bad handle %08X", h); break; }
    case 210: {
      std::string path = rstr(r32(r32(a(2) + 4) + 4));
      result = 0xC0000034u;
      const std::string dev = "\\Device\\Harddisk0\\Partition1\\";
      if (path.compare(0, dev.size(), dev)) break;
      u32 disp = r32((u32)r[1] + 0x54 + 0) ;
      DWORD how = a(7) == 1 ? OPEN_EXISTING : a(7) == 3 ? OPEN_ALWAYS : a(7) == 5 ? CREATE_ALWAYS : 0; (void)disp;
      if (!how) die("disposition %u", a(7));
      HANDLE f = CreateFileA((s_dir + "\\" + path.substr(dev.size())).c_str(), GENERIC_READ | GENERIC_WRITE, 3, 0, how, 0, 0);
      if (f == INVALID_HANDLE_VALUE) break;
      u32 h = s_nextHandle += 4; s_files[h] = f; w32(a(0), h); result = 0; break;
    }
    case 240: case 255: {
      HANDLE f = s_files.at(a(0)); u32 off = a(7);
      u64 at = r64(off); LARGE_INTEGER li; li.QuadPart = (s64)at == -1 ? 0 : (s64)at;
      if (ord == 240) { SetFilePointerEx(f, li, 0, FILE_BEGIN); DWORD n = 0; ReadFile(f, g_mem + a(5), a(6), &n, 0); w32(a(4) + 4, n); w32(a(4), 0); if (!n) result = 0xC0000011u; }
      else { SetFilePointerEx(f, li, 0, (s64)at == -1 ? FILE_END : FILE_BEGIN); DWORD n = 0; WriteFile(f, g_mem + a(5), a(6), &n, 0); w32(a(4) + 4, n); }
      break;
    }
    case 219: FlushFileBuffers(s_files.at(a(0))); break;
    case 191: result = a(0) && committed(a(0)); break;
    case 293: { u32 cs = a(0), me = s_current->id;
      if (!committed(cs)) die("bad critical section"); if (r32(cs + 0x10) != 0xFFFFFFFF) die("critical section %08X is not initialized", cs);
      while (r32(cs + 0x18) && r32(cs + 0x18) != me) yield();
      w32(cs + 0x18, me); w32(cs + 0x14, r32(cs + 0x14) + 1); break; }
    case 304: { u32 cs = a(0); if (r32(cs + 0x18) != s_current->id) die("critical section %08X is not owned", cs);
      u32 n = r32(cs + 0x14) - 1; w32(cs + 0x14, n); if (!n) w32(cs + 0x18, 0); break; }
    case 302: case 303: memset(g_mem + a(0), 0, 28); w32(a(0) + 0x10, 0xFFFFFFFF); break;
    case 299: result = headerField(a(0), a(1)); break;
    case 300: { u32 n = (u32)rstr(a(1)).size(); w16(a(0), (u16)n); w16(a(0) + 2, (u16)(n + 1)); w32(a(0) + 4, a(1)); break; }
    case 309: result = 0x1F; break;
    case 338: { static u32 slot; result = slot++; break; }
    case 340: result = r32(s_current->pcr + 0x800 + a(0) * 4); break;
    case 341: w32(s_current->pcr + 0x800 + a(0) * 4, a(1)); result = 1; break;
    case 204: { u32 size = (r32(a(1)) + 0xFFFF) & ~0xFFFF; if (!r32(a(0))) { s_heap = (s_heap + 0xFFFF) & ~0xFFFF; w32(a(0), alloc(size)); } w32(a(1), size); break; }
    case 220: break;
    case 405: { std::string n = rstr(a(0)); if (n == "launch.xex") { if (g_liveblock < 0) result = 0xC0000225u; else w32(a(1), 2); break; } w32(a(1), n == "xam.xex" ? g_xam.entry : 0x1); break; }
    case 407: { if (a(0) == 2) { static u32 info; if (!info) { info = alloc(8); memcpy(g_mem + info, "DL30", 4); } w32(a(2), a(1) == 1 ? info : trap(DASH, a(1))); break; } Lib l = a(0) == g_xam.entry ? XAM : KRNL; w32(a(2), trap(l, a(1))); break; }
    case 408: { endTitle(); g_commandLine = rstr(a(1)); w32(g_exeVar, g_next.entry); g_native.push_back("XexLoadExecutable"); break; }
    case 409: { if (g_dll.entry) { linkModules({g_next, g_dll}); if (a(3)) w32(a(3), g_dll.entry); } g_native.push_back("XexLoadImage"); break; }
    default: die("kernel import %u is not implemented", ord);
  } else if (lib == DASH) {
    if (rstr(a(0)) != "liveblock" || (ord != 9 && ord != 10)) die("Dashlaunch call %u", ord);
    if (ord == 9) w32(a(1), g_liveblock); else g_liveblock = r32(a(1));
    result = 1;
  } else switch (ord) {
    case 1: case 36: title("WSAStartup"); break;
    case 51: case 80: { u32 p = a(1); if (s_current == &s_main) g_lastStartupFlags = p ? r8(p + 1) : 0; if (g_insecureRefused && p && (r8(p + 1) & 1)) result = 10022; break; }
    case 53: for (u32 i = 0; i < a(2); ++i) w8(a(1) + i, (u8)(rand() >> 3)); break;
    case 3: { SOCKET s = socket((int)a(1), (int)a(2), a(3) == 254 ? 1000 : (int)a(3));
      if (s == INVALID_SOCKET) s_wsaError = WSAGetLastError(); result = (u64)(s64)(s32)s; break; }
    case 4: result = sock(closesocket(a(1))); break;
    case 6: { u_long v = r32(a(3)); result = sock(ioctlsocket(a(1), a(2), &v)); break; }
    case 7: if (a(2) == 0xFFFF && a(3) == 0x5801) { if (g_insecureRefused) { s_wsaError = 10042; result = ~0ull; } else ++g_insecureCount; break; }
      { u32 v = _byteswap_ulong(r32(a(4))); result = sock(setsockopt(a(1), a(2), a(3), (char*)&v, 4)); break; }
    case 11: { SOCKADDR_IN s = getAddress(a(2)); if (!s.sin_addr.s_addr) s.sin_addr.s_addr = inet_addr(g_localIp.c_str()); result = sock(bind(a(1), (sockaddr*)&s, sizeof(s))); break; }
    case 12: { SOCKADDR_IN s = getAddress(a(2)), from = {}; from.sin_family = AF_INET; from.sin_addr.s_addr = inet_addr(g_localIp.c_str());
      bind(a(1), (sockaddr*)&from, sizeof(from)); result = sock(connect(a(1), (sockaddr*)&s, sizeof(s))); break; }
    case 15: {
      fd_set sets[3]; u32 p[3] = {a(2), a(3), a(4)}; fd_set* ptr[3];
      for (int i = 0; i < 3; ++i) { FD_ZERO(&sets[i]); ptr[i] = p[i] ? &sets[i] : 0; if (p[i]) for (u32 k = 0; k < r32(p[i]); ++k) FD_SET(r32(p[i] + 4 + k * 4), &sets[i]); }
      u64 end = GetTickCount64() + r32(a(5)) * 1000ull + r32(a(5) + 4) / 1000; int n;
      for (;;) { fd_set t[3] = {sets[0], sets[1], sets[2]}; timeval z = {0, 0}; n = select(0, ptr[0] ? &t[0] : 0, ptr[1] ? &t[1] : 0, ptr[2] ? &t[2] : 0, &z);
        if (n || GetTickCount64() >= end) { for (int i = 0; i < 3; ++i) if (p[i]) { w32(p[i], t[i].fd_count); for (u32 k = 0; k < t[i].fd_count; ++k) w32(p[i] + 4 + k * 4, (u32)t[i].fd_array[k]); } break; }
        yield(); }
      result = sock(n); break;
    }
    case 34: { for (u32 k = 0; k < r32(a(1)); ++k) if (r32(a(1) + 4 + k * 4) == a(0)) result = 1; break; }
    case 18: result = sock(recv(a(1), (char*)g_mem + a(2), a(3), a(4))); break;
    case 20: { SOCKADDR_IN s = {}; int n = sizeof(s); result = sock(recvfrom(a(1), (char*)g_mem + a(2), a(3), a(4), (sockaddr*)&s, &n));
      if ((s32)result >= 0 && a(5)) { w16(a(5), 2); memcpy(g_mem + a(5) + 2, &s.sin_port, 2); memcpy(g_mem + a(5) + 4, &s.sin_addr, 4); w32(a(6), 16); } break; }
    case 21: { SOCKADDR_IN s = {}; int n = sizeof(s); s64 got = (s64)sock(recvfrom(a(1), (char*)g_mem + r32(a(2) + 4), r32(a(2)), 0, (sockaddr*)&s, &n));
      result = (s32)got < 0 ? ~0ull : 0; if ((s32)got >= 0) { w32(a(4), (u32)got); w16(a(6), 2); memcpy(g_mem + a(6) + 2, &s.sin_port, 2); memcpy(g_mem + a(6) + 4, &s.sin_addr, 4); } break; }
    case 22: result = sock(send(a(1), (char*)g_mem + a(2), a(3), a(4))); break;
    case 24: { SOCKADDR_IN s = getAddress(a(5));
      if (ntohs(s.sin_port) == 1900) {   // A search for the router.
        const u8 first = s.sin_addr.S_un.S_un_b.s_b1;
        if (g_multicastBlocked && first != 127) { s_wsaError = 10013; result = ~0ull; break; }
        if (!g_ssdpPort) { result = a(3); break; }
        s.sin_addr.s_addr = inet_addr("127.0.0.9"); s.sin_port = htons(g_ssdpPort);
      }
      result = sock(sendto(a(1), (char*)g_mem + a(2), a(3), a(4), (sockaddr*)&s, sizeof(s))); break; }
    case 25: { SOCKADDR_IN s = getAddress(a(6)); std::string all; for (u32 i = 0; i < a(3); ++i) all.append((char*)g_mem + r32(a(2) + i * 8 + 4), r32(a(2) + i * 8));
      int n = sendto(a(1), all.data(), (int)all.size(), a(5), (sockaddr*)&s, sizeof(s)); if (a(4)) w32(a(4), n); result = n < 0 ? ~0ull : 0; break; }
    case 27: result = s_wsaError; break;
    case 28: s_wsaError = a(0); break;
    case 67: { u32 d = alloc(0x40); addrinfo* i = 0; memset(g_mem + d, 0, 0x40); addrinfo hint = {}; hint.ai_family = AF_INET;
      if (getaddrinfo(rstr(a(1)).c_str(), 0, &hint, &i) == 0) { w32(d + 4, 1); memcpy(g_mem + d + 8, &((SOCKADDR_IN*)i->ai_addr)->sin_addr, 4); } else w32(d, 11001); w32(a(3), d); break; }
    case 68: break;
    case 73: { u32 x = a(1); memset(g_mem + x, 0, 36); u32 ip = inet_addr((g_lanIp.empty() ? g_localIp : g_lanIp).c_str()); memcpy(g_mem + x, &ip, 4); const u8 mac[6] = {0x00, 0x22, 0x48, 0x11, 0x22, 0x33}; memcpy(g_mem + x + 10, mac, 6); result = 0x20 | 4; break; }
    case 401: { u32 s = a(2); if (a(0)) { result = 1167; break; } memset(g_mem + s, 0, 16); w16(s + 4, g_box.open ? 0 : g_buttons); break; }
    case 705: { Box b; b.keyboard = true; b.title = rwstr(a(3)); b.text = rwstr(a(4)); b.result = a(5); b.overlapped = a(7); if (a(6) != 16) die("keyboard size"); result = show(b); break; }
    case 714: { Box b; b.title = rwstr(a(1)); b.text = rwstr(a(2)); if (a(3) < 1 || a(3) > 3) die("%u buttons", a(3));
      for (u32 i = 0; i < a(3); ++i) b.buttons.push_back(rwstr(r32(a(4) + i * 4))); b.result = a(7); b.overlapped = r32((u32)r[1] + 0x54); result = show(b); break; }
    case 463: { u32 m = r32(g_exeVar), id = m ? headerField(r32(m + 0x58), 0x40006) : 0; result = id ? r32(id + 12) : 0; break; }
    case 0x292: break;
    case 0x293: for (int i = 0; i < 4; ++i) w32(a(i), 1); break;
    case 500: title("XMsgInProcessCall"); result = 0x80004005; break;
    case 503: case 508: title("XMsgStartIORequest"); result = 0; break;
    case 504: title("XMsgCancelIORequest"); break;
    case 507: result = r32(a(0)); if (a(1)) w32(a(1), r32(a(0) + 4)); break;
    case 522: { u32 u = a(0); if (u > 3 || !g_signin[u]) { result = 0x80070525; break; } if (!(a(1) & 1)) { result = 0x80070525; break; } w64(a(2), g_offlineXuid[u]); break; }
    case 528: result = a(0) < 4 ? g_signin[a(0)] : 0; break;
    case 529: result = 0x80070525; break;
    case 530: w32(a(2), 0); break;
    case 551: { u32 u = a(0), p = a(2); memset(g_mem + p, 0, 40); if (u > 3 || !g_signin[u]) { result = 0x525; break; } w64(p, g_offlineXuid[u]); w32(p + 12, g_signin[u]); strcpy((char*)g_mem + p + 24, g_gamertag[u]); break; }
    case 0x21B: case 0x221: case 0x217: result = 0; break;
    case 0x222: result = 0x00300001; break;
    case 0x256: result = g_parental[a(0)]; break;
    case 0x28E: { char t[64]; sprintf(t, "broadcast %08X %08X", a(0), a(1)); g_events.push_back(t); break; }
    case 0x290: g_events.push_back("notify " + rwstr(a(3))); break;
    case 651: if (!g_notify.empty()) { w32(a(2), g_notify[0].first); w32(a(3), g_notify[0].second); g_notify.erase(g_notify.begin()); result = 1; } break;
    default: { char t[64]; sprintf(t, "xam %u", ord); title(t); result = 0xDEAD; }
  }
  r[3] = result;
}

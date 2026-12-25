#include "bridge.h"
#include <stdarg.h>

Settings g_settings;
TitleState g_title;

static volatile LONG s_logBusy;
static char s_logPath[64];
static bool s_logOn = true;

// Where XeniaBridge.ini is looked for. The log goes to the first one that works.
static const char* const kDevices[] = {
    "\\Device\\Harddisk0\\Partition1", "\\Device\\Mass0", "\\Device\\Mass1",
    "\\Device\\BuiltInMuUsb\\Storage", "\\Device\\Mu0"};

static const char* const kFolders[] = {"", "\\Plugins"};

enum { DISP_OPEN = 1, DISP_OPEN_IF = 3, DISP_OVERWRITE_IF = 5 };
enum { OPT_WRITE_THROUGH = 2, OPT_SYNC = 0x20, OPT_NOT_DIR = 0x40 };

static LONG s_openStatus;

static HANDLE openFile(const char* path, ACCESS_MASK access, ULONG disposition) {
  XB_STRING name;
  RtlInitAnsiString(&name, path);
  XB_OBJECT_ATTRIBUTES attributes = {0, &name, 0x40};  // Case insensitive.
  XB_IO_STATUS io;
  HANDLE file = 0;
  s_openStatus = NtCreateFile(&file, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &attributes,
                              &io, 0, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              disposition,
                              OPT_WRITE_THROUGH | OPT_SYNC | OPT_NOT_DIR);
  return s_openStatus >= 0 ? file : 0;
}

// Starts a new log on the first drive that can be written to. This happens as
// soon as the plugin loads, so a missing log means that it was never loaded.
void logInit() {
  s_logBusy = 0;
  for (int i = 0; i < ARRAYSIZE(kDevices); ++i) {
    _snprintf(s_logPath, sizeof(s_logPath), "%s\\XeniaBridge.log", kDevices[i]);
    HANDLE log = openFile(s_logPath, FILE_WRITE_DATA, DISP_OVERWRITE_IF);
    if (log) {
      NtClose(log);
      return;
    }
  }
  s_logPath[0] = 0;
}

void logf(const char* format, ...) {
  char line[512];
  int n = _snprintf(line, sizeof(line) - 3, "[%8u] ", GetTickCount());
  va_list args;
  va_start(args, format);
  int m = _vsnprintf(line + n, sizeof(line) - 3 - n, format, args);
  va_end(args);
  n = m < 0 ? sizeof(line) - 3 : n + m;
  line[n] = 0;
  DbgPrint("XeniaBridge: %s\n", line);
  line[n++] = '\r';
  line[n++] = '\n';

  if (!s_logPath[0] || !s_logOn) return;
  // Not a Lock: a title's threads can be ended while they write, and that must
  // not block the next title. After half a second the writer is taken for dead.
  for (int i = 0; InterlockedExchange(&s_logBusy, 1) && i < 100; ++i) Sleep(5);
  HANDLE file = openFile(s_logPath, FILE_APPEND_DATA, DISP_OPEN_IF);
  if (!file) {
    s_logBusy = 0;
    return;
  }
  XB_IO_STATUS io;
  LARGE_INTEGER end;
  end.HighPart = -1;           // Write at the end of the file.
  end.LowPart = 0xFFFFFFFF;
  NtWriteFile(file, 0, 0, 0, &io, line, n, &end);
  NtFlushBuffersFile(file, &io);   // Survives a hard restart.
  NtClose(file);
  s_logBusy = 0;
}

bool settingsLoad() {
  Settings next;
  memset(&next, 0, sizeof(next));
  char text[2048], value[128];
  LONG missing[ARRAYSIZE(kDevices) * 2] = {0};
  // On each drive, the root and then the Plugins folder.
  for (int i = 0; i < ARRAYSIZE(missing); ++i) {
    char path[80];
    _snprintf(path, sizeof(path), "%s%s\\XeniaBridge.ini", kDevices[i / 2], kFolders[i % 2]);
    HANDLE file = openFile(path, FILE_READ_DATA, DISP_OPEN);
    if (!file) {
      missing[i] = s_openStatus;
      continue;
    }
    XB_IO_STATUS io = {0, 0};
    LARGE_INTEGER start;
    start.QuadPart = 0;
    LONG status = NtReadFile(file, 0, 0, 0, &io, text, sizeof(text), &start);
    NtClose(file);
    if (status < 0) continue;
    const int size = (int)io.Information;

    s_logOn = !core::iniGet(text, size, "Log", value, sizeof(value)) || value[0] != '0';
    logf("Settings: %s", path);
    next.verbose = core::iniGet(text, size, "Verbose", value, sizeof(value)) && value[0] == '1';
    next.blockLive = !core::iniGet(text, size, "BlockLive", value, sizeof(value)) || value[0] != '0';
    next.menu = !core::iniGet(text, size, "Menu", value, sizeof(value)) || value[0] != '0';
    next.enabled = !core::iniGet(text, size, "Enabled", value, sizeof(value)) || value[0] != '0';
    if (!core::iniGet(text, size, "Server", value, sizeof(value)) ||
        !core::parseServer(value, next.host, sizeof(next.host), &next.port, next.path,
                           sizeof(next.path), &next.secure)) {
      logf("%s: Server is missing or invalid. Use Server = 192.168.1.10:36000 or https://name",
           path);
      next.enabled = false;
    }
    u8 ip[4];
    if (next.secure && core::parseIpv4(next.host, ip)) {
      logf("%s: https needs the server's name, not its IP address", path);
      next.enabled = false;
    }
    g_settings = next;
    return true;
  }
  s_logOn = true;
  logf("ERROR: XeniaBridge.ini was not found. Looked in:");
  for (int i = 0; i < ARRAYSIZE(missing); ++i) {
    logf("  %s%s (%08X)", kDevices[i / 2], kFolders[i % 2], missing[i]);
  }
  g_settings = next;
  return false;
}

// Switches Dashlaunch's liveblock option while a game runs. The console then can't
// ask Xbox LIVE for title updates, so it doesn't offer them. This only changes
// memory, never launch.ini, and an option the player turned on stays on.
void liveBlock(bool on) {
  typedef BOOL (*OptionFn)(const char* name, DWORD* value);
  enum { GET_BY_NAME = 9, SET_BY_NAME = 10 };
  static bool changed;
  if (on == changed) return;
  HANDLE launch;
  DWORD* info = 0;
  OptionFn get = 0, set = 0;
  if (XexGetModuleHandle("launch.xex", &launch) < 0 ||
      XexGetProcedureAddress(launch, 1, (void**)&info) < 0 || !info || info[0] != 'DL30' ||
      XexGetProcedureAddress(launch, GET_BY_NAME, (void**)&get) < 0 || !get ||
      XexGetProcedureAddress(launch, SET_BY_NAME, (void**)&set) < 0 || !set) {
    logf("Xbox LIVE is not blocked: this needs Dashlaunch 3. Games may ask for title updates");
    return;
  }
  DWORD value = 0;
  if (on && get("liveblock", &value) && value) {
    logf("Xbox LIVE is already blocked by launch.ini");
    return;
  }
  value = on;
  const bool done = set("liveblock", &value) != 0;
  if (done) changed = on;
  logf(on ? "Xbox LIVE is blocked while this game runs%s" : "The liveblock setting is back to normal%s", done ? "" : ": FAILED");
}

// Next to the log.
static bool friendsPath(char* out, int cap) {
  const char* const end = strrchr(s_logPath, '\\');
  return end && _snprintf(out, cap, "%.*s\\XeniaBridge.friends.txt", (int)(end - s_logPath), s_logPath) > 0;
}

bool friendsRead(char* text, int cap) {
  enum { STATUS_NO_FILE = 0xC0000034, STATUS_AT_END = 0xC0000011 };
  char path[80];
  text[0] = 0;
  if (!friendsPath(path, sizeof(path))) return false;
  HANDLE file = openFile(path, FILE_READ_DATA, DISP_OPEN);
  if (!file) return s_openStatus == (LONG)STATUS_NO_FILE;
  XB_IO_STATUS io = {0, 0};
  LARGE_INTEGER start;
  start.QuadPart = 0;
  const LONG status = NtReadFile(file, 0, 0, 0, &io, text, cap, &start);
  NtClose(file);
  const int size = status < 0 ? 0 : (int)io.Information;
  if ((status < 0 && status != (LONG)STATUS_AT_END) || size >= cap) {   // Too big to be ours.
    text[0] = 0;
    return false;
  }
  text[size] = 0;
  return true;
}

bool friendsWrite(const char* text, int size) {
  char path[80];
  if (!friendsPath(path, sizeof(path))) return false;
  HANDLE file = openFile(path, FILE_WRITE_DATA, DISP_OVERWRITE_IF);
  if (!file) return false;
  XB_IO_STATUS io = {0, 0};
  LARGE_INTEGER start;
  start.QuadPart = 0;
  const LONG status = size ? NtWriteFile(file, 0, 0, 0, &io, text, size, &start) : 0;
  NtFlushBuffersFile(file, &io);
  NtClose(file);
  return status >= 0;
}

void* xamExport(DWORD ordinal) {
  HANDLE xam;
  void* address = 0;
  if (XexGetModuleHandle("xam.xex", &xam) < 0) return 0;
  if (XexGetProcedureAddress(xam, ordinal, &address) < 0) return 0;
  return address;
}

void notifyUser(const wchar_t* text) {
  typedef void (*XNotifyQueueUIFn)(DWORD, DWORD, ULONGLONG, const wchar_t*, void*);
  typedef void (*OptionsFn)(BOOL*, BOOL*, BOOL*, BOOL*);
  typedef void (*SetOptionsFn)(BOOL, BOOL, BOOL, BOOL);
  XNotifyQueueUIFn queue = (XNotifyQueueUIFn)xamExport(0x290);
  OptionsFn get = (OptionsFn)xamExport(0x293);
  SetOptionsFn set = (SetOptionsFn)xamExport(0x292);
  if (!queue) return;
  // Shown even when the player turned notifications off.
  BOOL o[4];
  if (get && set) {
    get(&o[0], &o[1], &o[2], &o[3]);
    set(TRUE, TRUE, TRUE, TRUE);
  }
  queue(14, 0xFF, 2, text, 0);
  if (get && set) set(o[0], o[1], o[2], o[3]);
}

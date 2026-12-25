// The Friends and Sessions menu, opened with Back + LB in a game. It uses the
// console's own message boxes and keyboard. Joining works like accepting an
// invite: the game is told about it and then joins with its own code.
#include "bridge.h"

using core::Json;

enum { kItems = 48, kFileSize = 4096, kOpenButtons = XINPUT_GAMEPAD_BACK | XINPUT_GAMEPAD_LEFT_SHOULDER };
enum { kInviteWait = 10000 };

struct Item {
  u64 xuid, session;
  bool here;             // In a session of this game.
  char name[16];
  char text[64];
};

static volatile LONG s_request;      // User index + 1.
static volatile LONG s_started;
static bool s_held[MAX_USERS];
static Lock s_lock;                  // For the invite.
static XINVITE_INFO s_invite;
static DWORD s_inviteUser;           // User index + 1.
static volatile bool s_inviteRead;
static Item s_items[kItems];
static char s_file[kFileSize];

void menuReset() {
  s_lock.init();
  s_request = s_started = 0;
  s_inviteUser = 0;
  s_inviteRead = false;
  memset(s_held, 0, sizeof(s_held));
}

// Called for every controller read of the game, so it only sets a flag.
void menuButtons(DWORD user, XINPUT_STATE* state) {
  if (user >= MAX_USERS || !g_settings.menu) return;
  WORD& buttons = state->Gamepad.wButtons;
  const WORD down = buttons & kOpenButtons;
  if (down == kOpenButtons && !s_held[user]) {
    s_held[user] = true;
    InterlockedExchange(&s_request, user + 1);
  }
  if (!s_held[user]) return;
  if (down) buttons &= ~kOpenButtons;   // Not meant for the game.
  else s_held[user] = false;
}

bool menuTakeInvite(DWORD user, XINVITE_INFO* out) {
  Guard guard(s_lock);
  if (!out || s_inviteUser != user + 1) return false;
  *out = s_invite;
  s_inviteRead = true;
  return true;
}

// ---- The console's own dialogs ----------------------------------------------------
static void widen(const char* in, wchar_t* out, int cap) {   // From UTF-8.
  int n = 0;
  while (*in && n + 1 < cap) {
    const u8 c = (u8)*in++;
    u32 code = c;
    int more = 0;
    if (c >= 0xF0) { code = '?'; more = 3; }
    else if (c >= 0xE0) { code = c & 15; more = 2; }
    else if (c >= 0xC0) { code = c & 31; more = 1; }
    for (int i = 0; i < more && ((u8)*in & 0xC0) == 0x80; ++i, ++in) {
      if (more < 3) code = (code << 6) | (*in & 63);
    }
    out[n++] = (wchar_t)code;
  }
  out[n] = 0;
}

static bool finished(DWORD started, XOVERLAPPED* o) {
  if (started != ERROR_IO_PENDING && started != ERROR_SUCCESS) return false;
  while (*(volatile ULONG_PTR*)&o->InternalLow == ERROR_IO_PENDING) Sleep(30);
  return o->InternalLow == ERROR_SUCCESS;
}

// The console refuses a dialog while another one is still closing.
static bool retry(DWORD result, int* tries) {
  if (result != ERROR_ACCESS_DENIED || ++*tries > 20) return false;
  Sleep(100);
  return true;
}

// The number of the button, or -1 when the player pressed B.
static int ask(DWORD user, const char* title, const char* text, const char* const* buttons, int count) {
  static wchar_t wideTitle[64], wideText[256], wide[XMB_MAXBUTTONS][32];
  static MESSAGEBOX_RESULT result;
  static XOVERLAPPED overlapped;
  LPCWSTR list[XMB_MAXBUTTONS];
  widen(title, wideTitle, ARRAYSIZE(wideTitle));
  widen(text, wideText, ARRAYSIZE(wideText));
  for (int i = 0; i < count; ++i) {
    widen(buttons[i], wide[i], ARRAYSIZE(wide[i]));
    list[i] = wide[i];
  }
  DWORD started;
  int tries = 0;
  do {
    memset(&overlapped, 0, sizeof(overlapped));
    memset(&result, 0, sizeof(result));
    started = XShowMessageBoxUI(user, wideTitle, wideText, count, list, 0, XMB_NOICON, &result, &overlapped);
  } while (retry(started, &tries));
  if (started != ERROR_IO_PENDING && started != ERROR_SUCCESS) logf("ERROR: the menu could not be shown (%u)", started);
  if (!finished(started, &overlapped)) return -1;
  return result.dwButtonPressed < (DWORD)count ? (int)result.dwButtonPressed : -1;
}

static void tell(DWORD user, const char* text) {
  const char* ok = "OK";
  ask(user, "XeniaBridge", text, &ok, 1);
}

static bool askName(DWORD user, char* out, int cap) {
  static wchar_t text[16];
  static XOVERLAPPED overlapped;
  DWORD started;
  int tries = 0;
  do {
    memset(&overlapped, 0, sizeof(overlapped));
    memset(text, 0, sizeof(text));
    started = XShowKeyboardUI(user, VKBD_LATIN_GAMERTAG, L"", L"Add friend", L"Enter the player's gamertag.",
                              text, ARRAYSIZE(text), &overlapped);
  } while (retry(started, &tries));
  if (!finished(started, &overlapped)) return false;
  int n = 0;
  for (int i = 0; i < ARRAYSIZE(text) && text[i] && n + 1 < cap; ++i) {
    if (text[i] != ' ' || n) out[n++] = text[i] < 0x100 ? (char)text[i] : '?';
  }
  while (n && out[n - 1] == ' ') --n;
  out[n] = 0;
  return n > 0;
}

// ---- Friends file: one "0009000012345678 Gamertag" per line ---------------------------
static bool isFriend(u64 xuid) {
  char id[20];
  _snprintf(id, sizeof(id), "%016I64X", xuid);
  for (const char* line = s_file; *line;) {
    if (_strnicmp(line, id, 16) == 0) return true;
    const char* end = strchr(line, '\n');
    if (!end) break;
    line = end + 1;
  }
  return false;
}

static int readFriends() {
  int count = 0;
  for (const char* line = s_file; *line && count < kItems;) {
    const char* end = strchr(line, '\n');
    if (!end) end = line + strlen(line);
    u64 xuid = 0;
    int i = 0;
    for (; i < 16 && line + i < end; ++i) {
      const char c = line[i], low = (char)(c | 32);
      if (c >= '0' && c <= '9') xuid = (xuid << 4) | (u64)(c - '0');
      else if (low >= 'a' && low <= 'f') xuid = (xuid << 4) | (u64)(low - 'a' + 10);
      else break;
    }
    if (i == 16 && xuid) {
      Item& f = s_items[count++];
      memset(&f, 0, sizeof(f));
      f.xuid = xuid;
      const char* p = line + 16;
      while (p < end && *p == ' ') ++p;
      for (int n = 0; p < end && *p != '\r' && n + 1 < sizeof(f.name); ++p) f.name[n++] = *p;
    }
    line = *end ? end + 1 : end;
  }
  return count;
}

static bool loadFriends(DWORD user) {
  if (friendsRead(s_file, sizeof(s_file))) return true;
  tell(user, "The friends file on the console could not be read.");
  return false;
}

static void addFriend(DWORD user, u64 xuid, const char* name) {
  char text[96];
  if (!loadFriends(user)) return;
  if (isFriend(xuid)) {
    _snprintf(text, sizeof(text), "%s is already a friend.", name);
    return tell(user, text);
  }
  const int size = (int)strlen(s_file);
  const char* const gap = size && s_file[size - 1] != '\n' ? "\r\n" : "";
  if (readFriends() >= kItems || size + 48 > kFileSize) return tell(user, "The friends list is full.");
  _snprintf(s_file + size, 48, "%s%016I64X %s\r\n", gap, xuid, name);
  const bool saved = friendsWrite(s_file, (int)strlen(s_file));
  _snprintf(text, sizeof(text), saved ? "%s was added." : "%s could not be saved.", name);
  logf("Friend %016I64X: %s", xuid, saved ? "added" : "not saved");
  tell(user, text);
}

static void removeFriend(DWORD user, u64 xuid) {
  if (!loadFriends(user)) return;
  char id[20];
  _snprintf(id, sizeof(id), "%016I64X", xuid);
  for (char* line = s_file; *line;) {
    char* end = strchr(line, '\n');
    char* const next = end ? end + 1 : line + strlen(line);
    if (_strnicmp(line, id, 16) == 0) memmove(line, next, strlen(next) + 1);
    else line = next;
  }
  if (!friendsWrite(s_file, (int)strlen(s_file))) tell(user, "The friends file could not be saved.");
}

static void addByName(DWORD user) {
  char name[16], body[160];
  if (!askName(user, name, sizeof(name))) return;
  core::Writer w(body, sizeof(body));
  w.fmt("{\"UsersInfo\":[[\"\",");
  w.jsonString(name);
  w.fmt("]]}");
  Reply reply;
  if (!httpJson("players/findusers", w, &reply)) return tell(user, "The server did not answer.");
  const char* c = 0;
  Json found;
  const u64 xuid = reply.json().next(c, found) ? found.get("xuid").hex64() : 0;
  if (!xuid) return tell(user, "No player with that gamertag was found. Capital letters have to match.");
  if (xuid == g_title.xuid[user]) return tell(user, "That is you.");
  addFriend(user, xuid, name);
}

// ---- What players are doing -----------------------------------------------------------
static void oneLine(char* text) {
  for (char* p = text; *p; ++p) if ((u8)*p < 0x20) *p = ' ';
  for (int n = (int)strlen(text); n && text[n - 1] == ' ';) text[--n] = 0;
}

// Names, and the session each player is in. The server never marks players as
// offline, so being in a session is all that can be said about them.
static bool lookUp(int count) {
  static char body[64 + kItems * 20];
  if (!count) return true;
  core::Writer w(body, sizeof(body));
  w.fmt("{\"xuids\":[");
  for (int i = 0; i < count; ++i) w.fmt("%s\"%016I64X\"", i ? "," : "", s_items[i].xuid);
  w.fmt("]}");
  Reply reply;
  if (!httpJson("players/presence", w, &reply)) return false;
  const char* c = 0;
  Json player;
  const Json list = reply.json();
  while (list.next(c, player)) {
    const u64 xuid = player.get("xuid").hex64();
    for (int i = 0; i < count; ++i) {
      Item& item = s_items[i];
      if (item.xuid != xuid) continue;
      char name[sizeof(item.name)], text[256];
      if (player.get("gamertag").str(name, sizeof(name)) && name[0]) strcpy(item.name, name);
      oneLine(item.name);
      item.session = player.get("sessionId").hex64();
      item.here = item.session && player.get("titleId").hex64() == g_title.titleId;
      if (item.session && player.get("richPresence").str(text, sizeof(text))) {
        oneLine(text);
        // Not in the middle of a UTF-8 character.
        int n = min((int)strlen(text), 56);
        while (n && ((u8)text[n] & 0xC0) == 0x80) --n;
        text[n] = 0;
        strcpy(item.text, text);
      }
    }
  }
  return true;
}

// ---- Joining -----------------------------------------------------------------------
static void join(DWORD user, const Item& target) {
  XINVITE_INFO invite;
  memset(&invite, 0, sizeof(invite));
  if (sessionJoined(target.session)) return tell(user, "You are already in this session.");
  switch (sessionInfo(target.session, &invite.hostInfo)) {
    case SESSION_GONE: return tell(user, "This session is no longer open.");
    case SESSION_FULL: return tell(user, "This session is full.");
    case SESSION_CLOSED: return tell(user, "This session can't be joined from the menu.");
  }
  invite.xuidInvitee = g_title.xuid[user];
  invite.xuidInviter = target.xuid;
  invite.dwTitleID = g_title.titleId;
  invite.fFromGameInvite = FALSE;   // Joining on their own, so no private slot.
  {
    Guard guard(s_lock);
    s_invite = invite;
    s_inviteUser = user + 1;
    s_inviteRead = false;
  }
  logf("Menu: joining session %016I64x of %016I64X", target.session, target.xuid);
  titleBroadcast(XN_LIVE_INVITE_ACCEPTED, user);
  for (int i = 0; i < kInviteWait / 100 && !s_inviteRead; ++i) Sleep(100);
  logf(s_inviteRead ? "Menu: the game took the invite" : "Menu: the game did not react to the invite");
  if (!s_inviteRead) notifyUser(L"XeniaBridge: this game didn't react, try its own menu");
}

// ---- Lists ---------------------------------------------------------------------------
// The buttons are the names. With more than fit, the last one shows the next names.
// Returns the item, count for the extra button, or -1.
static int choose(DWORD user, const char* title, int count, const char* extra) {
  const int total = count + (extra ? 1 : 0);
  const int page = total > XMB_MAXBUTTONS ? XMB_MAXBUTTONS - 1 : total;
  for (int first = 0;;) {
    const char* buttons[XMB_MAXBUTTONS];
    char text[256] = "";
    core::Writer w(text, sizeof(text));
    int shown = 0;
    for (; shown < page && first + shown < total; ++shown) {
      const int i = first + shown;
      buttons[shown] = i < count ? s_items[i].name : extra;
      if (i < count) w.fmt("%s: %s\n", s_items[i].name, s_items[i].text);
    }
    if (!count) w.fmt("No friends yet.");
    int n = shown;
    if (total > page) buttons[n++] = "More";
    const int pressed = ask(user, title, text, buttons, n);
    if (pressed < 0) return -1;
    if (pressed < shown) return first + pressed;
    first += shown;
    if (first >= total) first = 0;
  }
}

static bool friendsMenu(DWORD user) {   // True to show it again.
  if (!loadFriends(user)) return false;
  const int count = readFriends();
  if (!lookUp(count)) {
    tell(user, "The server did not answer.");
    return false;
  }
  for (int i = 0; i < count; ++i) {
    Item& f = s_items[i];
    if (!f.session) strcpy(f.text, "not in a session");
    else if (!f.here) strcpy(f.text, "in another game");
    else if (!f.text[0]) strcpy(f.text, "in a session of this game");
  }
  int ready = 0;   // The ones that can be joined come first.
  for (int i = 0; i < count; ++i) {
    if (!s_items[i].here) continue;
    const Item f = s_items[i];
    memmove(&s_items[ready + 1], &s_items[ready], (i - ready) * sizeof(Item));
    s_items[ready++] = f;
  }
  const int i = choose(user, "Friends", count, "Add friend");
  if (i < 0) return false;
  if (i == count) {
    addByName(user);
    return true;
  }
  const Item f = s_items[i];
  const char* buttons[] = {"Join session", "Remove friend"};
  const int skip = f.here ? 0 : 1;
  const int pressed = ask(user, f.name, f.text, buttons + skip, 2 - skip);
  if (pressed < 0) return true;
  if (pressed + skip == 0) {
    join(user, f);
    return false;
  }
  removeFriend(user, f.xuid);
  return true;
}

static bool sessionsMenu(DWORD user) {
  static ListedSession list[kItems];
  int found = sessionsListed(list, kItems), count = 0;
  for (int i = 0; i < found; ++i) {
    if (list[i].host == g_title.xuid[user] || sessionJoined(list[i].id)) continue;
    Item& item = s_items[count];
    memset(&item, 0, sizeof(item));
    item.xuid = list[i].host;
    strcpy(item.name, "Player");
    list[count++] = list[i];
  }
  if (found < 0 || !lookUp(count)) {
    tell(user, "The server did not answer.");
    return false;
  }
  if (!count) {
    tell(user, "Nobody else is hosting this game right now.");
    return false;
  }
  for (int i = 0; i < count; ++i) {
    // The player's own entry can be about another session, so the list is used.
    char text[sizeof(s_items[i].text)];
    strcpy(text, s_items[i].text);
    int n = min((int)strlen(text), 44);
    while (n && ((u8)text[n] & 0xC0) == 0x80) --n;
    text[n] = 0;
    s_items[i].session = list[i].id;
    _snprintf(s_items[i].text, sizeof(s_items[i].text), "%u/%u%s%s", list[i].filled, list[i].slots, text[0] ? ", " : "", text);
    s_items[i].text[sizeof(s_items[i].text) - 1] = 0;
  }
  const int i = choose(user, "Sessions", count, 0);
  if (i < 0) return false;
  const Item s = s_items[i];
  if (!loadFriends(user)) return false;
  const char* buttons[] = {"Join session", "Add friend"};
  const int pressed = ask(user, s.name, s.text, buttons, isFriend(s.xuid) ? 1 : 2);
  if (pressed == 0) {
    join(user, s);
    return false;
  }
  if (pressed == 1) addFriend(user, s.xuid, s.name);
  return true;
}

static void mainMenu(DWORD user) {
  if (!g_title.online || !g_title.xuid[user]) {
    notifyUser(L"XeniaBridge: not connected yet");
    return;
  }
  const char* buttons[] = {"Friends", "Sessions"};
  const int pressed = ask(user, "XeniaBridge", "Join someone who is playing this game.", buttons, 2);
  if (pressed == 0) while (friendsMenu(user)) {}
  if (pressed == 1) while (sessionsMenu(user)) {}
}

static DWORD WINAPI menuMain(void*) {
  for (;;) {
    const LONG user = InterlockedExchange(&s_request, 0);
    if (user) {
      mainMenu(user - 1);
      InterlockedExchange(&s_request, 0);   // Pressed while it was open.
    }
    Sleep(50);
  }
}

// A thread of its own, because it waits for the player.
void menuEnsure() {
  if (!g_settings.menu || InterlockedExchange(&s_started, 1)) return;
  HANDLE thread = CreateThread(0, 64 * 1024, menuMain, 0, CREATE_SUSPENDED, 0);
  if (!thread) {
    logf("Could not start the menu, error %u", GetLastError());
    return;
  }
  XSetThreadProcessor(thread, 5);
  ResumeThread(thread);
  CloseHandle(thread);
}

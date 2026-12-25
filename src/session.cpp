// Replaces the XSession* calls. Titles reach them through xam app 0xFB; the
// message numbers and buffers below match xonline.lib from the SDK.
#include "bridge.h"

using core::Prop;
using core::SessionInfo;

enum {
  MSG_SET_CONTEXT = 0xB0006, MSG_SET_PROPERTY = 0xB0007, MSG_CREATE = 0xB0010,
  MSG_DELETE = 0xB0011, MSG_JOIN = 0xB0012, MSG_LEAVE = 0xB0013, MSG_START = 0xB0014,
  MSG_END = 0xB0015, MSG_SEARCH = 0xB0016, MSG_MODIFY = 0xB0018, MSG_ARBITRATE = 0xB001A,
  MSG_SEARCH_ID = 0xB001B, MSG_SEARCH_EX = 0xB001C, MSG_DETAILS = 0xB001D,
  MSG_MIGRATE = 0xB001E, MSG_SKILL = 0xB001F, MSG_WRITE_STATS = 0xB0025,
  MSG_FLUSH_STATS = 0xB0026, MSG_SEARCH_IDS = 0xB0060, MSG_SEARCH_WEIGHTED = 0xB0065
};

struct MsgCreate { DWORD obj, flags, publicSlots, privateSlots, user; XSESSION_INFO* info; ULONGLONG* nonce; };
struct MsgState { DWORD obj, flags; ULONGLONG nonce; };
struct MsgModify { DWORD obj, flags, publicSlots, privateSlots; };
struct MsgManage { DWORD obj, count; const XUID* xuids; const DWORD* users; const BOOL* isPrivate; };
struct MsgSearch {
  DWORD query, user, results;
  WORD propCount, contextCount;
  const XUSER_PROPERTY* props;
  const XUSER_CONTEXT* contexts;
  DWORD bufferSize;
  XSESSION_SEARCHRESULT_HEADER* out;
  DWORD users;  // Only in the Ex message.
};
struct MsgSearchId { DWORD user; XNKID id; DWORD bufferSize; XSESSION_SEARCHRESULT_HEADER* out; };
struct MsgSearchIds { DWORD user, count; const XNKID* ids; DWORD bufferSize; XSESSION_SEARCHRESULT_HEADER* out; };
struct MsgWeighted {
  DWORD query, user, results;
  WORD weightedProps, weightedContexts;
  const void* wp; const void* wc;
  WORD propCount, contextCount;
  const XUSER_PROPERTY* props;
  const XUSER_CONTEXT* contexts;
  DWORD bufferSize;
  XSESSION_SEARCHRESULT_HEADER* out;
  DWORD users, weighted;
};
struct MsgDetails { DWORD obj; DWORD* size; XSESSION_LOCAL_DETAILS* out; };
struct MsgMigrate { DWORD obj; XSESSION_INFO* info; DWORD user; };
struct MsgArbitrate { DWORD obj, flags; ULONGLONG nonce; DWORD seconds, bufferSize; XSESSION_REGISTRATION_RESULTS* out; };
C_ASSERT(sizeof(MsgCreate) == 0x1C);
C_ASSERT(sizeof(MsgManage) == 0x14);
C_ASSERT(sizeof(MsgSearch) == 0x24);
C_ASSERT(sizeof(MsgSearchId) == 0x14);
C_ASSERT(sizeof(MsgWeighted) == 0x34);
C_ASSERT(sizeof(MsgArbitrate) == 0x20);
C_ASSERT(sizeof(XSESSION_LOCAL_DETAILS) == 0x80);

enum { kSessions = 12, kMembers = 64, kProps = 64, kParams = 32 };
enum {
  F_HOST = 1, F_PRESENCE = 2, F_STATS = 4, F_MATCH = 8, F_ARBITRATED = 16, F_PEER = 32,
  F_NO_JOIN_IN_PROGRESS = 0x400, F_MODIFIERS = 0xF00
};

struct Session {
  bool used;
  DWORD obj;
  bool onServer;             // Created there by this console.
  bool dirty;                // Properties changed since they were sent.
  DWORD lastHeartbeat;
  u64 hostXuid;
  XSESSION_LOCAL_DETAILS d;
  int count;
  XSESSION_MEMBER members[kMembers];
};
struct UserProps { int count; Prop items[kProps]; };

static Lock s_lock;
static Session s_sessions[kSessions];
static UserProps s_props[MAX_USERS];

enum { kPending = 32 };
struct PendingSlot { XOVERLAPPED* overlapped; bool cancelled; };
static PendingSlot s_pending[kPending];

void sessionsReset() {
  s_lock.init();
  memset(s_sessions, 0, sizeof(s_sessions));
  memset(s_props, 0, sizeof(s_props));
  memset(s_pending, 0, sizeof(s_pending));
}

// ---- Helpers ----------------------------------------------------------------
static Session* find(DWORD obj) {
  for (int i = 0; i < kSessions; ++i) {
    if (s_sessions[i].used && s_sessions[i].obj == obj) return &s_sessions[i];
  }
  return 0;
}

static bool isLive(DWORD flags) { return (flags & (F_PRESENCE | F_STATS | F_MATCH | F_ARBITRATED)) != 0; }
static bool belongsOnServer(DWORD flags) {
  return (flags & F_HOST) && isLive(flags) &&
         (flags & (F_PRESENCE | F_MATCH | F_ARBITRATED | F_PEER));
}
static bool isOnlinePeer(u64 id) { return ((id >> 60) & 0xF) == 8; }

static u64 newId(u8 kind) {
  u64 v;
  XNetRandom((BYTE*)&v, sizeof(v));
  v ^= __mftb();
  return ((u64)kind << 56) | (v & 0x00FFFFFFFFFFFFFFULL);
}

static void identityKey(XNKEY* key) {
  for (int i = 0; i < 16; ++i) key->ab[i] = (BYTE)i;
}

static void sessionPath(char* out, int cap, u64 id, const char* tail) {
  _snprintf(out, cap, "title/%08X/sessions/%016I64x%s", g_title.titleId, id, tail);
  out[cap - 1] = 0;
}

static void setProp(UserProps& list, const Prop& prop) {
  int i = 0;
  while (i < list.count && list.items[i].id != prop.id) ++i;
  if (i == kProps) return;
  list.items[i] = prop;
  if (i == list.count) ++list.count;
}

static const Prop* findProp(const Prop* items, int count, u32 id) {
  for (int i = 0; i < count; ++i) {
    if (items[i].id == id) return &items[i];
  }
  return 0;
}

static u32 contextValue(DWORD user, u32 id, u32 fallback) {
  const Prop* p = findProp(s_props[user].items, s_props[user].count, id);
  return p ? p->get32() : fallback;
}

static bool toProp(u32 id, const void* data, DWORD size, Prop* out) {
  memset(out, 0, sizeof(*out));
  out->id = id;
  if (!data) return false;
  if (out->hasExt()) {
    out->extSize = (u16)min(size, (DWORD)core::kPropExtMax);
    memcpy(out->ext, data, out->extSize);
  } else {
    memcpy(out->value, data, core::propValueSize(id));
  }
  return true;
}

static bool toProp(const XUSER_PROPERTY& in, Prop* out) {
  if ((in.dwPropertyId >> 28) == core::kTypeUnicode || (in.dwPropertyId >> 28) == core::kTypeBinary) {
    return toProp(in.dwPropertyId, in.value.binary.pbData, in.value.binary.cbData, out);
  }
  return toProp(in.dwPropertyId, &in.value.nData, 8, out);
}

// Every value the title set, plus the system ones other players expect.
static int collectProps(DWORD user, DWORD flags, Prop* out, int cap) {
  Guard guard(s_lock);
  int count = min(s_props[user].count, cap - 5);
  memcpy(out, s_props[user].items, count * sizeof(Prop));
  Prop p;
  memset(&p, 0, sizeof(p));
  if (!findProp(out, count, X_CONTEXT_GAME_TYPE)) {
    p.id = X_CONTEXT_GAME_TYPE;
    p.set32((flags & F_ARBITRATED) ? X_CONTEXT_GAME_TYPE_RANKED : X_CONTEXT_GAME_TYPE_STANDARD);
    out[count++] = p;
  }
  if (!findProp(out, count, X_CONTEXT_GAME_MODE)) {
    p.id = X_CONTEXT_GAME_MODE;
    p.set32(0);
    out[count++] = p;
  }
  p.id = 0x20008107;  // Host XUID.
  p.set64(g_title.xuid[user]);
  if (!findProp(out, count, p.id)) out[count++] = p;
  p.id = 0x10008201;  // Platform type: Xbox 360.
  p.set32(1);
  if (!findProp(out, count, p.id)) out[count++] = p;
  p.id = 0x40008109;  // Host name.
  XUSER_SIGNIN_INFO info;
  if (!findProp(out, count, p.id) && XamUserGetSigninInfo(user, 0, &info) == 0) {
    wchar_t name[XUSER_NAME_SIZE];
    int n = 0;
    while (n < XUSER_NAME_SIZE - 1 && info.szUserName[n]) {
      name[n] = info.szUserName[n];
      ++n;
    }
    name[n] = 0;
    p.extSize = (u16)((n + 1) * sizeof(wchar_t));
    memcpy(p.ext, name, p.extSize);
    out[count++] = p;
  }
  return count;
}

static void sendProps(u64 id, DWORD user, DWORD flags) {
  const int textSize = 20 * 1024;
  Prop* props = (Prop*)ExAllocatePoolWithTag(sizeof(Prop) * (kProps + 8), 'XnBp');
  char* text = (char*)ExAllocatePoolWithTag(textSize, 'XnBt');
  if (props && text) {
    core::Writer w(text, textSize);
    core::writeProps(w, "properties", props, collectProps(user, flags, props, kProps + 8), true);
    char path[96];
    sessionPath(path, sizeof(path), id, "/properties");
    Reply reply;
    httpJson(path, w, &reply);
  }
  if (props) ExFreePool(props);
  if (text) ExFreePool(text);
}

static bool fetchSession(u64 id, SessionInfo* out) {
  char path[96];
  sessionPath(path, sizeof(path), id, "");
  Reply reply;
  return httpRequest("GET", path, 0, 0, false, &reply) && core::readSession(reply.json(), out);
}

// ---- Session life cycle -----------------------------------------------------
static HRESULT create(const MsgCreate& m) {
  if (m.user >= MAX_USERS || !m.info || !m.nonce) return E_INVALIDARG;
  if (isLive(m.flags) && !(g_title.online && g_title.xuid[m.user])) {
    return XONLINE_E_SESSION_NOT_LOGGED_ON;
  }

  Session fresh;
  memset(&fresh, 0, sizeof(fresh));
  fresh.used = true;
  fresh.obj = m.obj;
  fresh.hostXuid = g_title.xuid[m.user];
  XSESSION_LOCAL_DETAILS& d = fresh.d;
  d.dwFlags = m.flags;
  d.dwMaxPublicSlots = d.dwAvailablePublicSlots = m.publicSlots;
  d.dwMaxPrivateSlots = d.dwAvailablePrivateSlots = m.privateSlots;
  d.eState = XSESSION_STATE_LOBBY;
  {
    Guard guard(s_lock);
    d.dwGameType = contextValue(m.user, X_CONTEXT_GAME_TYPE,
        (m.flags & F_ARBITRATED) ? X_CONTEXT_GAME_TYPE_RANKED : X_CONTEXT_GAME_TYPE_STANDARD);
    d.dwGameMode = contextValue(m.user, X_CONTEXT_GAME_MODE, 0);
  }

  if (m.flags & F_HOST) {
    const bool server = belongsOnServer(m.flags);
    const u64 id = newId(server ? 0x80 : 0x00);
    d.dwUserIndexHost = m.user;
    d.qwNonce = newId(0) | 1;
    u64ToKid(id, &d.sessionInfo.sessionID);
    identityKey(&d.sessionInfo.keyExchangeKey);
    fillLocalAddress(&d.sessionInfo.hostAddress);
    if (server) {
      SessionInfo s;
      memset(&s, 0, sizeof(s));
      s.id = id;
      s.hostXuid = fresh.hostXuid;
      s.flags = m.flags;
      s.publicSlots = m.publicSlots;
      s.privateSlots = m.privateSlots;
      s.port = BRIDGE_PORT;
      strcpy(s.hostAddress, g_title.ipText);
      memcpy(s.mac, g_title.mac, 6);
      char text[768], path[48];
      core::Writer w(text, sizeof(text));
      core::writeSession(w, s, g_title.titleId, g_title.mediaId, g_title.version);
      _snprintf(path, sizeof(path), "title/%08X/sessions", g_title.titleId);
      Reply reply;
      if (!httpJson(path, w, &reply)) return XONLINE_E_SESSION_CREATE_KEY_FAILED;
      sendProps(id, m.user, m.flags);
      fresh.onServer = true;
      fresh.lastHeartbeat = GetTickCount();
    }
    *m.info = d.sessionInfo;
    *m.nonce = d.qwNonce;
    logf("Hosting %s session %016I64x, flags %X, slots %u+%u", server ? "online" : "local", id,
         m.flags, m.publicSlots, m.privateSlots);
  } else if (m.flags & F_PEER) {
    d.dwUserIndexHost = XUSER_INDEX_NONE;
    const u64 id = kidToU64(m.info->sessionID);
    if (isOnlinePeer(id)) {
      SessionInfo s;
      if (fetchSession(id, &s)) fillRemoteAddress(s, &m.info->hostAddress);
      else logf("Session %016I64x is no longer on the server", id);
    }
    identityKey(&m.info->keyExchangeKey);
    xnetRemember(m.info->hostAddress, &m.info->sessionID);
    d.sessionInfo = *m.info;
    peersReset();   // So the log shows whether this host answers.
    const u8* ip = (const u8*)&m.info->hostAddress.inaOnline;
    logf("Joining session %016I64x, flags %X, host %u.%u.%u.%u", id, m.flags, ip[0], ip[1], ip[2], ip[3]);
  }

  Guard guard(s_lock);
  Session* slot = find(m.obj);
  for (int i = 0; !slot && i < kSessions; ++i) {
    if (!s_sessions[i].used) slot = &s_sessions[i];
  }
  if (!slot) return E_OUTOFMEMORY;
  *slot = fresh;
  return S_OK;
}

static HRESULT destroy(const MsgState& m) {
  peersReport();
  u64 id = 0;
  {
    Guard guard(s_lock);
    Session* s = find(m.obj);
    if (!s) return E_INVALIDARG;
    if (s->onServer) id = kidToU64(s->d.sessionInfo.sessionID);
    memset(s, 0, sizeof(*s));
  }
  if (id) {
    char path[96];
    sessionPath(path, sizeof(path), id, "");
    Reply reply;
    httpRequest("DELETE", path, 0, 0, false, &reply);
  }
  xnetForgetSessions();
  return S_OK;
}

static HRESULT manage(const MsgManage& m, bool join) {
  if (!m.count || m.count > kMembers || (m.xuids != 0) == (m.users != 0)) return E_INVALIDARG;
  u64 changed[kMembers];
  u8 isPrivate[kMembers];
  int count = 0;
  u64 id;
  bool onServer, peer;
  {
    Guard guard(s_lock);
    Session* s = find(m.obj);
    if (!s) return E_INVALIDARG;
    XSESSION_LOCAL_DETAILS& d = s->d;
    if (join && d.eState == XSESSION_STATE_INGAME &&
        (d.dwFlags & (F_ARBITRATED | F_NO_JOIN_IN_PROGRESS))) {
      return XONLINE_E_SESSION_FULL;
    }
    for (DWORD i = 0; i < m.count; ++i) {
      DWORD user = XUSER_INDEX_NONE;
      u64 xuid = 0;
      if (m.users) {
        user = m.users[i];
        if (user >= MAX_USERS || !XamUserGetSigninState(user)) {
          // Some games also remove an empty second player. The others still leave.
          if (!join) continue;
          return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        }
        xuid = g_title.xuid[user];
        if (!xuid) XamUserGetXUID(user, 1, &xuid);
      } else {
        xuid = m.xuids[i];
        for (DWORD u = 0; u < MAX_USERS; ++u) {
          if (xuid && g_title.xuid[u] == xuid) user = u;
        }
      }
      int at = 0;
      while (at < s->count && s->members[at].xuidOnline != xuid) ++at;
      if (join) {
        if (at < s->count) continue;
        if (s->count == kMembers) return XONLINE_E_SESSION_FULL;
        XSESSION_MEMBER& member = s->members[s->count++];
        member.xuidOnline = xuid;
        member.dwUserIndex = user;
        member.dwFlags = 0;
        if (m.isPrivate && m.isPrivate[i] && d.dwAvailablePrivateSlots) {
          member.dwFlags = XSESSION_MEMBER_FLAGS_PRIVATE_SLOT;
          --d.dwAvailablePrivateSlots;
        } else if (d.dwAvailablePublicSlots) {
          --d.dwAvailablePublicSlots;
        }
        isPrivate[count] = (member.dwFlags & XSESSION_MEMBER_FLAGS_PRIVATE_SLOT) != 0;
      } else {
        if (at == s->count || (s->members[at].dwFlags & XSESSION_MEMBER_FLAGS_ZOMBIE)) continue;
        if (s->members[at].dwFlags & XSESSION_MEMBER_FLAGS_PRIVATE_SLOT) {
          if (d.dwAvailablePrivateSlots < d.dwMaxPrivateSlots) ++d.dwAvailablePrivateSlots;
        } else if (d.dwAvailablePublicSlots < d.dwMaxPublicSlots) {
          ++d.dwAvailablePublicSlots;
        }
        // Players of ranked matches stay listed until their stats are reported.
        if ((d.dwFlags & F_ARBITRATED) && d.eState == XSESSION_STATE_INGAME) {
          s->members[at].dwFlags |= XSESSION_MEMBER_FLAGS_ZOMBIE;
        } else {
          s->members[at] = s->members[--s->count];
        }
      }
      changed[count++] = xuid;
    }
    d.dwActualMemberCount = d.dwReturnedMemberCount = s->count;
    id = kidToU64(d.sessionInfo.sessionID);
    onServer = s->onServer;
    peer = (d.dwFlags & F_PEER) != 0 && isOnlinePeer(id);
  }
  xnetForgetSessions();
  if (!count || !g_title.online || (!onServer && !(join && peer))) return S_OK;

  // A guest only tells the server which session its players are in.
  char text[2600], path[96];
  core::Writer w(text, sizeof(text));
  core::writeMembers(w, changed, join && onServer ? isPrivate : 0, count);
  sessionPath(path, sizeof(path), id, !join ? "/leave" : onServer ? "/join" : "/prejoin");
  Reply reply;
  httpJson(path, w, &reply);
  return S_OK;
}

static HRESULT modify(const MsgModify& m) {
  u64 id = 0;
  DWORD flags;
  {
    Guard guard(s_lock);
    Session* s = find(m.obj);
    if (!s) return E_INVALIDARG;
    XSESSION_LOCAL_DETAILS& d = s->d;
    if ((m.flags ^ d.dwFlags) & ~(F_MODIFIERS | F_ARBITRATED)) return XONLINE_E_SESSION_INVALID_FLAGS;
    const DWORD usedPublic = d.dwMaxPublicSlots - d.dwAvailablePublicSlots;
    const DWORD usedPrivate = d.dwMaxPrivateSlots - d.dwAvailablePrivateSlots;
    if (m.publicSlots < usedPublic || m.privateSlots < usedPrivate) return XONLINE_E_SESSION_FULL;
    d.dwFlags = flags = m.flags;
    d.dwMaxPublicSlots = m.publicSlots;
    d.dwMaxPrivateSlots = m.privateSlots;
    d.dwAvailablePublicSlots = m.publicSlots - usedPublic;
    d.dwAvailablePrivateSlots = m.privateSlots - usedPrivate;
    if (s->onServer) id = kidToU64(d.sessionInfo.sessionID);
  }
  if (id) {
    char text[128], path[96];
    core::Writer w(text, sizeof(text));
    w.fmt("{\"flags\":%u,\"publicSlotsCount\":%u,\"privateSlotsCount\":%u}", flags, m.publicSlots,
          m.privateSlots);
    sessionPath(path, sizeof(path), id, "/modify");
    Reply reply;
    httpJson(path, w, &reply);
  }
  return S_OK;
}

static HRESULT changeState(const MsgState& m, bool begin) {
  Guard guard(s_lock);
  Session* s = find(m.obj);
  if (!s) return E_INVALIDARG;
  XSESSION_STATE& state = s->d.eState;
  if (begin) {
    if (state != XSESSION_STATE_LOBBY && state != XSESSION_STATE_REGISTRATION) return XONLINE_E_SESSION_WRONG_STATE;
    if ((s->d.dwFlags & F_ARBITRATED) && state != XSESSION_STATE_REGISTRATION) return XONLINE_E_SESSION_NOT_REGISTERED;
    state = XSESSION_STATE_INGAME;
  } else {
    if (state != XSESSION_STATE_INGAME) return XONLINE_E_SESSION_WRONG_STATE;
    // Stats aren't reported, so the session is ready for the next round.
    state = XSESSION_STATE_LOBBY;
    for (int i = 0; i < s->count;) {
      if (s->members[i].dwFlags & XSESSION_MEMBER_FLAGS_ZOMBIE) s->members[i] = s->members[--s->count];
      else ++i;
    }
    s->d.dwActualMemberCount = s->d.dwReturnedMemberCount = s->count;
  }
  return S_OK;
}

static HRESULT details(const MsgDetails& m) {
  if (!m.out || !m.size || *m.size < sizeof(XSESSION_LOCAL_DETAILS)) return E_INVALIDARG;
  Guard guard(s_lock);
  Session* s = find(m.obj);
  if (!s) return E_INVALIDARG;
  *m.out = s->d;
  const int room = (*m.size - sizeof(XSESSION_LOCAL_DETAILS)) / sizeof(XSESSION_MEMBER);
  const int count = min(room, s->count);
  m.out->pSessionMembers = (XSESSION_MEMBER*)(m.out + 1);
  m.out->dwReturnedMemberCount = count;
  memcpy(m.out->pSessionMembers, s->members, count * sizeof(XSESSION_MEMBER));
  return S_OK;
}

static HRESULT migrate(const MsgMigrate& m) {
  if (!m.info) return E_INVALIDARG;
  u64 oldId;
  {
    Guard guard(s_lock);
    Session* s = find(m.obj);
    if (!s) return E_INVALIDARG;
    oldId = kidToU64(s->d.sessionInfo.sessionID);
  }
  const bool newHost = m.user < MAX_USERS;
  if (newHost) {
    if (!g_title.online || !g_title.xuid[m.user]) return XONLINE_E_SESSION_NOT_LOGGED_ON;
    char text[256], path[96];
    core::Writer w(text, sizeof(text));
    w.fmt("{\"xuid\":\"%016I64X\",\"hostAddress\":\"%s\",\"macAddress\":\"%02x%02x%02x%02x%02x%02x\",\"port\":%u}",
          g_title.xuid[m.user], g_title.ipText, g_title.mac[0], g_title.mac[1], g_title.mac[2],
          g_title.mac[3], g_title.mac[4], g_title.mac[5], BRIDGE_PORT);
    sessionPath(path, sizeof(path), oldId, "/migrate");
    Reply reply;
    SessionInfo moved;
    if (!httpJson(path, w, &reply) || !core::readSession(reply.json(), &moved)) return XONLINE_E_SESSION_NOT_FOUND;
    u64ToKid(moved.id, &m.info->sessionID);
    fillLocalAddress(&m.info->hostAddress);
    identityKey(&m.info->keyExchangeKey);
    logf("Now hosting migrated session %016I64x", moved.id);
  }
  Guard guard(s_lock);
  Session* s = find(m.obj);
  if (!s) return E_INVALIDARG;
  s->d.sessionInfo = *m.info;
  s->d.xnkidArbitration = m.info->sessionID;
  s->d.dwUserIndexHost = m.user;
  s->d.dwFlags = newHost ? s->d.dwFlags | F_HOST : s->d.dwFlags & ~F_HOST;
  s->onServer = newHost;
  s->dirty = newHost;
  s->lastHeartbeat = GetTickCount();
  if (newHost) s->hostXuid = g_title.xuid[m.user];
  xnetForgetSessions();
  return S_OK;
}

static HRESULT arbitrate(const MsgArbitrate& m) {
  if (!m.out || m.bufferSize < sizeof(XSESSION_REGISTRATION_RESULTS)) return E_INVALIDARG;
  XNKID kid;
  {
    Guard guard(s_lock);
    Session* s = find(m.obj);
    if (!s) return E_INVALIDARG;
    if (s->d.eState != XSESSION_STATE_LOBBY && s->d.eState != XSESSION_STATE_REGISTRATION) return XONLINE_E_SESSION_WRONG_STATE;
    kid = s->d.sessionInfo.sessionID;
  }
  char path[96];
  sessionPath(path, sizeof(path), kidToU64(kid), "/arbitration");
  Reply reply;
  if (!httpRequest("GET", path, 0, 0, false, &reply)) return XONLINE_E_SESSION_REGISTRATION_ERROR;

  const core::Json machines = reply.json().get("machines");
  core::Json machine, player;
  const char* c = 0;
  DWORD count = 0;
  while (machines.next(c, machine)) ++count;
  BYTE* end = (BYTE*)m.out + m.bufferSize;
  XSESSION_REGISTRANT* list = (XSESSION_REGISTRANT*)(m.out + 1);
  if (count > m.bufferSize / sizeof(XSESSION_REGISTRANT) || (BYTE*)(list + count) > end) return XONLINE_E_SESSION_INSUFFICIENT_BUFFER;
  XUID* xuids = (XUID*)(list + count);
  c = 0;
  for (DWORD i = 0; machines.next(c, machine); ++i) {
    list[i].qwMachineID = machine.get("id").hex64();
    list[i].bTrustworthiness = 1;
    list[i].bNumUsers = 0;
    list[i].rgUsers = xuids;
    const core::Json players = machine.get("players");
    const char* pc = 0;
    while (players.next(pc, player)) {
      if ((BYTE*)(xuids + 1) > end) return XONLINE_E_SESSION_INSUFFICIENT_BUFFER;
      *xuids++ = player.get("xuid").hex64();
      ++list[i].bNumUsers;
    }
  }
  m.out->wNumRegistrants = count;
  m.out->rgRegistrants = list;
  Guard guard(s_lock);
  Session* s = find(m.obj);
  if (!s) return E_INVALIDARG;
  s->d.xnkidArbitration = kid;
  s->d.eState = XSESSION_STATE_REGISTRATION;
  return S_OK;
}

// ---- Searches ---------------------------------------------------------------
// Results go into the title's buffer: header, results, then for each result its
// contexts, properties and string data.
struct ResultWriter {
  XSESSION_SEARCHRESULT_HEADER* header;
  BYTE* p;
  BYTE* end;
  bool begin(void* buffer, DWORD size, int count) {
    header = (XSESSION_SEARCHRESULT_HEADER*)buffer;
    if (!buffer || size < sizeof(*header)) return false;
    memset(buffer, 0, size);
    end = (BYTE*)buffer + size;
    header->pResults = (XSESSION_SEARCHRESULT*)(header + 1);
    if ((size - sizeof(*header)) / sizeof(XSESSION_SEARCHRESULT) < (DWORD)count) return false;
    p = (BYTE*)(header->pResults + count);
    return true;
  }
  void* take(int size, int align) {
    BYTE* at = (BYTE*)(((DWORD)p + align - 1) & ~(align - 1));
    if (at + size > end) return 0;
    p = at + size;
    return at;
  }
};

static void fillResult(const SessionInfo& s, XSESSION_SEARCHRESULT* r) {
  u64ToKid(s.id, &r->info.sessionID);
  fillRemoteAddress(s, &r->info.hostAddress);
  identityKey(&r->info.keyExchangeKey);
  r->dwOpenPublicSlots = s.openPublic;
  r->dwOpenPrivateSlots = s.openPrivate;
  r->dwFilledPublicSlots = s.filledPublic;
  r->dwFilledPrivateSlots = s.filledPrivate;
  xnetRemember(r->info.hostAddress, &r->info.sessionID);
}

static bool fillResultProps(u64 id, DWORD query, ResultWriter& w, XSESSION_SEARCHRESULT* r) {
  char path[96], tail[32];
  _snprintf(tail, sizeof(tail), "/properties/%u", query);
  sessionPath(path, sizeof(path), id, tail);
  Reply reply;
  if (!httpRequest("GET", path, 0, 0, false, &reply)) return true;
  const core::Json list = reply.json().get("properties");
  for (int pass = 0; pass < 2; ++pass) {   // Contexts, then properties.
    const char* c = 0;
    core::Json item;
    int count = 0;
    while (list.next(c, item)) {
      Prop p;
      if (*item.b == '"' && core::propDecode(item.b + 1, (int)(item.e - item.b) - 2, &p) &&
          (p.type() == core::kTypeContext) == (pass == 0)) {
        ++count;
      }
    }
    if (!count) continue;
    void* memory = w.take(count * (pass ? sizeof(XUSER_PROPERTY) : sizeof(XUSER_CONTEXT)), pass ? 8 : 4);
    if (!memory) return false;
    if (pass) { r->cProperties = count; r->pProperties = (XUSER_PROPERTY*)memory; }
    else { r->cContexts = count; r->pContexts = (XUSER_CONTEXT*)memory; }
    c = 0;
    for (int i = 0; list.next(c, item);) {
      Prop p;
      if (*item.b != '"' || !core::propDecode(item.b + 1, (int)(item.e - item.b) - 2, &p) ||
          (p.type() == core::kTypeContext) != (pass == 0)) {
        continue;
      }
      if (!pass) {
        r->pContexts[i].dwContextId = p.id;
        r->pContexts[i].dwValue = p.get32();
      } else {
        XUSER_PROPERTY& out = r->pProperties[i];
        out.dwPropertyId = p.id;
        out.value.type = (BYTE)p.type();
        memcpy(&out.value.nData, p.value, 8);
        if (p.hasExt()) {
          BYTE* data = (BYTE*)w.take(p.extSize, 4);
          if (!data) return false;
          memcpy(data, p.ext, p.extSize);
          out.value.binary.cbData = p.extSize;
          out.value.binary.pbData = data;
        }
      }
      ++i;
    }
  }
  return true;
}

static HRESULT search(DWORD query, DWORD user, DWORD results, DWORD users,
                      const XUSER_PROPERTY* props, int propCount, const XUSER_CONTEXT* contexts,
                      int contextCount, DWORD bufferSize, XSESSION_SEARCHRESULT_HEADER* out) {
  if (user >= MAX_USERS || !out) return E_INVALIDARG;
  if (!g_title.online || !g_title.xuid[user]) return XONLINE_E_SESSION_NOT_LOGGED_ON;

  const int textSize = 12 * 1024;
  const int filterMax = kParams * 2 + 2;
  Prop* filters = (Prop*)ExAllocatePoolWithTag(sizeof(Prop) * filterMax, 'XnBf');
  char* text = (char*)ExAllocatePoolWithTag(textSize, 'XnBt');
  HRESULT hr = E_OUTOFMEMORY;
  if (filters && text) {
    int n = 0;
    for (int i = 0; i < contextCount && i < kParams; ++i) {
      if (toProp(contexts[i].dwContextId, &contexts[i].dwValue, 4, &filters[n])) ++n;
    }
    for (int i = 0; i < propCount && i < kParams; ++i) {
      if (toProp(props[i], &filters[n])) ++n;
    }
    // The server always compares game mode and type, so send them even when the
    // title's query doesn't include them.
    const u32 always[2] = {X_CONTEXT_GAME_MODE, X_CONTEXT_GAME_TYPE};
    for (int i = 0; i < 2; ++i) {
      if (findProp(filters, n, always[i])) continue;
      Guard guard(s_lock);
      memset(&filters[n], 0, sizeof(Prop));
      filters[n].id = always[i];
      filters[n].set32(contextValue(user, always[i], i ? X_CONTEXT_GAME_TYPE_STANDARD : 0));
      ++n;
    }
    core::Writer w(text, textSize);
    core::writeSearch(w, query, results, max(users, 1u), g_title.xuid[user], filters, n);
    char path[64];
    _snprintf(path, sizeof(path), "title/%08X/sessions/search", g_title.titleId);
    Reply reply;
    if (!httpJson(path, w, &reply)) {
      hr = XONLINE_E_SESSION_NOT_FOUND;
    } else {
      const core::Json list = reply.json();
      core::Json item;
      SessionInfo s;
      int count = 0;
      const char* c = 0;
      while (list.next(c, item)) count += core::readSession(item, &s) ? 1 : 0;
      ResultWriter rw;
      hr = rw.begin(out, bufferSize, count) ? S_OK : XONLINE_E_SESSION_INSUFFICIENT_BUFFER;
      c = 0;
      for (int i = 0; SUCCEEDED(hr) && list.next(c, item);) {
        if (!core::readSession(item, &s)) continue;
        fillResult(s, &out->pResults[i]);
        if (!fillResultProps(s.id, query, rw, &out->pResults[i])) hr = XONLINE_E_SESSION_INSUFFICIENT_BUFFER;
        ++i;
      }
      if (SUCCEEDED(hr)) out->dwSearchResults = count;
      logf("Search %u: %d session(s)%s", query, count, FAILED(hr) ? ", buffer too small" : "");
    }
  }
  if (filters) ExFreePool(filters);
  if (text) ExFreePool(text);
  return hr;
}

static HRESULT searchIds(const XNKID* ids, DWORD count, DWORD bufferSize, XSESSION_SEARCHRESULT_HEADER* out) {
  if (!ids || !count || count > 100) return E_INVALIDARG;
  ResultWriter w;
  if (!w.begin(out, bufferSize, count)) return XONLINE_E_SESSION_INSUFFICIENT_BUFFER;
  DWORD found = 0;
  for (DWORD i = 0; i < count; ++i) {
    SessionInfo s;
    if (fetchSession(kidToU64(ids[i]), &s)) fillResult(s, &out->pResults[found++]);
  }
  out->dwSearchResults = found;
  return S_OK;
}

// ---- Dispatch ---------------------------------------------------------------
bool xgiHandles(DWORD msg) {
  switch (msg) {
    case MSG_CREATE: case MSG_DELETE: case MSG_JOIN: case MSG_LEAVE: case MSG_START:
    case MSG_END: case MSG_SEARCH: case MSG_MODIFY: case MSG_ARBITRATE: case MSG_SEARCH_ID:
    case MSG_SEARCH_EX: case MSG_DETAILS: case MSG_MIGRATE: case MSG_SKILL:
    case MSG_WRITE_STATS: case MSG_FLUSH_STATS: case MSG_SEARCH_IDS: case MSG_SEARCH_WEIGHTED:
      return true;
  }
  return false;
}

HRESULT xgiCall(DWORD msg, void* b) {
  if (!b) return E_INVALIDARG;
  HRESULT hr = S_OK;
  switch (msg) {
    case MSG_CREATE: hr = create(*(MsgCreate*)b); break;
    case MSG_DELETE: hr = destroy(*(MsgState*)b); break;
    case MSG_JOIN: hr = manage(*(MsgManage*)b, true); break;
    case MSG_LEAVE: hr = manage(*(MsgManage*)b, false); break;
    case MSG_START: hr = changeState(*(MsgState*)b, true); break;
    case MSG_END: hr = changeState(*(MsgState*)b, false); break;
    case MSG_MODIFY: hr = modify(*(MsgModify*)b); break;
    case MSG_DETAILS: hr = details(*(MsgDetails*)b); break;
    case MSG_MIGRATE: hr = migrate(*(MsgMigrate*)b); break;
    case MSG_ARBITRATE: hr = arbitrate(*(MsgArbitrate*)b); break;
    case MSG_SEARCH:
    case MSG_SEARCH_EX: {
      const MsgSearch& m = *(MsgSearch*)b;
      hr = search(m.query, m.user, m.results, msg == MSG_SEARCH_EX ? m.users : 1, m.props,
                  m.propCount, m.contexts, m.contextCount, m.bufferSize, m.out);
      break;
    }
    case MSG_SEARCH_WEIGHTED: {
      const MsgWeighted& m = *(MsgWeighted*)b;
      hr = search(m.query, m.user, m.results, m.users, m.props, m.propCount, m.contexts,
                  m.contextCount, m.bufferSize, m.out);
      break;
    }
    case MSG_SEARCH_ID: {
      const MsgSearchId& m = *(MsgSearchId*)b;
      hr = searchIds(&m.id, 1, m.bufferSize, m.out);
      break;
    }
    case MSG_SEARCH_IDS: {
      const MsgSearchIds& m = *(MsgSearchIds*)b;
      hr = searchIds(m.ids, m.count, m.bufferSize, m.out);
      break;
    }
    default: break;  // Stats and skill updates are accepted and dropped.
  }
  if (FAILED(hr)) logf("Session message %X failed: %08X", msg, hr);
  else LOGV("Session message %X done", msg);
  return hr;
}

// Remembers contexts and properties, which describe hosted sessions.
void xgiObserve(DWORD msg, const void* buffer) {
  const DWORD* w = (const DWORD*)buffer;
  if (!w || (msg != MSG_SET_CONTEXT && msg != MSG_SET_PROPERTY) || w[0] >= MAX_USERS) return;
  Prop p;
  if (msg == MSG_SET_CONTEXT ? !toProp(w[4], &w[5], 4, &p) : !toProp(w[4], (void*)w[6], w[5], &p)) return;
  Guard guard(s_lock);
  setProp(s_props[w[0]], p);
  for (int i = 0; i < kSessions; ++i) {
    Session& s = s_sessions[i];
    if (!s.used || !s.onServer || s.d.dwUserIndexHost != w[0]) continue;
    s.dirty = true;
    if (s.d.eState == XSESSION_STATE_LOBBY && p.id == X_CONTEXT_GAME_MODE) s.d.dwGameMode = p.get32();
    if (s.d.eState == XSESSION_STATE_LOBBY && p.id == X_CONTEXT_GAME_TYPE) s.d.dwGameType = p.get32();
  }
}

void sessionsTick() {
  if (!g_title.online) return;
  for (int i = 0; i < kSessions; ++i) {
    u64 id, xuid;
    DWORD user, flags;
    bool dirty, beat;
    {
      Guard guard(s_lock);
      Session& s = s_sessions[i];
      if (!s.used || !s.onServer) continue;
      id = kidToU64(s.d.sessionInfo.sessionID);
      xuid = s.hostXuid;
      user = s.d.dwUserIndexHost;
      flags = s.d.dwFlags;
      dirty = s.dirty;
      s.dirty = false;
      beat = GetTickCount() - s.lastHeartbeat > 5 * 60 * 1000;
      if (beat) s.lastHeartbeat = GetTickCount();
    }
    if (dirty) sendProps(id, user, flags);
    if (beat) {
      char text[64], path[96];
      core::Writer w(text, sizeof(text));
      w.fmt("{\"xuid\":\"%016I64X\"}", xuid);
      sessionPath(path, sizeof(path), id, "/heartbeat");
      Reply reply;
      httpJson(path, w, &reply);
    }
  }
}

// ---- Asynchronous calls -----------------------------------------------------

struct AsyncCall {
  DWORD msg;
  XOVERLAPPED* overlapped;
  DWORD thread;
  __declspec(align(8)) u8 buffer[64];
  __declspec(align(8)) u8 extra[2560];  // Copies of the arrays the message points to.
};

static PendingSlot* pendingFind(const XOVERLAPPED* overlapped) {
  for (int i = 0; i < kPending; ++i) {
    if (s_pending[i].overlapped == overlapped) return &s_pending[i];
  }
  return 0;
}

bool xgiOwns(const XOVERLAPPED* overlapped) {
  Guard guard(s_lock);
  return overlapped && pendingFind(overlapped) != 0;
}

static void complete(const AsyncCall& call, HRESULT hr) {
  XOVERLAPPED* o = call.overlapped;
  const DWORD result = SUCCEEDED(hr) ? ERROR_SUCCESS
                       : hr == HRESULT_FROM_WIN32(ERROR_CANCELLED) ? ERROR_CANCELLED
                                                                   : ERROR_FUNCTION_FAILED;
  // Copied first: the title may reuse the structure as soon as it is done.
  const HANDLE event = o->hEvent;
  void* routine = (void*)o->pCompletionRoutine;
  {
    Guard guard(s_lock);
    PendingSlot* slot = pendingFind(o);
    if (slot) memset(slot, 0, sizeof(*slot));
    o->InternalHigh = 0;
    o->dwExtendedError = SUCCEEDED(hr) ? 0 : hr;
    __lwsync();
    o->InternalLow = result;
  }
  if (event) SetEvent(event);
  if (routine) {
    HANDLE thread = OpenThread(THREAD_ALL_ACCESS, FALSE, call.thread);
    if (thread) {
      NtQueueApcThread(thread, routine, (void*)result, 0, o);
      CloseHandle(thread);
    }
  }
}

// Titles may pass arrays that only live until the call returns, so they are
// copied. The call itself is copied into the queue afterwards, so the pointers
// hold offsets into `extra` until the worker runs it. Offset 0 means null.
struct Capture {
  AsyncCall& call;
  DWORD used;
  bool store;  // True: arrays to offsets. False: offsets to arrays.
  Capture(AsyncCall& c, bool s) : call(c), used(8), store(s) {}

  template <class T> bool array(const T*& p, DWORD count) {
    if (!p) return true;
    if (!store) {
      p = (const T*)(call.extra + (DWORD)p);
      return true;
    }
    if (!count) {
      p = 0;
      return true;
    }
    if (count > sizeof(call.extra)) return false;
    const DWORD at = (used + 7) & ~7, size = count * sizeof(T);
    if (at + size > sizeof(call.extra)) return false;
    memcpy(call.extra + at, p, size);
    p = (const T*)at;
    used = at + size;
    return true;
  }

  bool run() {
    void* b = call.buffer;
    switch (call.msg) {
      case MSG_JOIN:
      case MSG_LEAVE: {
        MsgManage& m = *(MsgManage*)b;
        return array(m.xuids, m.count) && array(m.users, m.count) && array(m.isPrivate, m.count);
      }
      case MSG_SEARCH:
      case MSG_SEARCH_EX: {
        MsgSearch& m = *(MsgSearch*)b;
        return array(m.props, m.propCount) && array(m.contexts, m.contextCount);
      }
      case MSG_SEARCH_WEIGHTED: {
        MsgWeighted& m = *(MsgWeighted*)b;
        return array(m.props, m.propCount) && array(m.contexts, m.contextCount);
      }
      case MSG_SEARCH_IDS: {
        MsgSearchIds& m = *(MsgSearchIds*)b;
        return array(m.ids, m.count);
      }
    }
    return true;
  }

 private:
  Capture& operator=(const Capture&);
};

static void runAsync(void* data) {
  AsyncCall& call = *(AsyncCall*)data;
  bool cancelled;
  {
    Guard guard(s_lock);
    PendingSlot* slot = pendingFind(call.overlapped);
    cancelled = !slot || slot->cancelled;
  }
  if (cancelled) {
    complete(call, HRESULT_FROM_WIN32(ERROR_CANCELLED));
    return;
  }
  Capture(call, false).run();
  complete(call, xgiCall(call.msg, call.buffer));
}

// Same contract as XMsgStartIORequest: without an overlapped the call blocks and
// failures are returned, with one the result arrives later.
DWORD xgiStart(DWORD msg, XOVERLAPPED* overlapped, void* buffer, DWORD size) {
  if (!overlapped) {
    HRESULT hr = xgiCall(msg, buffer);
    SetLastError(SUCCEEDED(hr) ? ERROR_SUCCESS : ERROR_FUNCTION_FAILED);
    return hr;
  }
  AsyncCall call;
  memset(&call, 0, sizeof(call));
  call.msg = msg;
  call.overlapped = overlapped;
  call.thread = GetCurrentThreadId();
  if (!buffer || size > sizeof(call.buffer)) return (DWORD)E_INVALIDARG;
  memcpy(call.buffer, buffer, size);
  if (!Capture(call, true).run()) return (DWORD)E_INVALIDARG;
  {
    Guard guard(s_lock);
    PendingSlot* slot = pendingFind(0);
    if (!slot) return (DWORD)E_OUTOFMEMORY;
    slot->overlapped = overlapped;
    slot->cancelled = false;
  }
  if (overlapped->hEvent) ResetEvent(overlapped->hEvent);
  overlapped->InternalHigh = 0;
  overlapped->InternalContext = 0;
  overlapped->dwExtendedError = ERROR_IO_PENDING;
  overlapped->InternalLow = ERROR_IO_PENDING;
  workersEnsure();
  if (!workerPost(0, runAsync, &call, sizeof(call))) {
    logf("Session queue is full, message %X rejected", msg);
    Guard guard(s_lock);
    PendingSlot* slot = pendingFind(overlapped);
    if (slot) memset(slot, 0, sizeof(*slot));
    return (DWORD)E_OUTOFMEMORY;
  }
  return S_OK;
}

bool xgiCancel(XOVERLAPPED* overlapped) {
  Guard guard(s_lock);
  PendingSlot* slot = overlapped ? pendingFind(overlapped) : 0;
  if (slot) slot->cancelled = true;
  return slot != 0;
}

// ---- For the menu ------------------------------------------------------------------
static bool fetchList(Reply* reply) {
  char path[64];
  _snprintf(path, sizeof(path), "title/%08X/sessions/search", g_title.titleId);
  return httpRequest("GET", path, 0, 0, false, reply);
}

int sessionsListed(ListedSession* out, int cap) {
  Reply reply;
  if (!fetchList(&reply)) return -1;
  const core::Json list = reply.json();
  core::Json item;
  const char* c = 0;
  int count = 0;
  SessionInfo s;
  while (count < cap && list.next(c, item)) {
    if (!core::readSession(item, &s)) continue;
    ListedSession& entry = out[count++];
    entry.id = s.id;
    entry.host = item.get("xuid").hex64();
    entry.filled = s.filledPublic + s.filledPrivate;
    entry.slots = s.publicSlots + s.privateSlots;
  }
  return count;
}

bool sessionJoined(u64 id) {
  Guard guard(s_lock);
  for (int i = 0; i < kSessions; ++i) {
    if (s_sessions[i].used && kidToU64(s_sessions[i].d.sessionInfo.sessionID) == id) return true;
  }
  return false;
}

int sessionInfo(u64 id, XSESSION_INFO* out) {
  // The server still answers for a deleted session, but no longer lists it.
  bool listed = false;
  {
    Reply reply;
    if (!fetchList(&reply)) return SESSION_GONE;
    const core::Json list = reply.json();
    core::Json item;
    const char* c = 0;
    while (!listed && list.next(c, item)) listed = item.get("id").hex64() == id;
  }
  SessionInfo s;
  if (!listed || !fetchSession(id, &s)) return SESSION_GONE;
  if ((s.flags & XSESSION_CREATE_JOIN_VIA_PRESENCE_DISABLED) && !(s.flags & F_MATCH)) return SESSION_CLOSED;
  if (!s.openPublic && !s.openPrivate) return SESSION_FULL;
  XSESSION_SEARCHRESULT result;
  memset(&result, 0, sizeof(result));
  fillResult(s, &result);
  *out = result.info;
  return SESSION_OPEN;
}

// Portable protocol code shared by the Xbox 360 plugin and the PC tests.
// No allocations, no platform calls, and no assumption about host endianness.
#pragma once
#include <stddef.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

namespace core {

// ---- Bounded text writer. Sets `overflow` instead of writing out of range.
struct Writer {
  char* p;
  int cap;
  int len;
  bool overflow;

  Writer(char* buffer, int capacity);
  void raw(const char* data, int size);
  void fmt(const char* format, ...);
  void jsonString(const char* text);  // Quoted and escaped.
  bool ok() const { return !overflow; }
};

// ---- Base64
int base64Encode(const u8* in, int size, char* out, int cap);       // -1 if too big
int base64Decode(const char* in, int size, u8* out, int cap);       // -1 if invalid

// ---- JSON reader over text that is not null terminated.
struct Json {
  const char* b;
  const char* e;

  Json() : b(0), e(0) {}
  Json(const char* begin, const char* end) : b(begin), e(end) {}
  bool valid() const { return b != 0 && b < e; }
  bool isObject() const { return valid() && *b == '{'; }
  bool isArray() const { return valid() && *b == '['; }

  Json get(const char* key) const;            // Member of an object.
  bool next(const char*& cursor, Json& item) const;  // cursor starts as 0.
  bool str(char* out, int cap) const;
  u32 num(u32 fallback) const;
  u64 hex64() const;                          // "0123456789abcdef"
};
Json jsonParse(const char* text, int size);   // Validates structure.

// ---- HTTP response
struct HttpResponse {
  int status;
  char* body;
  int bodySize;
};
// Returns true once a full response is in the buffer. Chunked bodies are joined
// in place, so call with closed=true or after it returned false only.
bool httpParse(char* data, int size, bool closed, HttpResponse* out);

// The value of a header, for example in an answer to a UPnP search.
bool httpHeader(const char* text, int size, const char* name, char* out, int cap);

// ---- XML, as far as UPnP routers need it.
bool xmlText(const char* text, int size, const char* tag, char* out, int cap);
bool igdParse(const char* text, int size, char* service, int serviceCap, char* control, int controlCap);

// ---- Addresses
bool parseIpv4(const char* text, u8 out[4]);
bool parseMac(const char* text, u8 out[6]);
// https is only accepted when secure is given.
bool parseServer(const char* text, char* host, int hostCap, u16* port, char* path, int pathCap,
                 bool* secure = 0);

// ---- Contexts and properties, see Property.ts on the server.
enum { kTypeContext = 0, kTypeInt32 = 1, kTypeInt64 = 2, kTypeDouble = 3,
       kTypeUnicode = 4, kTypeFloat = 5, kTypeBinary = 6, kTypeDateTime = 7 };
enum { kPropExtMax = 128 };

struct Prop {
  u32 id;
  u8 value[8];           // Big endian, exactly as in XUSER_DATA.
  u16 extSize;           // Strings and binaries only.
  u8 ext[kPropExtMax];

  int type() const { return (int)(id >> 28); }
  bool hasExt() const { return type() == kTypeUnicode || type() == kTypeBinary; }
  void set32(u32 v);
  void set64(u64 v);
  u32 get32() const;
};
int propValueSize(u32 id);                    // 4 or 8, 0 for strings and binaries.
bool propEncode(const Prop& prop, char* out, int cap);
bool propDecode(const char* base64, int size, Prop* out);

// ---- Request bodies
struct PlayerInfo {
  u64 xuid;
  u64 machineId;
  char gamertag[16];
  char hostAddress[16];
  u8 mac[6];
};
struct SessionInfo {
  u64 id;
  u64 hostXuid;
  u32 flags, publicSlots, privateSlots;
  u32 openPublic, openPrivate, filledPublic, filledPrivate;
  char hostAddress[16];
  u8 mac[6];
  u16 port;
};
void writePlayer(Writer& w, const PlayerInfo& player);
void writeSession(Writer& w, const SessionInfo& s, u32 titleId, u32 mediaId, u32 version);
void writeMembers(Writer& w, const u64* xuids, const u8* isPrivate, int count);
void writeProps(Writer& w, const char* key, const Prop* props, int count, bool wrap);
void writeSearch(Writer& w, u32 query, u32 results, u32 users, u64 searcher,
                 const Prop* props, int count);
bool readSession(const Json& json, SessionInfo* out);

// ---- Ports. Same meaning as in Xenia: port 0 is a wildcard.
struct PortMap {
  enum { kMax = 16 };
  struct Entry { u16 from, to; } entries[kMax];
  int count;
  void load(const Json& array);
  u16 map(u16 port) const;
};

// ---- Settings file
bool iniGet(const char* text, int size, const char* key, char* out, int cap);

// ---- XUIDs
// A stable online XUID made from the console's offline XUID. The profile's real
// LIVE XUID is never sent, so the same profile can be used on Xenia and on the
// console at once.
u64 deriveOnlineXuid(u64 offlineXuid);
}  // namespace core

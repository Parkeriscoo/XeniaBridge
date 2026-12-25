#include "core.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace core {

// ---------------------------------------------------------------- Writer
Writer::Writer(char* buffer, int capacity)
    : p(buffer), cap(capacity), len(0), overflow(capacity <= 0) {
  if (capacity > 0) p[0] = 0;
}

void Writer::raw(const char* data, int size) {
  if (overflow || size < 0 || size >= cap - len) {
    overflow = true;
    return;
  }
  memcpy(p + len, data, size);
  len += size;
  p[len] = 0;
}

void Writer::fmt(const char* format, ...) {
  if (overflow) return;
  va_list args;
  va_start(args, format);
  int n = _vsnprintf(p + len, cap - len, format, args);
  va_end(args);
  if (n < 0 || n >= cap - len) {
    p[len] = 0;
    overflow = true;
    return;
  }
  len += n;
}

void Writer::jsonString(const char* text) {
  raw("\"", 1);
  for (; *text; ++text) {
    u8 c = (u8)*text;
    if (c == '"' || c == '\\') {
      char esc[2] = {'\\', (char)c};
      raw(esc, 2);
    } else if (c < 0x20 || c >= 0x7F) {
      fmt("\\u%04x", c);
    } else {
      raw((const char*)&c, 1);
    }
  }
  raw("\"", 1);
}

// ---------------------------------------------------------------- Base64
static const char kB64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64Encode(const u8* in, int size, char* out, int cap) {
  int need = (size + 2) / 3 * 4;
  if (size < 0 || need + 1 > cap) return -1;
  char* o = out;
  for (int i = 0; i < size; i += 3) {
    int left = size - i;
    u32 v = (u32)in[i] << 16;
    if (left > 1) v |= (u32)in[i + 1] << 8;
    if (left > 2) v |= in[i + 2];
    *o++ = kB64[(v >> 18) & 63];
    *o++ = kB64[(v >> 12) & 63];
    *o++ = left > 1 ? kB64[(v >> 6) & 63] : '=';
    *o++ = left > 2 ? kB64[v & 63] : '=';
  }
  *o = 0;
  return need;
}

static int b64Value(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

int base64Decode(const char* in, int size, u8* out, int cap) {
  if (size < 0 || size % 4) return -1;
  int n = 0;
  for (int i = 0; i < size; i += 4) {
    int pad = 0;
    u32 v = 0;
    for (int j = 0; j < 4; ++j) {
      char c = in[i + j];
      int d = 0;
      if (c == '=') {
        if (i + 4 != size || j < 2) return -1;
        ++pad;
      } else {
        d = b64Value(c);
        if (d < 0 || pad) return -1;
      }
      v = (v << 6) | (u32)d;
    }
    int bytes = 3 - pad;
    if (n + bytes > cap) return -1;
    for (int j = 0; j < bytes; ++j) out[n++] = (u8)(v >> (16 - 8 * j));
  }
  return n;
}

// ---------------------------------------------------------------- JSON
static const char* skipSpace(const char* p, const char* e) {
  while (p < e && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) ++p;
  return p;
}

// Returns the end of the value at p, or 0 if it is malformed.
static const char* skipValue(const char* p, const char* e, int depth) {
  if (p >= e || depth > 16) return 0;
  if (*p == '"') {
    for (++p; p < e; ++p) {
      if (*p == '\\') {
        ++p;
      } else if (*p == '"') {
        return p + 1;
      }
    }
    return 0;
  }
  if (*p == '{' || *p == '[') {
    const bool object = *p == '{';
    const char close = object ? '}' : ']';
    p = skipSpace(p + 1, e);
    if (p < e && *p == close) return p + 1;
    while (p < e) {
      if (object) {
        if (*p != '"') return 0;
        p = skipValue(p, e, depth + 1);
        if (!p) return 0;
        p = skipSpace(p, e);
        if (p >= e || *p != ':') return 0;
        p = skipSpace(p + 1, e);
      }
      p = skipValue(p, e, depth + 1);
      if (!p) return 0;
      p = skipSpace(p, e);
      if (p >= e) return 0;
      if (*p == close) return p + 1;
      if (*p != ',') return 0;
      p = skipSpace(p + 1, e);
    }
    return 0;
  }
  const char* start = p;
  while (p < e && ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') ||
                   *p == '-' || *p == '+' || *p == '.' || *p == 'E')) {
    ++p;
  }
  return p == start ? 0 : p;
}

Json jsonParse(const char* text, int size) {
  const char* e = text + size;
  const char* b = skipSpace(text, e);
  const char* end = skipValue(b, e, 0);
  if (!end || skipSpace(end, e) != e) return Json();
  return Json(b, end);
}

Json Json::get(const char* key) const {
  if (!isObject()) return Json();
  const int keySize = (int)strlen(key);
  const char* p = skipSpace(b + 1, e);
  while (p < e && *p == '"') {
    const char* keyEnd = skipValue(p, e, 0);
    if (!keyEnd) return Json();
    const bool match =
        keyEnd - p - 2 == keySize && memcmp(p + 1, key, keySize) == 0;
    p = skipSpace(keyEnd, e);
    if (p >= e || *p != ':') return Json();
    p = skipSpace(p + 1, e);
    const char* end = skipValue(p, e, 0);
    if (!end) return Json();
    if (match) return Json(p, end);
    p = skipSpace(end, e);
    if (p < e && *p == ',') p = skipSpace(p + 1, e);
  }
  return Json();
}

bool Json::next(const char*& cursor, Json& item) const {
  if (!isArray()) return false;
  const char* p = skipSpace(cursor ? cursor : b + 1, e);
  if (cursor && p < e && *p == ',') p = skipSpace(p + 1, e);
  if (p >= e || *p == ']') return false;
  const char* end = skipValue(p, e, 0);
  if (!end) return false;
  item = Json(p, end);
  cursor = end;
  return true;
}

bool Json::str(char* out, int cap) const {
  if (cap > 0) out[0] = 0;
  if (!valid() || *b != '"') return false;
  int n = 0;
  for (const char* p = b + 1; p < e - 1; ++p) {
    char c = *p;
    if (c == '\\' && p + 1 < e - 1) {
      c = *++p;
      if (c == 'n') c = '\n';
      else if (c == 't') c = '\t';
      else if (c == 'r') c = '\r';
      else if (c == 'u') {
        u32 code = 0;
        for (int i = 0; i < 4 && p + 1 < e - 1; ++i) {
          char h = *++p;
          code = code * 16 + (h <= '9' ? h - '0' : (h | 32) - 'a' + 10);
        }
        c = code < 0x100 ? (char)code : '?';
      }
    }
    if (n + 1 >= cap) return false;
    out[n++] = c;
  }
  out[n] = 0;
  return true;
}

u32 Json::num(u32 fallback) const {
  if (!valid() || *b < '0' || *b > '9') return fallback;
  u32 v = 0;
  for (const char* p = b; p < e && *p >= '0' && *p <= '9'; ++p) {
    v = v * 10 + (u32)(*p - '0');
  }
  return v;
}

static bool hexDigit(char c, u32* v) {
  if (c >= '0' && c <= '9') *v = c - '0';
  else if (c >= 'a' && c <= 'f') *v = c - 'a' + 10;
  else if (c >= 'A' && c <= 'F') *v = c - 'A' + 10;
  else return false;
  return true;
}

u64 Json::hex64() const {
  char text[20];
  if (!str(text, sizeof(text))) return 0;
  u64 v = 0;
  for (const char* p = text; *p; ++p) {
    u32 d;
    if (!hexDigit(*p, &d)) return 0;
    v = (v << 4) | d;
  }
  return v;
}

// ---------------------------------------------------------------- HTTP
static bool headerIs(const char* line, const char* lineEnd, const char* name,
                     const char** value) {
  for (; *name; ++name, ++line) {
    if (line >= lineEnd) return false;
    char c = *line;
    if (c >= 'A' && c <= 'Z') c += 32;
    if (c != *name) return false;
  }
  while (line < lineEnd && *line == ' ') ++line;
  *value = line;
  return true;
}

// Walks the chunks. Copies them together only when `join` is set.
static bool walkChunks(char* body, int size, bool join, int* total) {
  int in = 0, out = 0;
  for (;;) {
    u32 chunk = 0, d;
    int digits = 0;
    while (in < size && hexDigit(body[in], &d)) {
      if (++digits > 7) return false;
      chunk = chunk * 16 + d;
      ++in;
    }
    if (!digits) return false;
    while (in < size && body[in] != '\n') ++in;
    if (in >= size) return false;
    ++in;
    if (chunk == 0) break;
    if ((int)chunk > size - in - 2) return false;
    if (join) memmove(body + out, body + in, chunk);
    out += (int)chunk;
    in += (int)chunk + 2;
  }
  *total = out;
  return true;
}

bool httpParse(char* data, int size, bool closed, HttpResponse* out) {
  int header = -1;
  for (int i = 0; i + 3 < size; ++i) {
    if (memcmp(data + i, "\r\n\r\n", 4) == 0) {
      header = i + 4;
      break;
    }
  }
  if (header < 0 || size < 12 || memcmp(data, "HTTP/1.", 7) != 0) return false;

  out->status = (data[9] - '0') * 100 + (data[10] - '0') * 10 + (data[11] - '0');
  out->body = data + header;
  out->bodySize = size - header;

  int length = -1;
  bool chunked = false;
  const char* line = data;
  const char* end = data + header - 2;
  while (line < end) {
    const char* lineEnd = line;
    while (lineEnd < end && *lineEnd != '\r') ++lineEnd;
    const char* value;
    if (headerIs(line, lineEnd, "content-length:", &value)) {
      length = 0;
      for (; value < lineEnd && *value >= '0' && *value <= '9'; ++value) {
        if (length > 0x1000000) return false;
        length = length * 10 + (*value - '0');
      }
    } else if (headerIs(line, lineEnd, "transfer-encoding:", &value)) {
      chunked = lineEnd - value >= 7 && memcmp(value, "chunked", 7) == 0;
    }
    line = lineEnd + 2;
  }

  if (out->status == 204 || out->status == 304) {
    out->bodySize = 0;
    return true;
  }
  if (chunked) {
    int total;
    if (!walkChunks(out->body, out->bodySize, false, &total)) return false;
    walkChunks(out->body, out->bodySize, true, &total);
    out->bodySize = total;
    return true;
  }
  if (length >= 0) {
    if (out->bodySize < length) return false;
    out->bodySize = length;
    return true;
  }
  return closed;
}

// ---------------------------------------------------------------- Addresses
bool parseIpv4(const char* t, u8 out[4]) {
  for (int i = 0; i < 4; ++i) {
    int v = 0, digits = 0;
    while (*t >= '0' && *t <= '9') {
      v = v * 10 + (*t++ - '0');
      if (++digits > 3 || v > 255) return false;
    }
    if (!digits) return false;
    out[i] = (u8)v;
    if (i < 3 && *t++ != '.') return false;
  }
  return *t == 0;
}

bool parseMac(const char* t, u8 out[6]) {
  for (int i = 0; i < 6; ++i) {
    u32 a, b;
    if (!hexDigit(t[0], &a) || !hexDigit(t[1], &b)) return false;
    out[i] = (u8)(a * 16 + b);
    t += 2;
    if (*t == ':' && i < 5) ++t;
  }
  return *t == 0;
}

bool parseServer(const char* t, char* host, int hostCap, u16* port, char* path,
                 int pathCap, bool* secure) {
  if (secure) *secure = false;
  if (strncmp(t, "https://", 8) == 0) {
    if (!secure) return false;
    t += 8;
    *port = 443;
    *secure = true;
  } else if (strncmp(t, "http://", 7) == 0) {
    t += 7;
    *port = 80;
  } else {
    *port = 36000;
  }
  int n = 0;
  while (*t && *t != ':' && *t != '/') {
    if (n + 1 >= hostCap) return false;
    host[n++] = *t++;
  }
  host[n] = 0;
  if (!n) return false;
  if (*t == ':') {
    int v = 0;
    for (++t; *t >= '0' && *t <= '9'; ++t) {
      v = v * 10 + (*t - '0');
      if (v > 65535) return false;
    }
    if (!v) return false;
    *port = (u16)v;
  }
  if (*t && *t != '/') return false;
  n = (int)strlen(t);
  while (n > 0 && t[n - 1] == '/') --n;
  if (n + 1 > pathCap) return false;
  memcpy(path, t, n);
  path[n] = 0;
  return true;
}

// ---------------------------------------------------------------- Properties
static void put32(u8* p, u32 v) {
  p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}

void Prop::set32(u32 v) { memset(value, 0, 8); put32(value, v); extSize = 0; }
void Prop::set64(u64 v) {
  put32(value, (u32)(v >> 32));
  put32(value + 4, (u32)v);
  extSize = 0;
}
u32 Prop::get32() const {
  return ((u32)value[0] << 24) | (value[1] << 16) | (value[2] << 8) | value[3];
}

int propValueSize(u32 id) {
  switch (id >> 28) {
    case kTypeContext: case kTypeInt32: case kTypeFloat: return 4;
    case kTypeInt64: case kTypeDouble: case kTypeDateTime: return 8;
    default: return 0;
  }
}

// Layout: id (little endian), type, 7 bytes of padding, 8 byte value, then the
// data of strings and binaries.
bool propEncode(const Prop& prop, char* out, int cap) {
  u8 raw[20 + kPropExtMax];
  memset(raw, 0, 20);
  raw[0] = (u8)prop.id;
  raw[1] = (u8)(prop.id >> 8);
  raw[2] = (u8)(prop.id >> 16);
  raw[3] = (u8)(prop.id >> 24);
  raw[4] = (u8)prop.type();
  int size = 20;
  if (prop.hasExt()) {
    if (prop.extSize > kPropExtMax) return false;
    put32(raw + 12, prop.extSize);
    memcpy(raw + 20, prop.ext, prop.extSize);
    size += prop.extSize;
  } else {
    memcpy(raw + 12, prop.value, 8);
  }
  return base64Encode(raw, size, out, cap) > 0;
}

bool propDecode(const char* base64, int size, Prop* out) {
  u8 raw[20 + kPropExtMax];
  int n = base64Decode(base64, size, raw, sizeof(raw));
  if (n < 20) return false;
  memset(out, 0, sizeof(*out));
  out->id = raw[0] | (raw[1] << 8) | (raw[2] << 16) | ((u32)raw[3] << 24);
  if (out->hasExt()) {
    out->extSize = (u16)(n - 20);
    memcpy(out->ext, raw + 20, n - 20);
    put32(out->value, out->extSize);
  } else {
    memcpy(out->value, raw + 12, 8);
  }
  return true;
}

// ---------------------------------------------------------------- Bodies
static void writeMac(Writer& w, const u8 m[6]) {
  w.fmt("\"%02x%02x%02x%02x%02x%02x\"", m[0], m[1], m[2], m[3], m[4], m[5]);
}

void writePlayer(Writer& w, const PlayerInfo& p) {
  w.fmt("{\"xuid\":\"%016I64X\",\"machineId\":\"%016I64x\",\"hostAddress\":\"%s\",\"gamertag\":",
        p.xuid, p.machineId, p.hostAddress);
  w.jsonString(p.gamertag);
  w.fmt(",\"macAddress\":");
  writeMac(w, p.mac);
  // No settings: the server then gives the player a default gamer picture.
  w.fmt("}");
}

void writeSession(Writer& w, const SessionInfo& s, u32 titleId, u32 mediaId,
                  u32 version) {
  w.fmt("{\"sessionId\":\"%016I64x\",\"xuid\":\"%016I64X\",\"title\":\"%08X (Xbox 360)\"",
        s.id, s.hostXuid, titleId);
  w.fmt(",\"mediaId\":\"%08X\",\"version\":\"%u.%u.%u.%u\"", mediaId, version >> 28,
        (version >> 24) & 15, (version >> 8) & 0xFFFF, version & 0xFF);
  w.fmt(",\"flags\":%u,\"publicSlotsCount\":%u,\"privateSlotsCount\":%u", s.flags,
        s.publicSlots, s.privateSlots);
  w.fmt(",\"userIndex\":0,\"hostAddress\":\"%s\",\"macAddress\":", s.hostAddress);
  writeMac(w, s.mac);
  w.fmt(",\"port\":%u}", s.port);
}

void writeMembers(Writer& w, const u64* xuids, const u8* isPrivate, int count) {
  w.fmt("{\"xuids\":[");
  for (int i = 0; i < count; ++i) w.fmt("%s\"%016I64X\"", i ? "," : "", xuids[i]);
  w.fmt("]");
  if (isPrivate) {
    w.fmt(",\"privateSlots\":[");
    for (int i = 0; i < count; ++i) {
      w.fmt("%s%s", i ? "," : "", isPrivate[i] ? "true" : "false");
    }
    w.fmt("]");
  }
  w.fmt("}");
}

void writeProps(Writer& w, const char* key, const Prop* props, int count, bool wrap) {
  if (wrap) w.fmt("{");
  w.fmt("\"%s\":[", key);
  bool first = true;
  for (int i = 0; i < count; ++i) {
    char text[(20 + kPropExtMax + 2) / 3 * 4 + 1];
    if (!propEncode(props[i], text, sizeof(text))) continue;
    w.fmt("%s\"%s\"", first ? "" : ",", text);
    first = false;
  }
  w.fmt("]");
  if (wrap) w.fmt("}");
}

void writeSearch(Writer& w, u32 query, u32 results, u32 users, u64 searcher,
                 const Prop* props, int count) {
  w.fmt("{\"searchIndex\":%u,\"resultsCount\":%u,\"numUsers\":%u,\"searcher_xuid\":\"%016I64X\",",
        query, results, users, searcher);
  writeProps(w, "filters", props, count, false);
  w.fmt("}");
}

bool readSession(const Json& json, SessionInfo* s) {
  memset(s, 0, sizeof(*s));
  s->id = json.get("id").hex64();
  s->flags = json.get("flags").num(0);
  s->publicSlots = json.get("publicSlotsCount").num(0);
  s->privateSlots = json.get("privateSlotsCount").num(0);
  s->openPublic = json.get("openPublicSlotsCount").num(0);
  s->openPrivate = json.get("openPrivateSlotsCount").num(0);
  s->filledPublic = json.get("filledPublicSlotsCount").num(0);
  s->filledPrivate = json.get("filledPrivateSlotsCount").num(0);
  s->port = (u16)json.get("port").num(0);
  char mac[20];
  u8 ip[4];
  return s->id && json.get("hostAddress").str(s->hostAddress, sizeof(s->hostAddress)) &&
         parseIpv4(s->hostAddress, ip) && json.get("macAddress").str(mac, sizeof(mac)) &&
         parseMac(mac, s->mac);
}

// ---------------------------------------------------------------- Ports
void PortMap::load(const Json& array) {
  count = 0;
  const char* cursor = 0;
  Json item;
  while (count < kMax && array.next(cursor, item)) {
    entries[count].from = (u16)item.get("port").num(0);
    entries[count].to = (u16)item.get("mappedTo").num(0);
    if (entries[count].to) ++count;
  }
}

u16 PortMap::map(u16 port) const {
  u16 wildcard = 0;
  for (int i = 0; i < count; ++i) {
    if (entries[i].from == port) return entries[i].to;
    if (!entries[i].from) wildcard = entries[i].to;
  }
  return wildcard ? wildcard : port;
}

// ---------------------------------------------------------------- Settings
static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

bool iniGet(const char* text, int size, const char* key, char* out, int cap) {
  const char* e = text + size;
  const int keySize = (int)strlen(key);
  while (text < e) {
    const char* line = text;
    while (text < e && *text != '\n' && *text != '\r') ++text;
    const char* end = text;
    while (text < e && (*text == '\n' || *text == '\r')) ++text;
    while (line < end && (*line == ' ' || *line == '\t')) ++line;
    if (line >= end || *line == ';' || *line == '#') continue;
    int i = 0;
    while (i < keySize && line + i < end && lower(line[i]) == lower(key[i])) ++i;
    if (i != keySize) continue;
    line = skipSpace(line + i, end);
    if (line >= end || *line != '=') continue;
    line = skipSpace(line + 1, end);
    while (end > line && (end[-1] == ' ' || end[-1] == '\t')) --end;
    if (end - line >= cap) return false;
    memcpy(out, line, end - line);
    out[end - line] = 0;
    return true;
  }
  return false;
}

bool httpHeader(const char* text, int size, const char* name, char* out, int cap) {
  const char* e = text + size;
  const int nameSize = (int)strlen(name);
  while (text < e) {
    const char* line = text;
    while (text < e && *text != '\n') ++text;
    const char* end = text;
    if (text < e) ++text;
    int i = 0;
    while (i < nameSize && line + i < end && lower(line[i]) == lower(name[i])) ++i;
    if (i != nameSize || line + i >= end || line[i] != ':') continue;
    line = skipSpace(line + i + 1, end);
    while (end > line && (end[-1] == ' ' || end[-1] == '\r')) --end;
    if (end - line >= cap) return false;
    memcpy(out, line, end - line);
    out[end - line] = 0;
    return true;
  }
  return false;
}

static const char* find(const char* p, const char* e, const char* text) {
  const int n = (int)strlen(text);
  for (; e - p >= n; ++p) {
    if (memcmp(p, text, n) == 0) return p;
  }
  return 0;
}

bool xmlText(const char* text, int size, const char* tag, char* out, int cap) {
  const char* e = text + size;
  const int n = (int)strlen(tag);
  for (const char* p = text; (p = find(p, e, tag)) != 0; p += n) {
    if (p == text || p[-1] != '<') continue;
    const char* b = p + n;
    if (b >= e || (*b != '>' && *b != ' ')) continue;
    while (b < e && *b != '>') ++b;
    if (b >= e || b[-1] == '/') return false;
    ++b;
    const char* end = find(b, e, "<");
    if (!end) return false;
    while (b < end && (u8)*b <= ' ') ++b;
    while (end > b && (u8)end[-1] <= ' ') --end;
    if (end - b >= cap) return false;
    memcpy(out, b, end - b);
    out[end - b] = 0;
    return true;
  }
  return false;
}

// The service that controls the ports of the internet connection.
bool igdParse(const char* text, int size, char* service, int serviceCap, char* control, int controlCap) {
  const char* e = text + size;
  for (const char* p = text; (p = find(p, e, "<service>")) != 0;) {
    const char* end = find(p, e, "</service>");
    if (!end) return false;
    const int n = (int)(end - p);
    if (xmlText(p, n, "serviceType", service, serviceCap) &&
        (strstr(service, ":WANIPConnection:") || strstr(service, ":WANPPPConnection:")) &&
        xmlText(p, n, "controlURL", control, controlCap) && control[0]) return true;
    p = end;
  }
  return false;
}

u64 deriveOnlineXuid(u64 offlineXuid) {
  return 0x0009000000000000ULL | (offlineXuid & 0x0000FFFFFFFFFFFFULL);
}
}  // namespace core

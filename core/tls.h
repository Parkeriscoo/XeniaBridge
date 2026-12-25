// https for the plugin, using BearSSL. Portable, so it can be tested on a PC.
#pragma once
#include "core.h"

namespace core {
struct TlsIo {
  void* context;
  // Both return the number of bytes moved, or -1 on an error or a closed connection.
  int (*send)(void* context, const u8* data, size_t size);
  int (*recv)(void* context, u8* data, size_t size);
};
struct TlsTime { u32 days, seconds; };   // Since January 1st of year 0, UTC.

int tlsSize();        // Memory for one connection, about 45 KB.
void tlsStart(void* memory, const char* host, const TlsIo& io, const u8* seed, int seedSize,
              const TlsTime& now);
bool tlsSend(void* memory, const void* data, int size);   // All of it, sent at once.
int tlsRecv(void* memory, void* data, int size);          // 0 when the server ended it properly, or -1.
int tlsError(void* memory);                               // 0 when there was none.
const char* tlsErrorText(int error);
}  // namespace core

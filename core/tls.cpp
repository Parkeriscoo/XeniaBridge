#include "tls.h"

#include <string.h>
#include <bearssl.h>

#ifdef TEST_ANCHORS
#include "test_anchors.inc"
#else
#include "anchors.inc"
#endif

// The day of the build. A console's clock is often wrong, but never really earlier.
#ifndef BUILD_DAYS
#error BUILD_DAYS is set by the build script
#endif

namespace core {
struct Tls {
  br_ssl_client_context client;
  br_x509_minimal_context x509;
  br_sslio_context stream;
  TlsIo io;
  TlsTime now;
  u8 buffer[BR_SSL_BUFSIZE_BIDI];
};

int tlsSize() { return (int)sizeof(Tls); }

static int ioSend(void* p, const unsigned char* data, size_t size) {
  const TlsIo& io = ((Tls*)p)->io;
  return io.send(io.context, data, size);
}
static int ioRecv(void* p, unsigned char* data, size_t size) {
  const TlsIo& io = ((Tls*)p)->io;
  return io.recv(io.context, data, size);
}

static int checkTime(void* p, uint32_t fromDays, uint32_t fromSeconds, uint32_t toDays, uint32_t toSeconds) {
  const TlsTime& now = *(const TlsTime*)p;
  if (now.days < BUILD_DAYS) return toDays < BUILD_DAYS ? 1 : 0;   // The clock was never set.
  // A day of tolerance for new certificates, for clocks in the wrong time zone.
  if (now.days + 1 < fromDays || (now.days + 1 == fromDays && now.seconds < fromSeconds)) return -1;
  return now.days > toDays || (now.days == toDays && now.seconds > toSeconds) ? 1 : 0;
}

void tlsStart(void* memory, const char* host, const TlsIo& io, const u8* seed, int seedSize,
              const TlsTime& now) {
  // Only modern ciphers and TLS 1.2, which every current server has.
  static const uint16_t suites[] = {
      BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
      BR_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, BR_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
      BR_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, BR_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384};
  Tls* t = (Tls*)memory;
  memset(t, 0, sizeof(*t));
  t->io = io;
  t->now = now;
  br_ssl_client_context* c = &t->client;
  br_x509_minimal_context* x = &t->x509;
  br_ssl_client_zero(c);
  br_ssl_engine_set_versions(&c->eng, BR_TLS12, BR_TLS12);
  br_x509_minimal_init(x, &br_sha256_vtable, kAnchors, sizeof(kAnchors) / sizeof(kAnchors[0]));
  br_ssl_engine_set_suites(&c->eng, suites, sizeof(suites) / sizeof(suites[0]));
  br_ssl_engine_set_default_rsavrfy(&c->eng);
  br_ssl_engine_set_default_ecdsa(&c->eng);
  br_x509_minimal_set_rsa(x, br_ssl_engine_get_rsavrfy(&c->eng));
  br_x509_minimal_set_ecdsa(x, br_ssl_engine_get_ec(&c->eng), br_ssl_engine_get_ecdsa(&c->eng));
  static const struct { int id; const br_hash_class* type; } hashes[] = {
      {br_sha256_ID, &br_sha256_vtable}, {br_sha384_ID, &br_sha384_vtable}, {br_sha512_ID, &br_sha512_vtable}};
  for (int i = 0; i < 3; ++i) {
    br_ssl_engine_set_hash(&c->eng, hashes[i].id, hashes[i].type);
    br_x509_minimal_set_hash(x, hashes[i].id, hashes[i].type);
  }
  br_x509_minimal_set_time_callback(x, &t->now, checkTime);
  br_ssl_engine_set_x509(&c->eng, &x->vtable);
  br_ssl_engine_set_prf_sha256(&c->eng, &br_tls12_sha256_prf);
  br_ssl_engine_set_prf_sha384(&c->eng, &br_tls12_sha384_prf);
  br_ssl_engine_set_default_aes_gcm(&c->eng);
  br_ssl_engine_set_default_chapol(&c->eng);
  br_ssl_engine_set_buffer(&c->eng, t->buffer, sizeof(t->buffer), 1);
  br_ssl_engine_inject_entropy(&c->eng, seed, seedSize);
  br_ssl_client_reset(c, host, 0);
  br_sslio_init(&t->stream, &c->eng, ioRecv, t, ioSend, t);
}

bool tlsSend(void* memory, const void* data, int size) {
  Tls* t = (Tls*)memory;
  return br_sslio_write_all(&t->stream, data, size) == 0 && br_sslio_flush(&t->stream) == 0;
}

int tlsRecv(void* memory, void* data, int size) {
  Tls* t = (Tls*)memory;
  const int n = br_sslio_read(&t->stream, data, size);
  if (n > 0) return n;
  return tlsError(memory) == 0 ? 0 : -1;
}

int tlsError(void* memory) { return br_ssl_engine_last_error(&((Tls*)memory)->client.eng); }

const char* tlsErrorText(int error) {
  switch (error) {
    case BR_ERR_IO: return "the connection was lost or too slow";
    case BR_ERR_X509_EXPIRED: return "its certificate is out of date, or the console's clock is wrong";
    case BR_ERR_X509_BAD_SERVER_NAME: return "its certificate is for another name";
    case BR_ERR_X509_NOT_TRUSTED: return "its certificate is not from a known authority";
    default: return error >= 32 && error < 64 ? "its certificate is not valid" : "no secure connection";
  }
}
}  // namespace core

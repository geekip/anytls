#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <openssl/ssl.h>

enum { MAX_SESSIONS = 32, MAX_STREAMS = 16, MAX_PAYLOAD = 65535 };

struct config {
  SSL_CTX *tls;
  unsigned char password[32];
  unsigned char padding[MAX_PAYLOAD + 1];
  size_t padding_size;
  char md5[33];
};

extern struct config config;

struct stream {
  uint32_t id;
  int fd;
  enum { DESTINATION, UOT_REQUEST, TCP, UDP, UDP_CONNECTED } state;
  unsigned char *pending;
  size_t used;
};

void run_session(SSL *tls, unsigned session);
int relay_send(struct stream *s, const unsigned char *data, size_t size);
int relay_receive(struct stream *s, unsigned char *data);

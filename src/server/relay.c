#include "anytls.h"

#include <arpa/inet.h>
#include <netdb.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

struct target {
  char host[256], port[6];
};

static unsigned get16(const unsigned char *p) {
  return p[0] * 256u + p[1];
}

// Returns bytes consumed, zero for a partial address, -1 for invalid data.
static int address(const unsigned char *p, size_t len, bool packet, struct target *t) {
  if (!len) return 0;
  int type = p[0];
  // UoT v2 tags datagrams differently from the SOCKS address headers.
  if (packet) {
    static const int tags[] = {1, 4, 3};
    if (type > 2) return -1;
    type = tags[type];
  }
  size_t end;
  if (type == 3) {
    if (len < 2) return 0;
    end = 2 + p[1];
    if (len < end + 2) return 0;
    if (!p[1] || memchr(p + 2, 0, p[1])) return -1;
    memcpy(t->host, p + 2, p[1]);
    t->host[p[1]] = 0;
  } else if (type == 1 || type == 4) {
    end = type == 1 ? 5 : 17;
    if (len < end + 2) return 0;
    if (!inet_ntop(type == 1 ? AF_INET : AF_INET6, p + 1, t->host, sizeof t->host))
      return -1;
  } else {
    return -1;
  }
  snprintf(t->port, sizeof t->port, "%u", get16(p + end));
  return (int)end + 2;
}

static int64_t monotonic_ms(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int dial_tcp(const struct target *t) {
  // Both reference clients wait three seconds for a reused stream's SYNACK.
  int64_t deadline = monotonic_ms() + 2500;
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICSERV};
  struct addrinfo *list;
  if (getaddrinfo(t->host, t->port, &hints, &list)) return -1;
  int fd = -1;
  for (struct addrinfo *ai = list; ai; ai = ai->ai_next) {
    int64_t ms = deadline - monotonic_ms();
    if (ms <= 0) break;
    fd = socket(ai->ai_family, SOCK_STREAM, 0);
    if (fd < 0) continue;
    struct timeval timeout = {.tv_sec = ms / 1000, .tv_usec = ms % 1000 * 1000};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
    if (!connect(fd, ai->ai_addr, ai->ai_addrlen)) {
      timeout = (struct timeval){.tv_sec = 10};
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
      break;
    }
    close(fd);
    fd = -1;
  }
  freeaddrinfo(list);
  return fd;
}

static int udp_address(const struct target *t, struct sockaddr_in6 *addr) {
  struct addrinfo hints = {.ai_socktype = SOCK_DGRAM, .ai_family = AF_INET6,
                           .ai_flags = AI_V4MAPPED | AI_NUMERICSERV};
  struct addrinfo *list;
  if (getaddrinfo(t->host, t->port, &hints, &list)) return -1;
  memcpy(addr, list->ai_addr, sizeof *addr);
  freeaddrinfo(list);
  return 0;
}

static int open_stream(struct stream *s, const unsigned char *p, size_t len) {
  struct target t;
  if (s->state == DESTINATION) {
    int n = address(p, len, false, &t);
    if (n <= 0) return n;
    if (!strcmp(t.host, "sp.v2.udp-over-tcp.arpa")) {
      s->state = UOT_REQUEST;
    } else {
      s->fd = dial_tcp(&t);
      if (s->fd < 0) return -1;
      s->state = TCP;
    }
    return n;
  }
  if (p[0] > 1) return -1;
  int n = address(p + 1, len - 1, false, &t);
  if (n <= 0) return n;
  s->fd = socket(AF_INET6, SOCK_DGRAM, 0);
  int off = 0;
  if (s->fd < 0 || setsockopt(s->fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off))
    return -1;
  if (p[0]) {
    struct sockaddr_in6 dest;
    if (udp_address(&t, &dest) || connect(s->fd, (struct sockaddr *)&dest, sizeof dest))
      return -1;
    s->state = UDP_CONNECTED;
  } else {
    s->state = UDP;
  }
  return n + 1;
}

static int send_datagram(struct stream *s, const unsigned char *p, size_t len) {
  struct target t;
  struct sockaddr_in6 dest;
  int prefix = 0;
  if (s->state == UDP) {
    prefix = address(p, len, true, &t);
    if (prefix <= 0) return prefix;
  }
  if (len < (size_t)prefix + 2) return 0;
  unsigned size = get16(p + prefix);
  prefix += 2;
  if (len < prefix + size) return 0;
  if (s->state == UDP && udp_address(&t, &dest)) return -1;
  ssize_t n = s->state == UDP ?
    sendto(s->fd, p + prefix, size, 0, (struct sockaddr *)&dest, sizeof dest) :
    send(s->fd, p + prefix, size, 0);
  return n == (ssize_t)size ? prefix + n : -1;
}

static int send_tcp(int fd, const unsigned char *data, size_t len) {
  while (len) {
    ssize_t n = send(fd, data, len, 0);
    if (n <= 0) return -1;
    data += n;
    len -= n;
  }
  return 0;
}

// A PSH can contain a partial header, inline data or several complete packets.
int relay_send(struct stream *s, const unsigned char *data, size_t size) {
  if (s->state == TCP) return send_tcp(s->fd, data, size);
  if (!size) return 0;
  if (s->used) {
    unsigned char *buf = realloc(s->pending, s->used + size);
    if (!buf) return -1;
    s->pending = buf;
    memcpy(buf + s->used, data, size);
    size += s->used;
    data = buf;
  }
  while (size) {
    if (s->state == TCP) {
      if (send_tcp(s->fd, data, size)) return -1;
      size = 0;
      break;
    }
    int n = s->fd < 0 ? open_stream(s, data, size) : send_datagram(s, data, size);
    if (n < 0) return -1;
    if (!n) break;
    data += n;
    size -= n;
  }
  if (size) {
    if (!s->pending) {
      s->pending = malloc(size);
      if (!s->pending) return -1;
    }
    memmove(s->pending, data, size);
  } else {
    free(s->pending);
    s->pending = NULL;
  }
  s->used = size;
  return 0;
}

// Reserve a 19-byte UoT address and a two-byte length before the packet.
int relay_receive(struct stream *s, unsigned char *data) {
  if (s->state == TCP) return recv(s->fd, data, 16384, 0);
  struct sockaddr_in6 addr;
  socklen_t len = sizeof addr;
  ssize_t n = recvfrom(s->fd, data + 21, MAX_PAYLOAD, 0, (struct sockaddr *)&addr, &len);
  if (n < 0) return -1;
  int pos = 0;
  if (s->state == UDP) {
    bool v4 = IN6_IS_ADDR_V4MAPPED(&addr.sin6_addr);
    data[pos++] = v4 ? 0 : 1;
    memcpy(data + pos, addr.sin6_addr.s6_addr + (v4 ? 12 : 0), v4 ? 4 : 16);
    pos += v4 ? 4 : 16;
    memcpy(data + pos, &addr.sin6_port, 2);
    pos += 2;
  }
  data[pos++] = n >> 8;
  data[pos++] = n;
  memmove(data + pos, data + 21, n);
  return pos + n;
}

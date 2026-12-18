#include "anytls.h"

#include <arpa/inet.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { WASTE, SYN, PSH, FIN, SETTINGS, ALERT, PADDING, SYNACK, PING, PONG, SERVER_SETTINGS };
enum { HEADER = 7 };

struct session {
  SSL *tls;
  unsigned id;
  int version;
  struct stream streams[MAX_STREAMS];
  unsigned char tx[HEADER + MAX_PAYLOAD + 21];
};

static bool read_exact(SSL *tls, unsigned char *p, int size) {
  while (size) {
    int n = SSL_read(tls, p, size);
    if (n <= 0) return false;
    size -= n;
    p += n;
  }
  return true;
}

static bool frame(struct session *c, int cmd, uint32_t id, const void *data, size_t size) {
  uint32_t sid = htonl(id);
  uint16_t length = htons(size);
  c->tx[0] = cmd;
  memcpy(c->tx + 1, &sid, sizeof sid);
  memcpy(c->tx + 5, &length, sizeof length);
  if (size && data != c->tx + HEADER) memmove(c->tx + HEADER, data, size);
  return SSL_write(c->tls, c->tx, HEADER + size) == (int)(HEADER + size);
}

static void close_stream(struct stream *s) {
  if (s->fd >= 0) close(s->fd);
  free(s->pending);
  *s = (struct stream){.fd = -1};
}

static bool settings(struct session *c, char *data) {
  c->version = 1;
  bool same = false;
  char *next;
  for (char *line = strtok_r(data, "\n", &next); line; line = strtok_r(NULL, "\n", &next)) {
    if (!strncmp(line, "v=", 2) && strtol(line + 2, NULL, 10) >= 2)
      c->version = 2;
    if (!strncmp(line, "padding-md5=", 12) && !strcmp(line + 12, config.md5))
      same = true;
  }
  if (!same && !frame(c, PADDING, 0, config.padding, config.padding_size)) return false;
  return c->version == 1 || frame(c, SERVER_SETTINGS, 0, "v=2", 3);
}

static bool dispatch(struct session *c, int cmd, uint32_t sid, unsigned char *data, int len) {
  switch (cmd) {
    case SETTINGS:
      return len && !c->version && settings(c, (char *)data);
    case PING:
      return frame(c, PONG, sid, NULL, 0);
    case ALERT:
      return false;
    case SYN:
      if (!c->version) {
        const char msg[] = "missing settings";
        frame(c, ALERT, 0, msg, sizeof msg - 1);
        return false;
      }
      break;
    case PSH:
    case FIN:
      break;
    default:
      return true;
  }
  if (!sid) return false;
  struct stream *s = NULL, *available = NULL;
  for (int i = 0; i < MAX_STREAMS; i++) {
    if (c->streams[i].id == sid) s = &c->streams[i];
    if (!c->streams[i].id) available = &c->streams[i];
  }
  if (cmd == SYN) {
    if (s) return false;
    if (!available) {
      if (c->version == 2) return frame(c, SYNACK, sid, "stream limit", 12);
      return frame(c, FIN, sid, NULL, 0);
    }
    available->id = sid;
    return true;
  }
  if (!s) return true; // A local EOF can race with the last client frame.
  if (cmd == FIN) {
    close_stream(s);
    return true;
  }
  bool opening = s->fd < 0;
  if (relay_send(s, data, len) < 0) {
    close_stream(s);
    if (opening && c->version == 2)
      return frame(c, SYNACK, sid, "connect failed", 14);
    return frame(c, FIN, sid, NULL, 0);
  }
  if (opening && s->fd >= 0) {
    fprintf(stderr, "session=%u stream=%u %s\n", c->id, sid, s->state == TCP ? "tcp" : "udp");
    if (c->version == 2) return frame(c, SYNACK, sid, NULL, 0);
  }
  return true;
}

static bool from_target(struct session *c, struct stream *s) {
  unsigned char *data = c->tx + HEADER;
  int n = relay_receive(s, data);
  if (n <= 0) {
    uint32_t id = s->id;
    close_stream(s);
    return frame(c, FIN, id, NULL, 0);
  }
  if (n > MAX_PAYLOAD) {
    if (!frame(c, PSH, s->id, data, MAX_PAYLOAD)) return false;
    data += MAX_PAYLOAD;
    n -= MAX_PAYLOAD;
  }
  return frame(c, PSH, s->id, data, n);
}

static int payload_size(const unsigned char *p) {
  return p[0] * 256 + p[1];
}

static void session_loop(struct session *c, unsigned char *rx) {
  struct pollfd fds[1 + MAX_STREAMS];
  fds[0] = (struct pollfd){.fd = SSL_get_fd(c->tls), .events = POLLIN};
  int have = 0, need = HEADER;
  for (;;) {
    for (int i = 0; i < MAX_STREAMS; i++)
      fds[i + 1] = (struct pollfd){.fd = c->streams[i].fd, .events = POLLIN};
    bool pending = SSL_pending(c->tls) > 0;
    int ready = poll(fds, 1 + MAX_STREAMS, pending ? 0 : 300000);
    if (ready < 0 || (!ready && !pending)) return;
    for (int i = 0; i < MAX_STREAMS; i++)
      if (fds[i + 1].revents && !from_target(c, &c->streams[i])) return;
    if (!pending && !fds[0].revents) continue;

    // A TLS record may stop inside a frame. Keep serving the other streams meanwhile.
    int n = SSL_read(c->tls, rx + have, need - have);
    if (n <= 0) return;
    have += n;
    if (have == HEADER) need += payload_size(rx + 5);
    if (have < need) continue;
    uint32_t id;
    memcpy(&id, rx + 1, sizeof id);
    rx[have] = 0;
    if (!dispatch(c, rx[0], ntohl(id), rx + HEADER, have - HEADER)) return;
    have = 0;
    need = HEADER;
  }
}

void run_session(SSL *tls, unsigned session) {
  unsigned char rx[HEADER + MAX_PAYLOAD + 1];
  if (!read_exact(tls, rx, 34)) return;
  if (CRYPTO_memcmp(rx, config.password, 32)) {
    fprintf(stderr, "session=%u auth failed\n", session);
    return;
  }
  if (!read_exact(tls, rx, payload_size(rx + 32))) return;
  struct session c = {.tls = tls, .id = session};
  for (int i = 0; i < MAX_STREAMS; i++) c.streams[i].fd = -1;
  session_loop(&c, rx);
  for (int i = 0; i < MAX_STREAMS; i++) close_stream(&c.streams[i]);
}

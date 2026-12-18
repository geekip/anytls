#include "anytls.h"

#include <errno.h>
#include <getopt.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/sha.h>

struct config config;

static sem_t slots;
struct client {
  int fd;
  unsigned id;
};

static bool load_padding(const char *file) {
  if (!file) {
    static const char scheme[] =
      "stop=8\n0=30-30\n1=100-400\n"
      "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
      "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
    memcpy(config.padding, scheme, sizeof scheme);
  } else {
    FILE *fp = fopen(file, "rb");
    if (!fp) {
      perror(file);
      return false;
    }
    size_t n = fread(config.padding, 1, sizeof config.padding, fp);
    bool ok = !ferror(fp) && n <= MAX_PAYLOAD && !memchr(config.padding, 0, n);
    fclose(fp);
    if (!ok) return false;
    config.padding[n] = 0;
    const char *line = (const char *)config.padding;
    while (strncmp(line, "stop=", 5)) {
      line = strchr(line, '\n');
      if (!line) return false;
      line++;
    }
    char *end;
    long stop = strtol(line + 5, &end, 10);
    if (end == line + 5 || stop < 0 || (*end && *end != '\n')) return false;
  }
  config.padding_size = strlen((const char *)config.padding);
  unsigned char digest[16];
  if (!EVP_Digest(config.padding, config.padding_size, digest, NULL, EVP_md5(), NULL))
    return false;
  for (int i = 0; i < 16; ++i)
    sprintf(config.md5 + i * 2, "%02x", digest[i]);
  return true;
}

static bool temporary_certificate(void) {
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
  X509 *cert = X509_new();
  bool ok = ctx && cert && EVP_PKEY_keygen_init(ctx) > 0 &&
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) > 0 &&
    EVP_PKEY_keygen(ctx, &key) > 0 && X509_set_version(cert, 2) &&
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) &&
    X509_gmtime_adj(X509_getm_notBefore(cert), 0) &&
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400L * 365) &&
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cert), "CN", MBSTRING_ASC,
                               (const unsigned char *)"anytls", -1, -1, 0) &&
    X509_set_issuer_name(cert, X509_get_subject_name(cert)) &&
    X509_set_pubkey(cert, key) && X509_sign(cert, key, EVP_sha256()) > 0 &&
    SSL_CTX_use_certificate(config.tls, cert) && SSL_CTX_use_PrivateKey(config.tls, key);
  X509_free(cert);
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static bool setup_tls(const char *cert, const char *key) {
  config.tls = SSL_CTX_new(TLS_server_method());
  if (!config.tls || !SSL_CTX_set_min_proto_version(config.tls, TLS1_2_VERSION))
    return false;
  SSL_CTX_set_options(config.tls, SSL_OP_NO_RENEGOTIATION);
  SSL_CTX_set_session_cache_mode(config.tls, SSL_SESS_CACHE_OFF);
  if (!cert) return temporary_certificate();
  return SSL_CTX_use_certificate_chain_file(config.tls, cert) &&
         SSL_CTX_use_PrivateKey_file(config.tls, key, SSL_FILETYPE_PEM) &&
         SSL_CTX_check_private_key(config.tls);
}

static int listen_tcp(const char *address) {
  char *host = NULL, *port = NULL;
  if (!BIO_parse_hostserv(address, &host, &port, BIO_PARSE_PRIO_HOST) || !port) {
    fprintf(stderr, "invalid address: %s\n", address);
    OPENSSL_free(host);
    OPENSSL_free(port);
    return -1;
  }
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM, .ai_flags = AI_PASSIVE | AI_NUMERICSERV};
  struct addrinfo *list;
  int rc = getaddrinfo(host, port, &hints, &list);
  OPENSSL_free(host);
  OPENSSL_free(port);
  if (rc) {
    fprintf(stderr, "%s: %s\n", address, gai_strerror(rc));
    return -1;
  }
  int fd = -1;
  for (struct addrinfo *ai = list; ai; ai = ai->ai_next) {
    fd = socket(ai->ai_family, SOCK_STREAM, 0);
    if (fd < 0) continue;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    if (!bind(fd, ai->ai_addr, ai->ai_addrlen) && !listen(fd, MAX_SESSIONS)) break;
    close(fd);
    fd = -1;
  }
  if (fd < 0) perror(address);
  freeaddrinfo(list);
  return fd;
}

static void *serve(void *arg) {
  struct client c = *(struct client *)arg;
  free(arg);
  struct timeval timeout = {.tv_sec = 10};
  setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  setsockopt(c.fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
  SSL *tls = SSL_new(config.tls);
  if (tls && SSL_set_fd(tls, c.fd) && SSL_accept(tls) == 1) {
    run_session(tls, c.id);
    SSL_shutdown(tls);
  } else {
    ERR_print_errors_fp(stderr);
  }
  SSL_free(tls);
  close(c.fd);
  sem_post(&slots);
  return NULL;
}

int main(int argc, char **argv) {
  const char *address = "0.0.0.0:8443", *password = getenv("ANYTLS_PASSWORD");
  const char *cert = NULL, *key = NULL, *padding = NULL;
  static const struct option opts[] = {
    {"padding-scheme", required_argument, NULL, 's'},
    {"cert", required_argument, NULL, 'c'},
    {"key", required_argument, NULL, 'k'},
    {"version", no_argument, NULL, 'v'},
    {"help", no_argument, NULL, 'h'},
    {0}
  };
  int opt;
  while ((opt = getopt_long_only(argc, argv, "l:p:c:k:s:hv", opts, NULL)) != -1) {
    switch (opt) {
      case 'l': address = optarg; break;
      case 'p': password = optarg; break;
      case 'c': cert = optarg; break;
      case 'k': key = optarg; break;
      case 's': padding = optarg; break;
      case 'v': printf("anytls-server v0.1 (%s)\n", OpenSSL_version(OPENSSL_VERSION)); return 0;
      default:
        fprintf(stderr, "Usage: %s [-l host:port] [-p password | ANYTLS_PASSWORD env] "
                "[-cert chain.pem -key key.pem] [-padding-scheme file]\n", argv[0]);
        return opt == 'h' ? 0 : 2;
    }
  }
  if (optind != argc || !password || !*password || !!cert != !!key) {
    fprintf(stderr, "require a password and either both or neither of -cert and -key\n");
    return 2;
  }
  if (!SHA256((const unsigned char *)password, strlen(password), config.password) ||
      !load_padding(padding) || !setup_tls(cert, key)) {
    fprintf(stderr, "cannot initialize TLS or padding scheme\n");
    ERR_print_errors_fp(stderr);
    return 1;
  }
  signal(SIGPIPE, SIG_IGN);
  int listener = listen_tcp(address);
  if (listener < 0) return 1;
  pthread_attr_t attr;
  if (sem_init(&slots, 0, MAX_SESSIONS) || pthread_attr_init(&attr) ||
      pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) ||
      pthread_attr_setstacksize(&attr, 384 * 1024)) {
    fprintf(stderr, "cannot initialize workers\n");
    return 1;
  }
  fprintf(stderr, "anytls-server v0.1 listening %s%s\n", address, cert ? "" : " (temporary self-signed certificate)");
  unsigned id = 0;
  for (;;) {
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) {
      if (errno == EINTR || errno == ECONNABORTED) continue;
      perror("accept");
      return 1;
    }
    if (sem_trywait(&slots)) {
      fprintf(stderr, "session limit reached\n");
      close(fd);
      continue;
    }
    struct client *c = malloc(sizeof *c);
    pthread_t thread;
    if (c) *c = (struct client){fd, ++id};
    int rc = c ? pthread_create(&thread, &attr, serve, c) : ENOMEM;
    if (rc) {
      fprintf(stderr, "worker: %s\n", strerror(rc));
      free(c);
      close(fd);
      sem_post(&slots);
    }
  }
}

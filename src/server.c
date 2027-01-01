/* Server side: the control port receives client handshakes and return traffic,
 * the data port talks to the internet. */
#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common.h"
#include "dedup.h"
#include "dupsend.h"
#include "ini.h"
#include "proto.h"

#define EP_NAME "server"

struct server {
    int epfd;
    int ctl_fd;
    int data_fd;

    unsigned char key[FWD_KEY_LEN];

    struct sockaddr_storage client; /* client control address (IPv4 or IPv6) */
    socklen_t client_slen;
    int have_client;
    uint64_t client_seen_ms; /* monotonic time of the latest valid handshake */
    uint64_t client_last_ts; /* last accepted handshake timestamp, for replay protection */
    uint64_t client_idle_ms;

    struct ufw_ratelog rl_data_noclient;
    struct ufw_ratelog rl_bad_hello;
    struct ufw_ratelog rl_bad_data;

    /* Redundant downstream sending (data port -> client) and duplicate
     * suppression for the upstream traffic the client sends back. */
    struct dupsend dup;
    struct dedup dedup;
    uint32_t seq_next; /* sequence number of the next downstream datagram */
    int seq_enabled;   /* send FWD_TYPE_DATA_SEQ (with a sequence number) */
    uint64_t next_stats_ms;

    uint8_t ack[FWD_ACK_LEN];

    uint8_t *rx;
    uint8_t *tx;
    uint8_t *wire; /* scratch buffer for the masked transport copy */
};

/* Binds a UDP socket. The control port may be IPv4 or IPv6 (an IPv6 bind also
 * accepts IPv4 peers, so a single socket can serve both); the data port is IPv4
 * only, because the internet-facing protocol carries 48-bit IPv4+port headers. */
static int udp_bind(const char *bind_addr, unsigned long port, int allow_v6, const char *what)
{
    struct sockaddr_storage ss;
    socklen_t slen;
    char err[256];
    char abuf[64];
    int fd;

    if (ufw_parse_addr(bind_addr ? bind_addr : "0.0.0.0", allow_v6, &ss, &slen, err, sizeof(err)) !=
        0) {
        log_error("[" EP_NAME "] %s bind address is invalid: %s", what, err);
        return -1;
    }
    ufw_sockaddr_set_port(&ss, (uint16_t)port);

    fd = socket(ss.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        log_error("[" EP_NAME "] socket: %s", strerror(errno));
        return -1;
    }

    if (ss.ss_family == AF_INET6) {
        /* Serve IPv4 peers through v4-mapped addresses too: the client may still
         * reach us over IPv4. */
        int off = 0;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
    }

    ufw_udp_set_buffers(fd, what);

    if (bind(fd, (struct sockaddr *)&ss, slen) < 0) {
        log_error("[" EP_NAME "] bind %s %s failed: %s", what,
                  ufw_sockaddr_str((struct sockaddr *)&ss, abuf, sizeof(abuf)), strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int ep_add(int epfd, int fd, const char *name)
{
    struct epoll_event ev;

    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        log_error("[" EP_NAME "] epoll_ctl(%s): %s", name, strerror(errno));
        return -1;
    }
    return 0;
}

static void tx_to_client(void *ctx, const uint8_t *buf, size_t len)
{
    struct server *s = ctx;

    if (!s->have_client)
        return;
    memcpy(s->wire, buf, len);
    fwd_wire_mask(s->wire, len);
    if (sendto(s->ctl_fd, s->wire, len, 0, (struct sockaddr *)&s->client, s->client_slen) < 0)
        ufw_ratelog_emit(&s->rl_bad_data, "WARN", "[" EP_NAME "] failed to send to client: %s",
                         strerror(errno));
}

static void send_to_client(struct server *s, const uint8_t *buf, size_t len)
{
    dupsend_send(&s->dup, buf, len, ufw_mono_ms());
}

/* Data port: internet client -> client control port. */
static void on_data_readable(struct server *s)
{
    uint8_t hdr[FWD_HDR_LEN];

    for (;;) {
        struct sockaddr_in src;
        socklen_t slen = sizeof(src);
        struct fwd_addr from;
        ssize_t n;

        n = recvfrom(s->data_fd, s->rx, UFW_MAX_PKT, 0, (struct sockaddr *)&src, &slen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            if (errno == EINTR)
                continue;
            log_error("[" EP_NAME "] data port recvfrom: %s", strerror(errno));
            return;
        }

        if (!s->have_client) {
            ufw_ratelog_emit(&s->rl_data_noclient, "WARN",
                             "[" EP_NAME "] no client handshake yet, dropping data packet");
            continue;
        }

        fwd_addr_from_sockaddr(&from, &src);
        fwd_hdr_pack(hdr, &from);
        if (s->seq_enabled) {
            s->tx[0] = FWD_TYPE_DATA_SEQ;
            fwd_seq_pack(s->tx + 1, s->seq_next++);
            memcpy(s->tx + 1 + FWD_SEQ_LEN, hdr, FWD_HDR_LEN);
            if (n > 0)
                memcpy(s->tx + FWD_DATA_SEQ_HDR_LEN, s->rx, (size_t)n);
            send_to_client(s, s->tx, FWD_DATA_SEQ_HDR_LEN + (size_t)n);
        } else {
            s->tx[0] = FWD_TYPE_DATA;
            memcpy(s->tx + 1, hdr, FWD_HDR_LEN);
            if (n > 0)
                memcpy(s->tx + 1 + FWD_HDR_LEN, s->rx, (size_t)n);
            send_to_client(s, s->tx, 1 + FWD_HDR_LEN + (size_t)n);
        }
    }
}

/* Control port: handshakes (0x00) and client return traffic (0x01). */
static void on_ctl_readable(struct server *s)
{
    for (;;) {
        struct sockaddr_storage src;
        socklen_t slen = sizeof(src);
        ssize_t n;

        n = recvfrom(s->ctl_fd, s->rx, UFW_MAX_PKT, 0, (struct sockaddr *)&src, &slen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            if (errno == EINTR)
                continue;
            log_error("[" EP_NAME "] control port recvfrom: %s", strerror(errno));
            return;
        }
        if (n < 1)
            continue;
        fwd_wire_mask(s->rx, (size_t)n);

        if (s->rx[0] == FWD_TYPE_HELLO) {
            uint64_t ts = 0;
            int rc = fwd_hello_verify(s->key, s->rx, (size_t)n, ufw_realtime_s(), &ts);

            if (rc == -2) {
                ufw_ratelog_emit(&s->rl_bad_hello, "WARN",
                                 "[" EP_NAME "] handshake timestamp is off by more than "
                                 "±%d seconds, ignoring",
                                 FWD_TS_MAX_SKEW);
                continue;
            }
            if (rc != 0) {
                ufw_ratelog_emit(&s->rl_bad_hello, "WARN",
                                 "[" EP_NAME "] handshake MAC verification failed, ignoring "
                                 "(psk mismatch?)");
                continue;
            }
            /* Replay protection: whenever the source differs from the learned
             * client, the timestamp must strictly increase. */
            if (!(s->have_client &&
                  ufw_sockaddr_eq((struct sockaddr *)&src, (struct sockaddr *)&s->client)) &&
                ts <= s->client_last_ts) {
                ufw_ratelog_emit(&s->rl_bad_hello, "WARN",
                                 "[" EP_NAME "] duplicate handshake timestamp (replay?), ignoring");
                continue;
            }

            if (!s->have_client ||
                !ufw_sockaddr_eq((struct sockaddr *)&src, (struct sockaddr *)&s->client)) {
                char buf[64];
                log_info("[" EP_NAME "] client control address updated to %s, "
                         "handshake ACK sent", ufw_sockaddr_str((struct sockaddr *)&src, buf,
                                                                sizeof(buf)));
            }
            memcpy(&s->client, &src, (size_t)slen);
            s->client_slen = slen;
            s->have_client = 1;
            s->client_seen_ms = ufw_mono_ms();
            if (ts > s->client_last_ts)
                s->client_last_ts = ts;
            /* Reply with an ACK: echo the client timestamp and add our own. */
            fwd_ack_build(s->key, ts, ufw_realtime_s(), s->ack);
            memcpy(s->wire, s->ack, sizeof(s->ack));
            fwd_wire_mask(s->wire, sizeof(s->ack));
            if (sendto(s->ctl_fd, s->wire, sizeof(s->ack), 0, (struct sockaddr *)&src, slen) < 0)
                ufw_ratelog_emit(&s->rl_bad_hello, "WARN",
                                 "[" EP_NAME "] failed to send handshake ACK: %s", strerror(errno));
            continue;
        }

        if (s->rx[0] == FWD_TYPE_DATA || s->rx[0] == FWD_TYPE_DATA_SEQ) {
            int with_seq = s->rx[0] == FWD_TYPE_DATA_SEQ;
            size_t hdr_off = 1 + (with_seq ? FWD_SEQ_LEN : 0);
            struct fwd_addr to;
            ssize_t payload_len;

            if (!s->have_client ||
                !ufw_sockaddr_eq((struct sockaddr *)&src, (struct sockaddr *)&s->client)) {
                ufw_ratelog_emit(&s->rl_bad_data, "WARN",
                                 "[" EP_NAME "] dropping forwarded data from an "
                                 "unauthenticated address");
                continue;
            }
            if ((size_t)n < hdr_off + FWD_HDR_LEN) {
                ufw_ratelog_emit(&s->rl_bad_data, "WARN",
                                 "[" EP_NAME "] dropping short forwarded data packet");
                continue;
            }
            /* The client sends every datagram twice; the second copy carries the
             * same sequence number and is dropped here. */
            if (with_seq &&
                !dedup_admit(&s->dedup, fwd_seq_unpack(s->rx + 1), ufw_mono_ms()))
                continue;
            payload_len = n - (ssize_t)hdr_off - FWD_HDR_LEN;
            fwd_hdr_unpack(s->rx + hdr_off, &to);
            {
                struct sockaddr_in dst;

                memset(&dst, 0, sizeof(dst));
                dst.sin_family = AF_INET;
                dst.sin_addr.s_addr = htonl(to.ip);
                dst.sin_port = htons(to.port);
                if (sendto(s->data_fd, s->rx + hdr_off + FWD_HDR_LEN, (size_t)payload_len, 0,
                           (struct sockaddr *)&dst, sizeof(dst)) < 0)
                    ufw_ratelog_emit(&s->rl_bad_data, "WARN",
                                     "[" EP_NAME "] data port reply failed: %s", strerror(errno));
            }
            continue;
        }

        ufw_ratelog_emit(&s->rl_bad_data, "WARN",
                         "[" EP_NAME "] unknown message type %u on control port", s->rx[0]);
    }
}

static void sweep_client(struct server *s)
{
    if (!s->have_client)
        return;
    if (ufw_mono_ms() - s->client_seen_ms > s->client_idle_ms) {
        s->have_client = 0;
        log_info("[" EP_NAME "] client has not sent a handshake for more than %llu seconds, "
                 "clearing its control address",
                 (unsigned long long)(s->client_idle_ms / 1000));
    }
}

int server_main(const char *cfg_path)
{
    struct server s;
    struct epoll_event evs[8];
    char err[512];
    ini_t *ini;
    const char *bind_addr;
    const char *ctl_bind_addr;
    const char *psk;
    unsigned long control_port, data_port, idle_sec;
    unsigned dup_copies = 1;
    uint64_t dup_delay_ms = 0;
    int rc = 1;

    memset(&s, 0, sizeof(s));
    s.ctl_fd = s.data_fd = -1;
    s.epfd = -1;

    ini = ini_load(cfg_path, err, sizeof(err));
    if (!ini) {
        log_error("[" EP_NAME "] %s", err);
        return 1;
    }

    if (ini_get_uint(ini, "server", "control_port", 0, 1, 65535, &control_port) != 0 ||
        control_port == 0) {
        log_error("[" EP_NAME "] server.control_port is missing or not within 1-65535");
        goto out;
    }
    if (ini_get_uint(ini, "server", "data_port", 0, 1, 65535, &data_port) != 0 ||
        data_port == 0) {
        log_error("[" EP_NAME "] server.data_port is missing or not within 1-65535");
        goto out;
    }
    if (ini_get_uint(ini, "server", "client_idle_timeout", 180, 10, 86400, &idle_sec) != 0) {
        log_error("[" EP_NAME "] client_idle_timeout is invalid");
        goto out;
    }
    if (ufw_get_dup_config(ini, "server", &dup_copies, &dup_delay_ms, err, sizeof(err)) != 0) {
        log_error("[" EP_NAME "] %s", err);
        goto out;
    }
    bind_addr = ini_get(ini, "server", "bind");
    /* The control port is the server <-> client link, so it may listen on IPv6; the
     * data port stays IPv4 because it faces the internet. */
    ctl_bind_addr = ini_get(ini, "server", "control_bind");
    if (!ctl_bind_addr)
        ctl_bind_addr = bind_addr;
    psk = ini_get(ini, "key", "psk");
    if (!psk)
        psk = ini_get(ini, "server", "psk");

    if (fwd_key_from_psk(psk, s.key, err, sizeof(err)) != 0) {
        log_error("[" EP_NAME "] %s", err);
        goto out;
    }
    s.client_idle_ms = (uint64_t)idle_sec * 1000;

    s.ctl_fd = udp_bind(ctl_bind_addr, control_port, 1, "control");
    if (s.ctl_fd < 0)
        goto out;
    s.data_fd = udp_bind(bind_addr, data_port, 0, "data");
    if (s.data_fd < 0)
        goto out;

    s.epfd = epoll_create1(EPOLL_CLOEXEC);
    if (s.epfd < 0) {
        log_error("[" EP_NAME "] epoll_create1: %s", strerror(errno));
        goto out;
    }
    if (ep_add(s.epfd, s.ctl_fd, "ctl") != 0 || ep_add(s.epfd, s.data_fd, "data") != 0)
        goto out;

    s.rx = malloc(UFW_MAX_PKT);
    s.tx = malloc(UFW_MAX_PKT + FWD_DATA_SEQ_HDR_LEN);
    s.wire = malloc(UFW_MAX_PKT + FWD_DATA_SEQ_HDR_LEN);
    if (!s.rx || !s.tx || !s.wire) {
        log_error("[" EP_NAME "] out of memory");
        goto out;
    }
    ufw_ratelog_reset(&s.rl_data_noclient);
    ufw_ratelog_reset(&s.rl_bad_hello);
    ufw_ratelog_reset(&s.rl_bad_data);
    dedup_reset(&s.dedup);
    dupsend_init(&s.dup, tx_to_client, &s, dup_copies, dup_delay_ms, "[" EP_NAME "]");
    /* Sequence numbers (and therefore duplicate suppression) only make sense when
     * datagrams are actually duplicated; with duplicate_copies = 1 the old
     * FWD_TYPE_DATA format is used, which older peers still understand. */
    s.seq_enabled = dup_copies >= 2;

    log_info("[" EP_NAME "] listening on %s control port %lu (ipv6-capable) / %s data port %lu "
             "(ipv4 only)",
             ctl_bind_addr ? ctl_bind_addr : "*", control_port, bind_addr ? bind_addr : "*",
             data_port);
    log_info("[" EP_NAME "] sending every datagram %u time(s), %llu ms apart, and dropping "
             "duplicates on receive",
             dup_copies, (unsigned long long)dup_delay_ms);

    for (;;) {
        uint64_t now;
        uint64_t due;
        int timeout_ms = 1000;
        int n;

        /* Release the delayed copies that are due and wake up in time for the
         * next one. */
        due = dupsend_flush(&s.dup, ufw_mono_ms());
        if (due != UFW_DUPSEND_NONE) {
            int64_t until = (int64_t)(due - ufw_mono_ms());
            if (until < 0)
                until = 0;
            if (until < timeout_ms)
                timeout_ms = (int)until;
        }
        now = ufw_mono_ms();
        if (now >= s.next_stats_ms) {
            s.next_stats_ms = now + 60000;
            if (s.dedup.dup)
                log_info("[" EP_NAME "] duplicate suppression: %llu copies dropped, "
                         "%llu datagrams forwarded",
                         (unsigned long long)s.dedup.dup,
                         (unsigned long long)s.dedup.seen);
        }

        n = epoll_wait(s.epfd, evs, (int)(sizeof(evs) / sizeof(evs[0])), timeout_ms);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            log_error("[" EP_NAME "] epoll_wait: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < n; i++) {
            if (evs[i].data.fd == s.ctl_fd)
                on_ctl_readable(&s);
            else if (evs[i].data.fd == s.data_fd)
                on_data_readable(&s);
        }
        sweep_client(&s);
    }
    rc = 0;

out:
    dupsend_free(&s.dup);
    free(s.rx);
    free(s.tx);
    free(s.wire);
    if (s.epfd >= 0)
        close(s.epfd);
    if (s.ctl_fd >= 0)
        close(s.ctl_fd);
    if (s.data_fd >= 0)
        close(s.data_fd);
    ini_free(ini);
    return rc;
}

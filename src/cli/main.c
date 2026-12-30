#include "cli/control.h"
#include "crypto/crypto_2022.h"

#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void print_usage(const char *prog) {
    printf(
        "ss2022 v%s - Native macOS Shadowsocks 2022 (SIP022 + SIP023) Client in C\n\n"
        "Usage:\n"
        "  %s run    [-c config.json] [options]       Run proxy in foreground (Ctrl+C auto-restores macOS proxy)\n"
        "  %s start  [-c config.json] [options]       Start background daemon\n"
        "  %s stop   [--state-dir dir]                Stop daemon and restore macOS proxy/DNS/routes\n"
        "  %s status [--state-dir dir]                Show live daemon, proxy, TUN, and traffic status\n"
        "  %s proxy  <on|off|pac>                     Live-enable or restore macOS System Proxy + launchctl env\n"
        "  %s tun    <on|off>                         Live-toggle macOS utun transparent proxy (requires sudo)\n"
        "  %s mode   <global|rule|pac|direct>         Live-switch routing/split-tunnel mode\n"
        "  %s node   <list|use> [index|name]          List or hot-switch active remote Shadowsocks 2022 server\n"
        "  %s import <ss://...> [-c config.json]      Import SIP002/SIP022 ss:// URI into config.json\n"
        "  %s keygen [method]                         Generate random Base64 PSK for Shadowsocks 2022\n"
        "  %s test   [url] [-c config.json]           Test SOCKS5 & HTTP CONNECT (Google/Gemini/Antigravity/YouTube/X)\n"
        "  %s connect test [index|name] [--all]       Test direct TCP & SS-2022 handshake/UDP to remote server(s)\n"
        "  %s launch <Antigravity|Gemini|App> [-r]    Launch (or --restart) macOS App with grpc/http/socks proxy env\n"
        "  %s service <install|uninstall> [-c cfg]    Install/remove macOS launchd login auto-start agent\n\n"
        "Options for run / start / launch / connect test:\n"
        "  -c, --config <path>        Path to JSON config (default: ./config.json or ~/.ss2022/config.json)\n"
        "  -s, --server <host>        Remote SS-2022 server IPv4, IPv6, or domain\n"
        "  -p, --server-port <port>   Remote SS-2022 server port\n"
        "  -m, --method <cipher>      2022-blake3-aes-128-gcm | 2022-blake3-aes-256-gcm | 2022-blake3-chacha20-poly1305\n"
        "  -k, --password <b64_psk>   Base64 PSK (or colon-separated iPSK:uPSK for SIP023 multi-user)\n"
        "  -u, --uri <ss://...>       Use ss:// URI directly without config file\n"
        "  -l, --mixed-port <port>    Local Mixed (SOCKS5+HTTP+HTTPS+PAC) port (default: 7890)\n"
        "  -S, --socks-port <port>    Dedicated SOCKS5 (TCP+UDP ASSOCIATE) port (default: 1080, 0=off)\n"
        "  -r, --restart              (launch) Quit running target .app processes first so proxy --env takes effect\n"
        "      --new                  (launch) Open a new instance of the target .app\n"
        "      --all                  (connect test) Test all configured server nodes in config.json\n"
        "      --system-proxy         Automatically enable macOS System Proxy (HTTP/HTTPS/SOCKS5 + launchctl)\n"
        "      --pac                  Enable macOS System Proxy in PAC mode\n"
        "      --tun                  Enable macOS utun transparent TUN + Fake-IP DNS (run with sudo)\n"
        "      --mode <mode>          Initial routing mode: global | rule | pac | direct\n"
        "      --allow-lan            Bind local ports on 0.0.0.0 / :: instead of 127.0.0.1 / ::1\n"
        "      --state-dir <dir>      State/socket/log directory (default: ~/.ss2022)\n"
        "  -v, --verbose              Enable debug logging\n"
        "  -V, --version              Show version information\n"
        "  -h, --help                 Show this help message\n",
        SS2022_VERSION,
        prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog, prog);
}

static void on_daemon_signal(ss_loop_t *loop, int signo, void *arg) {
    (void)arg;
    LOG_INFO("Received signal %d, shutting down cleanly and restoring macOS network state...", signo);
    ss_loop_stop(loop);
}

static bool resolve_default_config_path(const ss_config_t *cfg, char *out, size_t cap) {
    struct stat st;
    if (stat("./config.json", &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(out, cap, "./config.json");
        return true;
    }
    char candidate[600];
    snprintf(candidate, sizeof(candidate), "%s/config.json", cfg->state_dir);
    if (stat(candidate, &st) == 0 && S_ISREG(st.st_mode)) {
        snprintf(out, cap, "%s", candidate);
        return true;
    }
    return false;
}

static int run_daemon_instance(ss_config_t *cfg, bool daemonize, bool verbose) {
    if (ss_crypto_global_init() != 0) {
        fprintf(stderr, "Fatal: libsodium initialization failed\n");
        return 1;
    }
    if (ss_config_ensure_state_dir(cfg) != 0) {
        fprintf(stderr, "Fatal: failed to create state dir '%s'\n", cfg->state_dir);
        return 1;
    }

    if (cfg->enable_tun && geteuid() != 0) {
        fprintf(stderr, "Error: --tun requires root privileges on macOS. Re-run with:\n  sudo ss2022 %s ...\n",
                daemonize ? "start" : "run");
        return 1;
    }

    char log_path[600] = {0};
    if (daemonize) {
        snprintf(log_path, sizeof(log_path), "%s/ss2022.log", cfg->state_dir);
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid > 0) {
            /* Parent: wait up to 2.5s for child daemon control socket to answer STATUS */
            for (int attempt = 0; attempt < 25; attempt++) {
                usleep(100000);
                char status_buf[1536];
                if (ss_control_client_request(cfg->state_dir, "STATUS\n", status_buf, sizeof(status_buf)) == 0 &&
                    status_buf[0] != '\0') {
                    printf("%s", status_buf);
                    return 0;
                }
            }
            fprintf(stderr, "Error: daemon failed to start; check %s/ss2022.log\n", cfg->state_dir);
            return 1;
        }
        setsid();
        int null_fd = open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            dup2(null_fd, STDIN_FILENO);
            dup2(null_fd, STDOUT_FILENO);
            dup2(null_fd, STDERR_FILENO);
            if (null_fd > 2) close(null_fd);
        }
    }

    ss_log_init(verbose ? SS_LOG_DEBUG : SS_LOG_INFO, daemonize ? log_path : NULL);

    ss_daemon_t d;
    memset(&d, 0, sizeof(d));
    d.ctrl_fd = -1;
    d.started_epoch_sec = ss_epoch_sec();

    ss_router_t router;
    ss_router_init(&router, cfg);

    d.app.loop = ss_loop_create();
    d.app.cfg = cfg;
    d.app.router = &router;
    if (!d.app.loop) {
        LOG_ERROR("Failed to create kqueue event loop");
        return 1;
    }

    ss_loop_on_signal(d.app.loop, SIGINT, on_daemon_signal, &d);
    ss_loop_on_signal(d.app.loop, SIGTERM, on_daemon_signal, &d);

    char err[256] = {0};
    if (ss_daemon_control_start(&d, err, sizeof(err)) != 0) {
        LOG_ERROR("%s", err);
        ss_loop_destroy(d.app.loop);
        return 1;
    }

    d.fakedns = ss_fakedns_create(&router);
    d.inbound = ss_inbound_start(&d.app, err, sizeof(err));
    if (!d.inbound) {
        LOG_ERROR("%s", err);
        ss_daemon_control_stop(&d);
        ss_fakedns_destroy(d.fakedns);
        ss_loop_destroy(d.app.loop);
        return 1;
    }

    if (cfg->enable_tun) {
        d.utun = ss_utun_start(&d.app, d.fakedns, err, sizeof(err));
        if (!d.utun) {
            LOG_ERROR("Failed to start TUN: %s", err);
            ss_inbound_stop(d.inbound);
            ss_daemon_control_stop(&d);
            ss_fakedns_destroy(d.fakedns);
            ss_loop_destroy(d.app.loop);
            return 1;
        }
    }

    if (cfg->system_proxy) {
        bool pac = cfg->system_proxy_pac || (cfg->mode == SS_MODE_PAC);
        if (ss_sysproxy_enable(cfg, pac) == 0) {
            d.sysproxy_active = true;
            d.sysproxy_is_pac = pac;
        } else {
            LOG_WARN("Failed to enable macOS system proxy automatically; local ports remain ready");
        }
    }

    const ss_node_t *active = ss_config_active_node(cfg);
    LOG_INFO("ss2022 ready -> remote [%s] %s:%u (%s), mode=%s, sysproxy=%s, tun=%s",
             active->name, active->server, active->server_port, active->method,
             ss_mode_to_name(cfg->mode),
             d.sysproxy_active ? (d.sysproxy_is_pac ? "pac" : "on") : "off",
             d.utun ? ss_utun_ifname(d.utun) : "off");

    ss_loop_run(d.app.loop);

    /* Orderly teardown: restore macOS routes/DNS/system-proxy first so OS never points at closed ports */
    if (d.utun) {
        ss_utun_stop(d.utun);
        d.utun = NULL;
    }
    if (d.sysproxy_active) {
        ss_sysproxy_restore(cfg, true, true);
        d.sysproxy_active = false;
    }
    ss_inbound_stop(d.inbound);
    ss_daemon_control_stop(&d);
    ss_fakedns_destroy(d.fakedns);
    ss_loop_destroy(d.app.loop);
    ss_crypto_thread_cleanup();
    sodium_memzero(cfg->nodes, sizeof(cfg->nodes));
    LOG_INFO("ss2022 stopped cleanly.");
    ss_log_close();
    return 0;
}

static int cmd_keygen(const char *method_opt) {
    if (ss_crypto_global_init() != 0) return 1;
    const char *method = (method_opt && method_opt[0]) ? method_opt : "2022-blake3-aes-256-gcm";
    size_t key_len = 0, salt_len = 0;
    if (ss_cipher_from_name(method, &key_len, &salt_len) == SS_CIPHER_NONE) {
        fprintf(stderr, "Unsupported cipher '%s'. Choose one of:\n"
                        "  2022-blake3-aes-128-gcm\n"
                        "  2022-blake3-aes-256-gcm\n"
                        "  2022-blake3-chacha20-poly1305\n", method);
        return 1;
    }
    uint8_t raw[32];
    char b64[64];
    ss_crypto_random_bytes(raw, key_len);
    ss_base64_encode(raw, key_len, b64, sizeof(b64));
    printf("%s\n", b64);
    sodium_memzero(raw, sizeof(raw));
    sodium_memzero(b64, sizeof(b64));
    return 0;
}

static int probe_one_curl(const char *label, const char *proxy_arg, const char *url) {
    printf("  %-42s -> ", label);
    fflush(stdout);

    uint64_t t0 = ss_now_ms();
    int pipefd[2];
    if (pipe(pipefd) < 0) return -1;

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, pipefd[1], STDOUT_FILENO);
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) {
        posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
    }

    char *argv[] = {"/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                    "--max-time", "10", "-x", (char *)proxy_arg, (char *)url, NULL};
    pid_t pid = 0;
    int rc = posix_spawn(&pid, "/usr/bin/curl", &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pipefd[1]);
    if (devnull >= 0) close(devnull);

    if (rc != 0) {
        close(pipefd[0]);
        printf("FAIL (spawn curl)\n");
        return -1;
    }
    char code[32] = {0};
    ssize_t n = read(pipefd[0], code, sizeof(code) - 1);
    if (n > 0) code[n] = '\0';
    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    uint64_t dt = ss_now_ms() - t0;

    int http_code = atoi(code);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && http_code >= 200 && http_code < 500) {
        printf("OK (HTTP %d, %llums)\n", http_code, (unsigned long long)dt);
        return 0;
    }
    printf("FAIL (curl exit=%d, HTTP=%s, %llums)\n",
           WIFEXITED(status) ? WEXITSTATUS(status) : -1, code[0] ? code : "000", (unsigned long long)dt);
    return -1;
}

static int cmd_test(const ss_config_t *cfg, const char *custom_url) {
    char socks_url[64], http_url[64];
    uint16_t sp = (cfg->socks_port > 0) ? cfg->socks_port : cfg->mixed_port;
    snprintf(socks_url, sizeof(socks_url), "socks5h://127.0.0.1:%u", sp);
    snprintf(http_url, sizeof(http_url), "http://127.0.0.1:%u", cfg->mixed_port);

    printf("Testing Shadowsocks 2022 proxy connectivity (HTTP/HTTPS=127.0.0.1:%u, SOCKS5=127.0.0.1:%u)...\n",
           cfg->mixed_port, sp);

    int fails = 0;
    if (custom_url && custom_url[0]) {
        if (probe_one_curl("SOCKS5h custom target", socks_url, custom_url) != 0) fails++;
        if (probe_one_curl("HTTP CONNECT custom target", http_url, custom_url) != 0) fails++;
    } else {
        if (probe_one_curl("SOCKS5h -> www.google.com/generate_204", socks_url, "https://www.google.com/generate_204") != 0) fails++;
        if (probe_one_curl("HTTPS   -> gemini.google.com", http_url, "https://gemini.google.com") != 0) fails++;
        if (probe_one_curl("HTTPS   -> antigravity.google", http_url, "https://antigravity.google") != 0) fails++;
        if (probe_one_curl("HTTPS   -> www.youtube.com", http_url, "https://www.youtube.com") != 0) fails++;
        if (probe_one_curl("HTTPS   -> x.com", http_url, "https://x.com") != 0) fails++;
    }
    return (fails == 0) ? 0 : 1;
}

static size_t connect_test_resolve_node(const ss_node_t *node,
                                        struct sockaddr_storage *addrs,
                                        socklen_t *lens,
                                        size_t max_addrs,
                                        int *out_gai_err) {
    if (out_gai_err) *out_gai_err = 0;
    if (max_addrs == 0) return 0;

    ss_addr_t lit;
    if (ss_addr_set_host_port(&lit, node->server, node->server_port) == 0 &&
        (lit.atyp == SS_ATYP_IPV4 || lit.atyp == SS_ATYP_IPV6)) {
        if (ss_addr_to_sockaddr(&lit, &addrs[0], &lens[0]) == 0) {
            return 1;
        }
    }

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", node->server_port);
    int rc = getaddrinfo(node->server, port_str, &hints, &res);
    if (rc != 0) {
        if (out_gai_err) *out_gai_err = rc;
        return 0;
    }

    size_t n = 0;
    for (struct addrinfo *ai = res; ai && n < max_addrs; ai = ai->ai_next) {
        if ((ai->ai_family == AF_INET || ai->ai_family == AF_INET6) &&
            ai->ai_addrlen <= sizeof(addrs[n])) {
            memcpy(&addrs[n], ai->ai_addr, ai->ai_addrlen);
            lens[n] = ai->ai_addrlen;
            n++;
        }
    }
    freeaddrinfo(res);
    return n;
}

static void connect_test_format_sa(const struct sockaddr *sa, char *buf, size_t cap) {
    ss_addr_t a;
    if (ss_addr_from_sockaddr(&a, sa) == 0) {
        ss_addr_format(&a, buf, cap);
    } else {
        snprintf(buf, cap, "<unknown>");
    }
}

static int connect_test_tcp_connect(const struct sockaddr_storage *addrs,
                                    const socklen_t *lens,
                                    size_t count,
                                    unsigned int phys_ifindex,
                                    int timeout_ms,
                                    size_t *out_idx,
                                    int *out_errno) {
    int last_err = ETIMEDOUT;
    for (size_t i = 0; i < count; i++) {
        int fd = socket(addrs[i].ss_family, SOCK_STREAM, 0);
        if (fd < 0) {
            last_err = errno;
            continue;
        }
        ss_set_cloexec(fd);
        ss_set_nonblocking(fd);
        ss_set_nosigpipe(fd);
        ss_set_tcp_nodelay(fd);
        ss_bind_socket_to_phys_if(fd, (const struct sockaddr *)&addrs[i], phys_ifindex);

        int rc = connect(fd, (const struct sockaddr *)&addrs[i], lens[i]);
        if (rc == 0) {
            if (out_idx) *out_idx = i;
            return fd;
        }
        if (errno != EINPROGRESS) {
            last_err = errno;
            close(fd);
            continue;
        }

        uint64_t deadline = ss_now_ms() + (uint64_t)timeout_ms;
        for (;;) {
            uint64_t now = ss_now_ms();
            if (now >= deadline) {
                last_err = ETIMEDOUT;
                close(fd);
                fd = -1;
                break;
            }
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int pr = poll(&pfd, 1, (int)(deadline - now));
            if (pr < 0) {
                if (errno == EINTR) continue;
                last_err = errno;
                close(fd);
                fd = -1;
                break;
            }
            if (pr == 0) {
                last_err = ETIMEDOUT;
                close(fd);
                fd = -1;
                break;
            }
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0) {
                last_err = errno;
                close(fd);
                fd = -1;
                break;
            }
            if (soerr != 0) {
                last_err = soerr;
                close(fd);
                fd = -1;
                break;
            }
            if (out_idx) *out_idx = i;
            return fd;
        }
    }
    if (out_errno) *out_errno = last_err;
    return -1;
}

static int connect_test_send_all(int fd, const uint8_t *data, size_t len, int timeout_ms) {
    size_t sent = 0;
    uint64_t deadline = ss_now_ms() + (uint64_t)timeout_ms;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, 0);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            uint64_t now = ss_now_ms();
            if (now >= deadline) return -1;
            struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
            int pr = poll(&pfd, 1, (int)(deadline - now));
            if (pr <= 0) return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

static void connect_test_extract_first_line(const uint8_t *data, size_t len, char *out, size_t out_cap) {
    size_t k = 0;
    for (size_t i = 0; i < len && k + 1 < out_cap; i++) {
        uint8_t c = data[i];
        if (c == '\r' || c == '\n') break;
        if (c >= 0x20 && c < 0x7f) out[k++] = (char)c;
    }
    out[k] = '\0';
    if (k == 0) snprintf(out, out_cap, "%zuB decrypted", len);
}

static int connect_test_ss2022_tcp(int fd,
                                   const ss_node_t *node,
                                   int timeout_ms,
                                   char *detail,
                                   size_t detail_cap) {
    ss2022_tcp_stream_t st;
    if (ss2022_tcp_stream_init(&st, node) != 0) {
        snprintf(detail, detail_cap, "stream init failed");
        return -1;
    }

    ss_addr_t target;
    ss_addr_set_host_port(&target, "www.google.com", 80);
    const char *req = "HEAD /generate_204 HTTP/1.1\r\n"
                      "Host: www.google.com\r\n"
                      "User-Agent: ss2022-connect-test\r\n"
                      "Connection: close\r\n\r\n";
    size_t req_len = strlen(req);

    ss_buf_t wire_tx, wire_rx, plain_rx;
    ss_buf_init(&wire_tx, 1024);
    ss_buf_init(&wire_rx, 4096);
    ss_buf_init(&plain_rx, 2048);

    int rc = -1;
    ssize_t consumed = ss2022_tcp_pack_client_handshake(&st, &target, (const uint8_t *)req, req_len, &wire_tx);
    if (consumed < 0) {
        snprintf(detail, detail_cap, "handshake pack failed");
        goto done;
    }
    if ((size_t)consumed < req_len) {
        if (ss2022_tcp_encrypt_chunks(&st, (const uint8_t *)req + consumed, req_len - (size_t)consumed, &wire_tx) != 0) {
            snprintf(detail, detail_cap, "chunk encrypt failed");
            goto done;
        }
    }
    if (connect_test_send_all(fd, wire_tx.data, wire_tx.len, timeout_ms) != 0) {
        snprintf(detail, detail_cap, "send handshake failed (%s)", strerror(errno));
        goto done;
    }

    uint64_t deadline = ss_now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        uint64_t now = ss_now_ms();
        if (now >= deadline) {
            snprintf(detail, detail_cap, "timed out waiting for server response");
            goto done;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr < 0) {
            if (errno == EINTR) continue;
            snprintf(detail, detail_cap, "poll error (%s)", strerror(errno));
            goto done;
        }
        if (pr == 0) {
            snprintf(detail, detail_cap, "timed out waiting for server response");
            goto done;
        }

        uint8_t tmp[4096];
        ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            snprintf(detail, detail_cap, "recv error (%s)", strerror(errno));
            goto done;
        }
        if (n == 0) {
            if (plain_rx.len > 0) {
                connect_test_extract_first_line(plain_rx.data, plain_rx.len, detail, detail_cap);
                rc = 0;
            } else {
                snprintf(detail, detail_cap, "connection closed before valid SS-2022 response (check key/cipher/clock)");
            }
            goto done;
        }
        if (ss_buf_append(&wire_rx, tmp, (size_t)n) != 0) {
            snprintf(detail, detail_cap, "out of memory");
            goto done;
        }
        if (ss2022_tcp_decrypt_feed(&st, &wire_rx, &plain_rx) != 0) {
            snprintf(detail, detail_cap, "AEAD/protocol error (check cipher, password, or system clock)");
            goto done;
        }
        if (plain_rx.len > 0 && (memchr(plain_rx.data, '\n', plain_rx.len) != NULL || plain_rx.len >= 64)) {
            connect_test_extract_first_line(plain_rx.data, plain_rx.len, detail, detail_cap);
            rc = 0;
            goto done;
        }
    }

done:
    ss_buf_free(&wire_tx);
    ss_buf_free(&wire_rx);
    ss_buf_free(&plain_rx);
    ss2022_tcp_stream_free(&st);
    return rc;
}

static int connect_test_ss2022_udp(const ss_config_t *cfg,
                                   const ss_node_t *node,
                                   const struct sockaddr_storage *srv_sa,
                                   socklen_t srv_len,
                                   unsigned int phys_ifindex,
                                   int timeout_ms,
                                   char *detail,
                                   size_t detail_cap) {
    ss2022_udp_session_t sess;
    if (ss2022_udp_session_init(&sess, node) != 0) {
        snprintf(detail, detail_cap, "UDP session init failed");
        return -1;
    }

    ss_addr_t dns_target;
    const char *dns_spec = (cfg->dns_remote[0] != '\0') ? cfg->dns_remote : "8.8.8.8:53";
    if (ss_addr_parse_hostport(&dns_target, dns_spec, 53) != 0) {
        ss_addr_set_host_port(&dns_target, "8.8.8.8", 53);
    }

    /* Minimal DNS A query for google.com */
    uint8_t dns_q[28] = {
        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0,
        0x00, 0x01, 0x00, 0x01
    };
    ss_crypto_random_bytes(dns_q, 2);

    uint8_t wire_out[2048];
    ssize_t wlen = ss2022_udp_pack_client_packet(&sess, &dns_target, dns_q, sizeof(dns_q), wire_out, sizeof(wire_out));
    if (wlen < 0) {
        snprintf(detail, detail_cap, "UDP pack failed");
        ss2022_udp_session_free(&sess);
        return -1;
    }

    int fd = socket(srv_sa->ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        snprintf(detail, detail_cap, "socket error (%s)", strerror(errno));
        ss2022_udp_session_free(&sess);
        return -1;
    }
    ss_set_cloexec(fd);
    ss_set_nonblocking(fd);
    ss_bind_socket_to_phys_if(fd, (const struct sockaddr *)srv_sa, phys_ifindex);

    int rc = -1;
    if (connect(fd, (const struct sockaddr *)srv_sa, srv_len) != 0 ||
        send(fd, wire_out, (size_t)wlen, 0) != wlen) {
        snprintf(detail, detail_cap, "send failed (%s)", strerror(errno));
        goto done;
    }

    uint64_t deadline = ss_now_ms() + (uint64_t)timeout_ms;
    for (;;) {
        uint64_t now = ss_now_ms();
        if (now >= deadline) {
            snprintf(detail, detail_cap, "timeout (UDP relay may be disabled or blocked)");
            goto done;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, (int)(deadline - now));
        if (pr < 0) {
            if (errno == EINTR) continue;
            snprintf(detail, detail_cap, "poll error (%s)", strerror(errno));
            goto done;
        }
        if (pr == 0) {
            snprintf(detail, detail_cap, "timeout (UDP relay may be disabled or blocked)");
            goto done;
        }

        uint8_t rx[4096];
        ssize_t rlen = recv(fd, rx, sizeof(rx), 0);
        if (rlen < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            snprintf(detail, detail_cap, "recv error (%s)", strerror(errno));
            goto done;
        }
        ss_addr_t src_addr;
        uint8_t plain[4096];
        ssize_t plen = ss2022_udp_unpack_server_packet(&sess, rx, (size_t)rlen, &src_addr, plain, sizeof(plain));
        if (plen < 0) {
            snprintf(detail, detail_cap, "invalid AEAD/protocol UDP reply");
            goto done;
        }
        char src_str[SS2022_MAX_DOMAIN_LEN + 32];
        ss_addr_format(&src_addr, src_str, sizeof(src_str));
        snprintf(detail, detail_cap, "%zdB reply via %s", plen, src_str);
        rc = 0;
        goto done;
    }

done:
    close(fd);
    ss2022_udp_session_free(&sess);
    return rc;
}

static int connect_test_one_node(const ss_config_t *cfg,
                                 const ss_node_t *node,
                                 size_t idx,
                                 unsigned int phys_ifindex) {
    printf("Testing server [%zu] '%s' (%s:%u, %s%s)...\n",
           idx, node->name, node->server, node->server_port, node->method,
           (node->psk_count > 1) ? ", SIP023 EIH" : "");

    struct sockaddr_storage addrs[6];
    socklen_t lens[6];
    int gai_err = 0;
    uint64_t t0 = ss_now_ms();
    size_t n_addrs = connect_test_resolve_node(node, addrs, lens, 6, &gai_err);
    uint64_t dt_res = ss_now_ms() - t0;
    if (n_addrs == 0) {
        printf("  %-24s -> FAIL (%s, %llums)\n",
               "Resolve", gai_err ? gai_strerror(gai_err) : "no address found", (unsigned long long)dt_res);
        return -1;
    }
    char first_addr[SS2022_MAX_DOMAIN_LEN + 32];
    connect_test_format_sa((const struct sockaddr *)&addrs[0], first_addr, sizeof(first_addr));
    printf("  %-24s -> OK (%s%s, %llums)\n",
           "Resolve", first_addr, (n_addrs > 1) ? " + more" : "", (unsigned long long)dt_res);

    size_t connected_idx = 0;
    int conn_err = 0;
    uint64_t t1 = ss_now_ms();
    int fd = connect_test_tcp_connect(addrs, lens, n_addrs, phys_ifindex, 5000, &connected_idx, &conn_err);
    uint64_t dt_tcp = ss_now_ms() - t1;
    if (fd < 0) {
        printf("  %-24s -> FAIL (%s, %llums)\n",
               "TCP Connect", strerror(conn_err), (unsigned long long)dt_tcp);
        return -1;
    }
    char conn_addr[SS2022_MAX_DOMAIN_LEN + 32];
    connect_test_format_sa((const struct sockaddr *)&addrs[connected_idx], conn_addr, sizeof(conn_addr));
    printf("  %-24s -> OK (%s, %llums)\n", "TCP Connect", conn_addr, (unsigned long long)dt_tcp);

    char tcp_detail[256] = {0};
    uint64_t t2 = ss_now_ms();
    int ss_rc = connect_test_ss2022_tcp(fd, node, 8000, tcp_detail, sizeof(tcp_detail));
    uint64_t dt_ss = ss_now_ms() - t2;
    close(fd);
    if (ss_rc != 0) {
        printf("  %-24s -> FAIL (%s, %llums)\n",
               "SS-2022 TCP Handshake", tcp_detail, (unsigned long long)dt_ss);
        return -1;
    }
    printf("  %-24s -> OK (%s, %llums)\n",
           "SS-2022 TCP Handshake", tcp_detail, (unsigned long long)dt_ss);

    char udp_detail[256] = {0};
    uint64_t t3 = ss_now_ms();
    int udp_rc = connect_test_ss2022_udp(cfg, node, &addrs[connected_idx], lens[connected_idx],
                                         phys_ifindex, 3000, udp_detail, sizeof(udp_detail));
    uint64_t dt_udp = ss_now_ms() - t3;
    if (udp_rc == 0) {
        printf("  %-24s -> OK (%s, %llums)\n", "SS-2022 UDP Probe", udp_detail, (unsigned long long)dt_udp);
    } else {
        printf("  %-24s -> WARN (%s, %llums)\n", "SS-2022 UDP Probe", udp_detail, (unsigned long long)dt_udp);
    }
    return 0;
}

static int cmd_connect_test(const ss_config_t *cfg, const char *target_arg, bool test_all) {
    if (cfg->node_count == 0) {
        fprintf(stderr, "Error: no Shadowsocks 2022 server configured. Provide -c config.json, --uri ss://..., or -s/-p/-m/-k.\n");
        return 1;
    }
    if (ss_crypto_global_init() != 0) {
        fprintf(stderr, "Error: crypto initialization failed\n");
        return 1;
    }

    char ifname[64] = {0};
    unsigned int phys_ifindex = 0;
    ss_macos_get_primary_egress(ifname, sizeof(ifname), &phys_ifindex, NULL, 0, NULL, 0);

    if (test_all) {
        int fails = 0;
        for (size_t i = 0; i < cfg->node_count; i++) {
            if (connect_test_one_node(cfg, &cfg->nodes[i], i, phys_ifindex) != 0) fails++;
        }
        if (cfg->node_count > 1) {
            printf("Summary: %zu/%zu servers passed\n", cfg->node_count - (size_t)fails, cfg->node_count);
        }
        ss_crypto_thread_cleanup();
        return (fails == 0) ? 0 : 1;
    }

    size_t idx = cfg->active_node;
    if (target_arg && target_arg[0]) {
        char *endp = NULL;
        long parsed = strtol(target_arg, &endp, 10);
        if (endp && *endp == '\0' && parsed >= 0 && (size_t)parsed < cfg->node_count) {
            idx = (size_t)parsed;
        } else {
            bool found = false;
            for (size_t i = 0; i < cfg->node_count; i++) {
                if (strcasecmp(cfg->nodes[i].name, target_arg) == 0) {
                    idx = i;
                    found = true;
                    break;
                }
            }
            if (!found) {
                fprintf(stderr, "Error: node '%s' not found (configured nodes: %zu)\n", target_arg, cfg->node_count);
                return 1;
            }
        }
    }
    if (idx >= cfg->node_count) idx = 0;
    int rc = (connect_test_one_node(cfg, &cfg->nodes[idx], idx, phys_ifindex) == 0) ? 0 : 1;
    ss_crypto_thread_cleanup();
    return rc;
}

static void fputs_xml_escaped(FILE *fp, const char *s) {
    if (!s) return;
    for (; *s; s++) {
        switch (*s) {
            case '&':  fputs("&amp;", fp); break;
            case '<':  fputs("&lt;", fp); break;
            case '>':  fputs("&gt;", fp); break;
            case '"': fputs("&quot;", fp); break;
            case '\'': fputs("&apos;", fp); break;
            default:   fputc(*s, fp); break;
        }
    }
}

static int run_launchctl_cmd(char *const argv[], bool quiet) {
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    int devnull = -1;
    if (quiet) {
        devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            posix_spawn_file_actions_adddup2(&fa, devnull, STDOUT_FILENO);
            posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
        }
    }
    pid_t pid = 0;
    int rc = posix_spawn(&pid, "/bin/launchctl", &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (devnull >= 0) close(devnull);
    if (rc != 0) return -1;
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int cmd_service(const ss_config_t *cfg, const char *action, bool with_sysproxy) {
    if (geteuid() == 0) {
        fprintf(stderr, "Error: run 'ss2022 service %s' without sudo to manage your user LaunchAgent.\n", action);
        return 1;
    }
    const char *home = getenv("HOME");
    if (!home || !home[0]) {
        fprintf(stderr, "Error: HOME not set\n");
        return 1;
    }
    char agents_dir[512], plist_path[600], gui_domain[32];
    snprintf(agents_dir, sizeof(agents_dir), "%s/Library/LaunchAgents", home);
    mkdir(agents_dir, 0755);
    snprintf(plist_path, sizeof(plist_path), "%s/com.carbon.ss2022.plist", agents_dir);
    snprintf(gui_domain, sizeof(gui_domain), "gui/%u", (unsigned)getuid());

    if (strcasecmp(action, "uninstall") == 0) {
        char *bo_argv[] = {"/bin/launchctl", "bootout", gui_domain, plist_path, NULL};
        if (run_launchctl_cmd(bo_argv, true) != 0) {
            char *u_argv[] = {"/bin/launchctl", "unload", plist_path, NULL};
            run_launchctl_cmd(u_argv, true);
        }
        unlink(plist_path);
        printf("Removed launchd agent %s\n", plist_path);
        return 0;
    }

    if (strcasecmp(action, "install") != 0) {
        fprintf(stderr, "Usage: ss2022 service <install|uninstall> [-c config.json] [--system-proxy|--pac]\n");
        return 1;
    }

    char exe_buf[PATH_MAX], exe_real[PATH_MAX], cfg_real[PATH_MAX];
    uint32_t elen = sizeof(exe_buf);
    if (_NSGetExecutablePath(exe_buf, &elen) != 0 || !realpath(exe_buf, exe_real)) {
        fprintf(stderr, "Error: could not resolve ss2022 executable path\n");
        return 1;
    }
    const char *cfg_in = cfg->config_path[0] ? cfg->config_path : "./config.json";
    if (!realpath(cfg_in, cfg_real)) {
        fprintf(stderr, "Error: config file '%s' does not exist\n", cfg_in);
        return 1;
    }

    ss_config_ensure_state_dir(cfg);
    char out_log[640], err_log[640];
    snprintf(out_log, sizeof(out_log), "%s/launchd.out.log", cfg->state_dir);
    snprintf(err_log, sizeof(err_log), "%s/launchd.err.log", cfg->state_dir);

    /* Unload any existing registration cleanly before rewriting and bootstrapping */
    char *pre_bo[] = {"/bin/launchctl", "bootout", gui_domain, plist_path, NULL};
    run_launchctl_cmd(pre_bo, true);

    FILE *fp = fopen(plist_path, "w");
    if (!fp) {
        perror("fopen plist");
        return 1;
    }
    fputs("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
          "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
          "<plist version=\"1.0\">\n"
          "<dict>\n"
          "  <key>Label</key>\n"
          "  <string>com.carbon.ss2022</string>\n"
          "  <key>ProgramArguments</key>\n"
          "  <array>\n"
          "    <string>", fp);
    fputs_xml_escaped(fp, exe_real);
    fputs("</string>\n"
          "    <string>run</string>\n"
          "    <string>-c</string>\n"
          "    <string>", fp);
    fputs_xml_escaped(fp, cfg_real);
    fputs("</string>\n"
          "    <string>--state-dir</string>\n"
          "    <string>", fp);
    fputs_xml_escaped(fp, cfg->state_dir);
    fputs("</string>\n", fp);
    if (cfg->system_proxy_pac) {
        fputs("    <string>--pac</string>\n", fp);
    } else if (with_sysproxy) {
        fputs("    <string>--system-proxy</string>\n", fp);
    }
    fputs("  </array>\n"
          "  <key>RunAtLoad</key>\n"
          "  <true/>\n"
          "  <key>KeepAlive</key>\n"
          "  <true/>\n"
          "  <key>StandardOutPath</key>\n"
          "  <string>", fp);
    fputs_xml_escaped(fp, out_log);
    fputs("</string>\n"
          "  <key>StandardErrorPath</key>\n"
          "  <string>", fp);
    fputs_xml_escaped(fp, err_log);
    fputs("</string>\n"
          "</dict>\n"
          "</plist>\n", fp);
    fclose(fp);

    /* Modern macOS launchd (10.11+ / Sonoma / Sequoia / Tahoe): bootstrap into user GUI domain */
    char *bs_argv[] = {"/bin/launchctl", "bootstrap", gui_domain, plist_path, NULL};
    if (run_launchctl_cmd(bs_argv, false) != 0) {
        /* Fallback for older or headless sessions where gui/<uid> bootstrap is unavailable */
        char *l_argv[] = {"/bin/launchctl", "load", "-w", plist_path, NULL};
        if (run_launchctl_cmd(l_argv, false) != 0) {
            fprintf(stderr, "Warning: wrote %s, but launchctl could not load it immediately.\n", plist_path);
            return 1;
        }
    }
    printf("Installed and loaded launchd agent: %s\n", plist_path);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const char *subcmd = argv[1];
    if (strcmp(subcmd, "-h") == 0 || strcmp(subcmd, "--help") == 0 || strcmp(subcmd, "help") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(subcmd, "-V") == 0 || strcmp(subcmd, "--version") == 0 || strcmp(subcmd, "version") == 0) {
        printf("ss2022 %s\n", SS2022_VERSION);
        return 0;
    }
    if (strcmp(subcmd, "keygen") == 0) {
        return cmd_keygen(argc >= 3 ? argv[2] : NULL);
    }

    ss_config_t cfg;
    ss_config_init_defaults(&cfg);

    static struct option long_opts[] = {
        {"config",       required_argument, NULL, 'c'},
        {"server",       required_argument, NULL, 's'},
        {"server-port",  required_argument, NULL, 'p'},
        {"method",       required_argument, NULL, 'm'},
        {"password",     required_argument, NULL, 'k'},
        {"uri",          required_argument, NULL, 'u'},
        {"mixed-port",   required_argument, NULL, 'l'},
        {"socks-port",   required_argument, NULL, 'S'},
        {"system-proxy", no_argument,       NULL, 1001},
        {"pac",          no_argument,       NULL, 1002},
        {"tun",          no_argument,       NULL, 1003},
        {"mode",         required_argument, NULL, 1004},
        {"allow-lan",    no_argument,       NULL, 1005},
        {"state-dir",    required_argument, NULL, 1006},
        {"new",          no_argument,       NULL, 1007},
        {"all",          no_argument,       NULL, 1008},
        {"restart",      no_argument,       NULL, 'r'},
        {"verbose",      no_argument,       NULL, 'v'},
        {"help",         no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    const char *cfg_path_opt = NULL;
    const char *cli_server = NULL;
    uint16_t cli_port = 0;
    const char *cli_method = NULL;
    const char *cli_password = NULL;
    const char *cli_uri = NULL;
    int cli_mixed_port = -1;
    int cli_socks_port = -1;
    bool cli_sysproxy = false;
    bool cli_pac = false;
    bool cli_tun = false;
    bool cli_allow_lan = false;
    bool cli_new_app = false;
    bool cli_all = false;
    bool cli_restart_app = false;
    bool verbose = false;
    const char *cli_mode = NULL;

    optind = 2;
    int ch;
    while ((ch = getopt_long(argc, argv, "c:s:p:m:k:u:l:S:rvh", long_opts, NULL)) != -1) {
        switch (ch) {
            case 'c': cfg_path_opt = optarg; break;
            case 's': cli_server = optarg; break;
            case 'p': cli_port = (uint16_t)atoi(optarg); break;
            case 'm': cli_method = optarg; break;
            case 'k': cli_password = optarg; break;
            case 'u': cli_uri = optarg; break;
            case 'l': cli_mixed_port = atoi(optarg); break;
            case 'S': cli_socks_port = atoi(optarg); break;
            case 1001: cli_sysproxy = true; break;
            case 1002: cli_sysproxy = true; cli_pac = true; break;
            case 1003: cli_tun = true; break;
            case 1004: cli_mode = optarg; break;
            case 1005: cli_allow_lan = true; break;
            case 1006: snprintf(cfg.state_dir, sizeof(cfg.state_dir), "%s", optarg); break;
            case 1007: cli_new_app = true; break;
            case 1008: cli_all = true; break;
            case 'r': cli_restart_app = true; break;
            case 'v': verbose = true; break;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    /* Handle control/IPC subcommands that don't require loading remote server credentials */
    if (strcmp(subcmd, "status") == 0) {
        char resp[2048];
        if (ss_control_client_request(cfg.state_dir, "STATUS\n", resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return 0;
        }
        printf("Status: STOPPED (no active daemon in %s)\n", cfg.state_dir);
        return 1;
    }

    if (strcmp(subcmd, "stop") == 0) {
        char resp[512];
        if (ss_control_client_request(cfg.state_dir, "STOP\n", resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            for (int i = 0; i < 30; i++) {
                usleep(100000);
                char ping[32];
                if (ss_control_client_request(cfg.state_dir, "PING\n", ping, sizeof(ping)) != 0) {
                    break;
                }
            }
        } else {
            printf("No running daemon found; checking for leftover macOS proxy backup to restore...\n");
            ss_sysproxy_restore(&cfg, true, true);
        }
        return 0;
    }

    if (strcmp(subcmd, "proxy") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 proxy <on|off|pac>\n");
            return 1;
        }
        const char *parg = argv[optind];
        char cmd[128], resp[512];
        snprintf(cmd, sizeof(cmd), "PROXY %s\n", parg);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "OK", 2) == 0) ? 0 : 1;
        }
        if (strcasecmp(parg, "off") == 0) {
            ss_sysproxy_restore(&cfg, true, true);
            printf("OK macOS system proxy restored\n");
            return 0;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running. Start it first with 'ss2022 start --system-proxy'.\n");
        return 1;
    }

    if (strcmp(subcmd, "tun") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 tun <on|off>\n");
            return 1;
        }
        char cmd[128], resp[512];
        snprintf(cmd, sizeof(cmd), "TUN %s\n", argv[optind]);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "OK", 2) == 0) ? 0 : 1;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running. Start TUN mode with 'sudo ss2022 start --tun'.\n");
        return 1;
    }

    if (strcmp(subcmd, "mode") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 mode <global|rule|pac|direct>\n");
            return 1;
        }
        char cmd[128], resp[512];
        snprintf(cmd, sizeof(cmd), "MODE %s\n", argv[optind]);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "OK", 2) == 0) ? 0 : 1;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running.\n");
        return 1;
    }

    if (strcmp(subcmd, "node") == 0) {
        const char *action = (optind < argc) ? argv[optind] : "list";
        const char *arg = (optind + 1 < argc) ? argv[optind + 1] : "";
        char cmd[256], resp[2048];
        snprintf(cmd, sizeof(cmd), "NODE %s %s\n", action, arg);
        if (ss_control_client_request(cfg.state_dir, cmd, resp, sizeof(resp)) == 0) {
            printf("%s", resp);
            return (strncmp(resp, "ERR", 3) == 0) ? 1 : 0;
        }
        fprintf(stderr, "Error: ss2022 daemon is not running.\n");
        return 1;
    }

    if (strcmp(subcmd, "import") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 import <ss://...> [-c config.json]\n");
            return 1;
        }
        const char *uri = argv[optind];
        const char *target_cfg = cfg_path_opt ? cfg_path_opt : "./config.json";
        char err[256] = {0};

        struct stat st;
        if (stat(target_cfg, &st) == 0) {
            ss_config_load_file(&cfg, target_cfg, NULL, 0);
        }
        ss_node_t node;
        if (ss_config_parse_uri(uri, &node, err, sizeof(err)) != 0) {
            fprintf(stderr, "Error parsing ss:// URI: %s\n", err);
            return 1;
        }
        if (ss_config_add_or_replace_node(&cfg, &node) != 0 ||
            ss_config_save_file(&cfg, target_cfg, err, sizeof(err)) != 0) {
            fprintf(stderr, "Error saving config '%s': %s\n", target_cfg, err);
            return 1;
        }
        printf("Imported node '%s' (%s:%u, %s) into %s\n",
               node.name, node.server, node.server_port, node.method, target_cfg);
        return 0;
    }

    /* Load optional config file for launch / test / service / run / start */
    char resolved_cfg[600] = {0};
    if (cfg_path_opt) {
        snprintf(resolved_cfg, sizeof(resolved_cfg), "%s", cfg_path_opt);
    } else {
        resolve_default_config_path(&cfg, resolved_cfg, sizeof(resolved_cfg));
    }

    char err[256] = {0};
    if (resolved_cfg[0] != '\0') {
        if (ss_config_load_file(&cfg, resolved_cfg, err, sizeof(err)) != 0) {
            if (cfg_path_opt || strcmp(subcmd, "run") == 0 || strcmp(subcmd, "start") == 0 ||
                strcmp(subcmd, "connect") == 0) {
                if (!cli_uri && !cli_server) {
                    fprintf(stderr, "Config error: %s\n", err);
                    return 1;
                }
            }
        }
    }

    if (cli_mixed_port >= 0) cfg.mixed_port = (uint16_t)cli_mixed_port;
    if (cli_socks_port >= 0) cfg.socks_port = (uint16_t)cli_socks_port;
    if (cli_sysproxy) cfg.system_proxy = true;
    if (cli_pac) { cfg.system_proxy = true; cfg.system_proxy_pac = true; }
    if (cli_tun) cfg.enable_tun = true;
    if (cli_allow_lan) cfg.allow_lan = true;
    if (cli_mode && ss_mode_from_name(cli_mode, &cfg.mode) != 0) {
        fprintf(stderr, "Invalid routing mode '%s'\n", cli_mode);
        return 1;
    }

    if (strcmp(subcmd, "launch") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 launch <Antigravity|Gemini|AppName> [--restart|-r] [--system-proxy] [--new]\n");
            return 1;
        }
        const char *app = argv[optind];
        if (cli_sysproxy) {
            char presp[512];
            const char *pcmd = cli_pac ? "PROXY pac\n" : "PROXY on\n";
            if (ss_control_client_request(cfg.state_dir, pcmd, presp, sizeof(presp)) == 0) {
                printf("%s", presp);
            } else {
                ss_sysproxy_enable(&cfg, cli_pac);
            }
        }
        if (ss_macos_launch_app_with_proxy(&cfg, app, cli_new_app, cli_restart_app) != 0) {
            fprintf(stderr, "Failed to launch '%s'\n", app);
            return 1;
        }
        printf("%s '%s' with proxy grpc/http/https=http://127.0.0.1:%u socks5=socks5h://127.0.0.1:%u\n",
               cli_restart_app ? "Restarted" : "Launched",
               app, cfg.mixed_port, cfg.socks_port ? cfg.socks_port : cfg.mixed_port);
        if (strcasestr(app, "gemini") != NULL && !ss_macos_is_system_proxy_enabled()) {
            char sresp[1024];
            bool tun_on = (ss_control_client_request(cfg.state_dir, "STATUS\n", sresp, sizeof(sresp)) == 0 &&
                           strstr(sresp, "TUN Interface:  utun") != NULL);
            if (!tun_on) {
                printf("Note: macOS System Proxy is currently OFF. Gemini.app uses Apple CFNetwork for auth/REST; "
                       "run './bin/ss2022 proxy on' (or pass --system-proxy / --tun) so CFNetwork also uses the proxy.\n");
            }
        }
        return 0;
    }

    if (strcmp(subcmd, "test") == 0) {
        return cmd_test(&cfg, (optind < argc) ? argv[optind] : NULL);
    }

    if (strcmp(subcmd, "service") == 0) {
        if (optind >= argc) {
            fprintf(stderr, "Usage: ss2022 service <install|uninstall> [-c config.json] [--system-proxy]\n");
            return 1;
        }
        if (resolved_cfg[0]) snprintf(cfg.config_path, sizeof(cfg.config_path), "%s", resolved_cfg);
        return cmd_service(&cfg, argv[optind], cfg.system_proxy);
    }

    if (strcmp(subcmd, "connect") == 0) {
        if (optind >= argc || strcmp(argv[optind], "test") != 0) {
            fprintf(stderr, "Usage: ss2022 connect test [index|name] [--all] [-c config.json] [-u ss://... | -s/-p/-m/-k]\n");
            return 1;
        }
        const char *target_arg = (optind + 1 < argc) ? argv[optind + 1] : NULL;
        if (cli_uri) {
            ss_node_t n;
            if (ss_config_parse_uri(cli_uri, &n, err, sizeof(err)) != 0) {
                fprintf(stderr, "Invalid --uri: %s\n", err);
                return 1;
            }
            ss_config_add_or_replace_node(&cfg, &n);
        } else if (cli_server) {
            ss_node_t n;
            memset(&n, 0, sizeof(n));
            snprintf(n.name, sizeof(n.name), "cli-server");
            snprintf(n.server, sizeof(n.server), "%s", cli_server);
            n.server_port = cli_port;
            snprintf(n.method, sizeof(n.method), "%s", cli_method ? cli_method : "2022-blake3-aes-256-gcm");
            snprintf(n.password, sizeof(n.password), "%s", cli_password ? cli_password : "");
            if (ss_node_validate_and_parse_keys(&n, err, sizeof(err)) != 0) {
                fprintf(stderr, "Invalid CLI server parameters: %s\n", err);
                return 1;
            }
            ss_config_add_or_replace_node(&cfg, &n);
        }
        return cmd_connect_test(&cfg, target_arg, cli_all);
    }

    if (strcmp(subcmd, "run") == 0 || strcmp(subcmd, "start") == 0) {
        if (cli_uri) {
            ss_node_t n;
            if (ss_config_parse_uri(cli_uri, &n, err, sizeof(err)) != 0) {
                fprintf(stderr, "Invalid --uri: %s\n", err);
                return 1;
            }
            ss_config_add_or_replace_node(&cfg, &n);
        } else if (cli_server) {
            ss_node_t n;
            memset(&n, 0, sizeof(n));
            snprintf(n.name, sizeof(n.name), "cli-server");
            snprintf(n.server, sizeof(n.server), "%s", cli_server);
            n.server_port = cli_port;
            snprintf(n.method, sizeof(n.method), "%s", cli_method ? cli_method : "2022-blake3-aes-256-gcm");
            snprintf(n.password, sizeof(n.password), "%s", cli_password ? cli_password : "");
            if (ss_node_validate_and_parse_keys(&n, err, sizeof(err)) != 0) {
                fprintf(stderr, "Invalid CLI server parameters: %s\n", err);
                return 1;
            }
            ss_config_add_or_replace_node(&cfg, &n);
        }

        if (cfg.node_count == 0) {
            fprintf(stderr, "Error: no Shadowsocks 2022 server configured. Provide -c config.json, --uri ss://..., or -s/-p/-m/-k.\n");
            return 1;
        }
        return run_daemon_instance(&cfg, strcmp(subcmd, "start") == 0, verbose);
    }

    fprintf(stderr, "Unknown command '%s'\n\n", subcmd);
    print_usage(argv[0]);
    return 1;
}

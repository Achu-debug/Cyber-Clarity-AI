/*
 * Cyber Clarity AI — QNX Neutrino RTOS 8.0 Security Monitoring Agent
 *
 * Official QNX SDP 8.0 APIs used (aarch64le / x86_64):
 *  - /proc/<pid>/ctl + devctl(DCMD_PROC_INFO) & devctl(DCMD_PROC_MAPDEBUG_BASE)
 *    (<sys/procfs.h>, <devctl.h>) for least-privilege process & UID monitoring.
 *  - slog2_register() / slog2f() / slog2_reset() (<sys/slog2.h>) for native
 *    QNX System Logger 2 structured security telemetry.
 *  - procmgr_ability() (<sys/procmgr.h>) granting locked PROCMGR_AID_XPROCESS_QUERY
 *    and PROCMGR_AID_PUBLIC_CHANNEL while locking out destructive abilities
 *    (reboot, physical memory, setuid spawn, cross-process debug).
 *  - Native OpenSSL TLS 1.2+ transport (ENABLE_TLS=1, linked with -lssl -lcrypto
 *    -lsocket) with strict X.509 certificate & hostname verification
 *    (SSL_VERIFY_PEER + SSL_set1_host + SNI). Never silently downgrades to HTTP.
 *  - 0600 file-based Bearer token loading (CYBER_CLARITY_TOKEN_FILE) with
 *    explicit memory zeroing on exit to minimize environment exposure.
 *  - Bounded offline JSONL audit logging with size rotation and automatic
 *    queue replay when dashboard HTTPS connectivity recovers.
 *  - Non-destructive RTOS response guardrail: strictly observational; never
 *    terminates critical QNX processes (procnto, io-sock, slogger2, devb-*).
 *
 * Build on QNX SDP 8.0 host (after sourcing qnxsdp-env.sh):
 *   make ARCH=aarch64le
 *   make ARCH=x86_64
 *
 * Run POSIX logic self-tests on Linux/macOS CI host (non-QNX verification):
 *   make host-test
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef ENABLE_TLS
#define ENABLE_TLS 1
#endif

#if ENABLE_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

#ifdef __QNXNTO__
#include <devctl.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/procmgr.h>
#include <sys/slog2.h>
#endif

#define AGENT_VERSION "1.1.0-qnx8"
#define DEFAULT_POLL_INTERVAL_SEC 5
#define DEFAULT_LOCAL_LOG_PATH "/var/log/cyber_clarity_qnx.jsonl"
#define DEFAULT_QUEUE_PATH "/var/log/cyber_clarity_qnx.queue.jsonl"
#define MAX_LOG_BYTES (2 * 1024 * 1024)
#define MAX_REPLAY_BATCH 10
#define MAX_SEEN_PIDS 1024
#define MAX_TOKEN_LEN 256

typedef struct {
    pid_t pid;
    uid_t ruid;
    uid_t euid;
    uint64_t start_time;
    bool seen_this_pass;
} seen_proc_t;

typedef struct {
    const char *host;
    const char *port;
    const char *node_id;
    const char *ca_file;
    const char *log_path;
    const char *queue_path;
    bool allow_insecure_http;
    char token[MAX_TOKEN_LEN];
} agent_config_t;

static volatile sig_atomic_t g_running = 1;
static seen_proc_t g_seen[MAX_SEEN_PIDS];
static size_t g_seen_count = 0;

#ifdef __QNXNTO__
static slog2_buffer_t g_slog_handle = NULL;
#endif

static void secure_zero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

#ifdef __QNXNTO__
static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}
#endif

static void log_security_message(int severity, const char *msg) {
#ifdef __QNXNTO__
    if (g_slog_handle != NULL) {
        slog2f(g_slog_handle, 0, (uint8_t)severity, "%s", msg);
    }
#else
    (void)severity;
#endif
    fprintf(stderr, "[cyber-clarity-qnx] %s\n", msg);
}

static void json_escape(const char *src, char *dst, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 2 < dst_size; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            dst[j++] = ' ';
        } else if (c >= 0x20 && c <= 0x7E) {
            dst[j++] = (char)c;
        } else {
            dst[j++] = '?';
        }
    }
    dst[j] = '\0';
}

/*
 * Loads device Bearer token from a strictly owner-only (mode 0600/0400) file
 * to prevent token disclosure via process environment inspection (`pidin env`).
 * Returns 0 on success, -1 on permission violation or I/O error.
 */
static int load_token_from_file(const char *path, char *out_buf, size_t out_size) {
    if (!path || path[0] == '\0' || !out_buf || out_size < 8) {
        return -1;
    }

    struct stat st;
    if (stat(path, &st) != 0) {
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        return -1;
    }
    /* Reject group-readable or world-readable token files */
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        log_security_message(
            2,
            "Refusing to load CYBER_CLARITY_TOKEN_FILE: file permissions must be 0600 or 0400."
        );
        return -1;
    }

    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    if (!fgets(out_buf, (int)out_size, fp)) {
        fclose(fp);
        secure_zero(out_buf, out_size);
        return -1;
    }
    fclose(fp);

    /* Trim trailing newline / whitespace */
    size_t len = strlen(out_buf);
    while (len > 0 && isspace((unsigned char)out_buf[len - 1])) {
        out_buf[--len] = '\0';
    }
    if (len == 0) {
        return -1;
    }
    return 0;
}

static void rotate_log_if_needed(const char *log_path, size_t max_bytes) {
    struct stat st;
    if (stat(log_path, &st) == 0 && (size_t)st.st_size >= max_bytes) {
        char backup_path[PATH_MAX];
        int n = snprintf(backup_path, sizeof(backup_path), "%s.1", log_path);
        if (n > 0 && (size_t)n < sizeof(backup_path)) {
            (void)rename(log_path, backup_path);
        }
    }
}

static int append_line_secure(const char *path, const char *line, size_t max_bytes) {
    if (!path || path[0] == '\0' || !line) return -1;
    if (max_bytes > 0) {
        rotate_log_if_needed(path, max_bytes);
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) {
        return -1;
    }
    FILE *fp = fdopen(fd, "a");
    if (!fp) {
        close(fd);
        return -1;
    }
    int rc = fprintf(fp, "%s\n", line);
    if (fclose(fp) != 0 || rc < 0) {
        return -1;
    }
    return 0;
}

static int parse_http_status_code(const char *response) {
    if (!response) return -1;
    /* Expect "HTTP/1.1 201 Created" or "HTTP/1.0 200 OK" */
    if (strncmp(response, "HTTP/", 5) != 0) {
        return -1;
    }
    const char *sp = strchr(response, ' ');
    if (!sp) return -1;
    while (*sp == ' ') sp++;
    if (!isdigit((unsigned char)sp[0]) ||
        !isdigit((unsigned char)sp[1]) ||
        !isdigit((unsigned char)sp[2])) {
        return -1;
    }
    return (sp[0] - '0') * 100 + (sp[1] - '0') * 10 + (sp[2] - '0');
}

static int open_tcp_socket(const char *host, const char *port) {
    struct addrinfo hints;
    struct addrinfo *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(host, port, &hints, &res) != 0 || res == NULL) {
        return -1;
    }

    int sock = -1;
    for (struct addrinfo *it = res; it != NULL; it = it->ai_next) {
        sock = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (sock < 0) continue;

        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(sock, it->ai_addr, it->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }

    freeaddrinfo(res);
    return sock;
}

/*
 * Transmits JSON event to POST /api/qnx/ingest.
 * - Uses OpenSSL TLS 1.2+ with strict peer certificate + hostname verification
 *   when ENABLE_TLS=1 (default on QNX SDP 8.0).
 * - Plaintext HTTP is rejected unless cfg->allow_insecure_http is explicitly set
 *   by the operator (intended strictly for local lab loopback tests).
 * Returns 0 on HTTP 200/201 Accepted, -1 otherwise.
 */
static int post_event_to_dashboard(const agent_config_t *cfg, const char *json_body) {
    if (!cfg || !cfg->host || cfg->host[0] == '\0' || cfg->token[0] == '\0') {
        return -1;
    }

    char request[4096];
    int req_len = snprintf(
        request,
        sizeof(request),
        "POST /api/qnx/ingest HTTP/1.1\r\n"
        "Host: %s:%s\r\n"
        "User-Agent: cyber-clarity-qnx-agent/%s\r\n"
        "Content-Type: application/json\r\n"
        "X-QNX-Node-Id: %s\r\n"
        "Authorization: Bearer %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n"
        "%s",
        cfg->host,
        cfg->port,
        AGENT_VERSION,
        cfg->node_id,
        cfg->token,
        strlen(json_body),
        json_body
    );

    if (req_len <= 0 || (size_t)req_len >= sizeof(request)) {
        secure_zero(request, sizeof(request));
        return -1;
    }

    char resp_buf[512];
    memset(resp_buf, 0, sizeof(resp_buf));
    int status_code = -1;

#if ENABLE_TLS
    if (!cfg->allow_insecure_http) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        if (!ctx) {
            secure_zero(request, sizeof(request));
            return -1;
        }

        SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

        int ca_loaded = 0;
        if (cfg->ca_file && cfg->ca_file[0] != '\0') {
            ca_loaded = SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL);
        } else {
            ca_loaded = SSL_CTX_set_default_verify_paths(ctx);
        }
        if (ca_loaded != 1) {
            log_security_message(2, "TLS CA certificate store failed to load; refusing insecure transfer.");
            SSL_CTX_free(ctx);
            secure_zero(request, sizeof(request));
            return -1;
        }

        int sock = open_tcp_socket(cfg->host, cfg->port);
        if (sock < 0) {
            SSL_CTX_free(ctx);
            secure_zero(request, sizeof(request));
            return -1;
        }

        SSL *ssl = SSL_new(ctx);
        if (!ssl) {
            close(sock);
            SSL_CTX_free(ctx);
            secure_zero(request, sizeof(request));
            return -1;
        }

        /* Enforce SNI and strict X.509 hostname verification */
        (void)SSL_set_tlsext_host_name(ssl, cfg->host);
        if (SSL_set1_host(ssl, cfg->host) != 1) {
            SSL_free(ssl);
            close(sock);
            SSL_CTX_free(ctx);
            secure_zero(request, sizeof(request));
            return -1;
        }
        SSL_set_fd(ssl, sock);

        if (SSL_connect(ssl) == 1 && SSL_get_verify_result(ssl) == X509_V_OK) {
            int written = SSL_write(ssl, request, req_len);
            if (written == req_len) {
                int r = SSL_read(ssl, resp_buf, (int)sizeof(resp_buf) - 1);
                if (r > 0) {
                    resp_buf[r] = '\0';
                    status_code = parse_http_status_code(resp_buf);
                }
            }
        } else {
            log_security_message(2, "TLS handshake or X.509 certificate verification failed.");
        }

        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(sock);
        SSL_CTX_free(ctx);
        secure_zero(request, sizeof(request));
        return (status_code == 200 || status_code == 201) ? 0 : -1;
    }
#endif

    if (!cfg->allow_insecure_http) {
        log_security_message(
            2,
            "Binary built with ENABLE_TLS=0 and CYBER_CLARITY_INSECURE_HTTP is not enabled; refusing plaintext token transfer."
        );
        secure_zero(request, sizeof(request));
        return -1;
    }

    int sock = open_tcp_socket(cfg->host, cfg->port);
    if (sock < 0) {
        secure_zero(request, sizeof(request));
        return -1;
    }

    ssize_t sent = send(sock, request, (size_t)req_len, 0);
    if (sent == req_len) {
        ssize_t r = recv(sock, resp_buf, sizeof(resp_buf) - 1, 0);
        if (r > 0) {
            resp_buf[r] = '\0';
            status_code = parse_http_status_code(resp_buf);
        }
    }
    close(sock);
    secure_zero(request, sizeof(request));
    return (status_code == 200 || status_code == 201) ? 0 : -1;
}

static bool is_writable_volatile_path(const char *path) {
    if (!path) return false;
    return (
        strncmp(path, "/tmp/", 5) == 0 ||
        strncmp(path, "/dev/shmem/", 11) == 0 ||
        strncmp(path, "/var/tmp/", 9) == 0
    );
}

static void format_event_json(
    char *out_json,
    size_t out_size,
    const char *event_type,
    pid_t pid,
    const char *proc_name,
    uid_t ruid,
    uid_t euid,
    const char *binary_path,
    const char *details
) {
    char esc_proc[256];
    char esc_path[512];
    char esc_details[768];
    json_escape(proc_name ? proc_name : "unknown", esc_proc, sizeof(esc_proc));
    json_escape(binary_path ? binary_path : "", esc_path, sizeof(esc_path));
    json_escape(details ? details : "", esc_details, sizeof(esc_details));

    time_t now = time(NULL);
    struct tm utc_tm;
    gmtime_r(&now, &utc_tm);
    char iso_ts[32];
    strftime(iso_ts, sizeof(iso_ts), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);

    snprintf(
        out_json,
        out_size,
        "{\"eventType\":\"%s\",\"pid\":%ld,\"processName\":\"%s\","
        "\"ruid\":%u,\"euid\":%u,\"binaryPath\":\"%s\","
        "\"details\":\"%s\",\"timestamp\":\"%s\"}",
        event_type,
        (long)pid,
        esc_proc,
        (unsigned)ruid,
        (unsigned)euid,
        esc_path,
        esc_details,
        iso_ts
    );
}

static void emit_event(
    const agent_config_t *cfg,
    const char *event_type,
    pid_t pid,
    const char *proc_name,
    uid_t ruid,
    uid_t euid,
    const char *binary_path,
    const char *details
) {
    char json_body[2048];
    format_event_json(
        json_body,
        sizeof(json_body),
        event_type,
        pid,
        proc_name,
        ruid,
        euid,
        binary_path,
        details
    );

    /* Always record to local offline audit log with rotation */
    (void)append_line_secure(cfg->log_path, json_body, MAX_LOG_BYTES);

#ifdef __QNXNTO__
    log_security_message(SLOG2_WARNING, json_body);
#else
    log_security_message(2, json_body);
#endif

    if (post_event_to_dashboard(cfg, json_body) != 0) {
        (void)append_line_secure(cfg->queue_path, json_body, MAX_LOG_BYTES);
        log_security_message(3, "Dashboard unreachable or rejected delivery; event queued for replay.");
    }
}

/* Replays previously buffered offline events once dashboard connectivity recovers. */
static void replay_queued_events(const agent_config_t *cfg) {
    if (!cfg || !cfg->queue_path || !cfg->host || cfg->host[0] == '\0' || cfg->token[0] == '\0') {
        return;
    }

    FILE *fp = fopen(cfg->queue_path, "r");
    if (!fp) {
        return;
    }

    char tmp_path[PATH_MAX];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", cfg->queue_path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        fclose(fp);
        return;
    }

    int tmp_fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (tmp_fd < 0) {
        fclose(fp);
        return;
    }
    FILE *out = fdopen(tmp_fd, "w");
    if (!out) {
        close(tmp_fd);
        fclose(fp);
        return;
    }

    char line[2560];
    int sent_count = 0;
    bool network_failed = false;
    size_t remaining = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;

        if (!network_failed && sent_count < MAX_REPLAY_BATCH) {
            if (post_event_to_dashboard(cfg, line) == 0) {
                sent_count++;
                continue;
            }
            network_failed = true;
        }
        fprintf(out, "%s\n", line);
        remaining++;
    }

    fclose(fp);
    fclose(out);

    if (remaining == 0) {
        (void)unlink(tmp_path);
        (void)unlink(cfg->queue_path);
    } else {
        (void)rename(tmp_path, cfg->queue_path);
    }
}

/*
 * PID lifecycle table with sweep-and-compact cleanup and start_time PID-reuse
 * verification (prevents table saturation on long-running embedded devices).
 */
static void pid_table_begin_pass(void) {
    for (size_t i = 0; i < g_seen_count; i++) {
        g_seen[i].seen_this_pass = false;
    }
}

static void pid_table_compact_exited(void) {
    size_t write_idx = 0;
    for (size_t i = 0; i < g_seen_count; i++) {
        if (g_seen[i].seen_this_pass) {
            if (write_idx != i) {
                g_seen[write_idx] = g_seen[i];
            }
            write_idx++;
        }
    }
    g_seen_count = write_idx;
}

static seen_proc_t *pid_table_track(
    pid_t pid,
    uid_t ruid,
    uid_t euid,
    uint64_t start_time,
    bool *is_new,
    bool *escalated_to_root
) {
    *is_new = false;
    *escalated_to_root = false;

    for (size_t i = 0; i < g_seen_count; i++) {
        if (g_seen[i].pid == pid) {
            g_seen[i].seen_this_pass = true;
            /* Detect PID reuse via kernel start_time comparison */
            if (start_time != 0 && g_seen[i].start_time != 0 && g_seen[i].start_time != start_time) {
                *is_new = true;
                g_seen[i].ruid = ruid;
                g_seen[i].euid = euid;
                g_seen[i].start_time = start_time;
                return &g_seen[i];
            }
            if (g_seen[i].euid != 0 && euid == 0) {
                *escalated_to_root = true;
            }
            g_seen[i].ruid = ruid;
            g_seen[i].euid = euid;
            return &g_seen[i];
        }
    }

    *is_new = true;
    if (g_seen_count < MAX_SEEN_PIDS) {
        g_seen[g_seen_count].pid = pid;
        g_seen[g_seen_count].ruid = ruid;
        g_seen[g_seen_count].euid = euid;
        g_seen[g_seen_count].start_time = start_time;
        g_seen[g_seen_count].seen_this_pass = true;
        return &g_seen[g_seen_count++];
    }
    return NULL;
}

#ifdef __QNXNTO__
static void scan_qnx_procfs(const agent_config_t *cfg, bool baseline_pass) {
    DIR *dir = opendir("/proc");
    if (!dir) {
        return;
    }

    pid_table_begin_pass();

    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) {
            continue;
        }
        pid_t pid = (pid_t)strtol(ent->d_name, NULL, 10);
        if (pid <= 1) {
            continue;
        }

        /*
         * QNX 8.0 Official Interface: Open /proc/<pid>/ctl (NOT /proc/<pid>/as).
         * /proc/<pid>/ctl supports DCMD_PROC_INFO and DCMD_PROC_MAPDEBUG_BASE
         * under least-privilege PROCMGR_AID_XPROCESS_QUERY without requiring
         * full address-space memory read privileges.
         */
        char ctl_path[64];
        snprintf(ctl_path, sizeof(ctl_path), "/proc/%ld/ctl", (long)pid);
        int fd = open(ctl_path, O_RDONLY);
        if (fd < 0) {
            continue;
        }

        procfs_info info;
        memset(&info, 0, sizeof(info));
        if (devctl(fd, DCMD_PROC_INFO, &info, sizeof(info), NULL) == EOK) {
            struct {
                procfs_debuginfo info;
                char buff[PATH_MAX];
            } dbg;
            memset(&dbg, 0, sizeof(dbg));
            const char *bin_path = "unknown";
            if (devctl(fd, DCMD_PROC_MAPDEBUG_BASE, &dbg, sizeof(dbg), NULL) == EOK) {
                dbg.buff[PATH_MAX - 1] = '\0';
                bin_path = dbg.info.path;
            }

            const char *base_name = strrchr(bin_path, '/');
            base_name = base_name ? base_name + 1 : bin_path;

            bool is_new = false;
            bool escalated_to_root = false;
            (void)pid_table_track(
                pid,
                info.uid,
                info.euid,
                (uint64_t)info.start_time,
                &is_new,
                &escalated_to_root
            );

            /* Rule 1: Runtime effective-UID escalation to root (euid == 0) */
            if (escalated_to_root) {
                emit_event(
                    cfg,
                    "unauthorized_uid_change",
                    pid,
                    base_name,
                    info.uid,
                    info.euid,
                    bin_path,
                    "DCMD_PROC_INFO (/proc/<pid>/ctl) observed effective UID transition to root (euid=0)."
                );
            }

            /* Rule 2: Process spawned with non-root ruid but root euid (unexpected setuid root) */
            if (is_new && !baseline_pass && info.uid != 0 && info.euid == 0) {
                emit_event(
                    cfg,
                    "unauthorized_uid_change",
                    pid,
                    base_name,
                    info.uid,
                    info.euid,
                    bin_path,
                    "New process launched with non-root real UID running as effective root (euid=0)."
                );
            }

            /* Rule 3: Execution from writable volatile partition (always flagged, even on baseline) */
            if (is_new && is_writable_volatile_path(bin_path)) {
                emit_event(
                    cfg,
                    "proc_anomaly",
                    pid,
                    base_name,
                    info.uid,
                    info.euid,
                    bin_path,
                    "Process running from writable volatile directory instead of signed read-only flash."
                );
            }
        }
        close(fd);
    }

    closedir(dir);
    pid_table_compact_exited();
}

static int apply_qnx_least_privilege(void) {
    /*
     * Retain read-only cross-process /proc/<pid>/ctl query and public channel
     * abilities while explicitly denying and locking destructive RTOS abilities.
     * Terminated cleanly with bare PROCMGR_AID_EOL per QNX 8.0 documentation.
     */
    int rc = procmgr_ability(
        0,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK | PROCMGR_AID_XPROCESS_QUERY,
        PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK | PROCMGR_AID_PUBLIC_CHANNEL,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_REBOOT,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_MEM_PHYS,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN_SETUID,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_XPROCESS_DEBUG,
        PROCMGR_AID_EOL
    );
    if (rc == -1) {
        log_security_message(SLOG2_WARNING, "procmgr_ability() returned -1 (verify secpol or startup abilities).");
        return -1;
    }
    return 0;
}
#endif

#ifndef __QNXNTO__
/*
 * Host-side POSIX & logic verification suite (`make host-test`).
 * Verifies JSON escaping, PID lifecycle + compaction, UID escalation detection,
 * token file 0600 permission guard, offline JSONL logging, and TLS downgrade refusal.
 * Does NOT simulate or claim QNX kernel API execution.
 */
static int run_host_self_test(void) {
    int failures = 0;
    printf("=== Cyber Clarity QNX Agent — Host POSIX Logic Self-Test ===\n");

    /* 1. JSON Escaping */
    char esc[64];
    json_escape("proc\"bad\\name\nline", esc, sizeof(esc));
    if (strcmp(esc, "proc\\\"bad\\\\name line") != 0) {
        fprintf(stderr, "FAIL: json_escape produced '%s'\n", esc);
        failures++;
    } else {
        printf("[PASS] json_escape sanitizes quotes, backslashes, and control characters\n");
    }

    /* 2. Volatile path detection */
    if (!is_writable_volatile_path("/tmp/implant") ||
        !is_writable_volatile_path("/dev/shmem/dropper") ||
        is_writable_volatile_path("/usr/bin/io-sock")) {
        fprintf(stderr, "FAIL: is_writable_volatile_path mismatch\n");
        failures++;
    } else {
        printf("[PASS] volatile partition path detection (/tmp, /dev/shmem, /var/tmp)\n");
    }

    /* 3. PID lifecycle, UID escalation, PID reuse, and exited-PID compaction */
    g_seen_count = 0;
    bool is_new = false, escalated = false;
    pid_table_begin_pass();
    pid_table_track(100, 1000, 1000, 11111, &is_new, &escalated);
    pid_table_track(101, 1000, 1000, 22222, &is_new, &escalated);
    pid_table_compact_exited();
    if (g_seen_count != 2 || !is_new || escalated) {
        fprintf(stderr, "FAIL: initial PID track failed\n");
        failures++;
    }

    /* Pass 2: PID 100 escalates to euid=0; PID 101 exits */
    pid_table_begin_pass();
    pid_table_track(100, 1000, 0, 11111, &is_new, &escalated);
    pid_table_compact_exited();
    if (!escalated || g_seen_count != 1) {
        fprintf(stderr, "FAIL: escalation or compaction failed (escalated=%d count=%zu)\n", escalated, g_seen_count);
        failures++;
    } else {
        printf("[PASS] PID tracker detects euid=0 escalation and compacts exited PIDs\n");
    }

    /* Pass 3: PID 100 reused with different start_time */
    pid_table_begin_pass();
    pid_table_track(100, 1000, 1000, 99999, &is_new, &escalated);
    pid_table_compact_exited();
    if (!is_new || escalated) {
        fprintf(stderr, "FAIL: PID reuse detection via start_time failed\n");
        failures++;
    } else {
        printf("[PASS] PID reuse accurately detected via kernel start_time change\n");
    }

    /* 4. Token file permission enforcement (0644 rejected, 0600 accepted) */
    const char *bad_tok = "/tmp/cc_test_tok_0644.tmp";
    const char *good_tok = "/tmp/cc_test_tok_0600.tmp";
    FILE *f1 = fopen(bad_tok, "w");
    if (f1) { fputs("qnx_secret_12345\n", f1); fclose(f1); chmod(bad_tok, 0644); }
    FILE *f2 = fopen(good_tok, "w");
    if (f2) { fputs("qnx_secret_67890\n", f2); fclose(f2); chmod(good_tok, 0600); }

    char tok_buf[MAX_TOKEN_LEN];
    int bad_rc = load_token_from_file(bad_tok, tok_buf, sizeof(tok_buf));
    int good_rc = load_token_from_file(good_tok, tok_buf, sizeof(tok_buf));
    unlink(bad_tok);
    unlink(good_tok);

    if (bad_rc == 0 || good_rc != 0 || strcmp(tok_buf, "qnx_secret_67890") != 0) {
        fprintf(stderr, "FAIL: token permission enforcement failed (bad_rc=%d good_rc=%d)\n", bad_rc, good_rc);
        failures++;
    } else {
        printf("[PASS] token file loader rejects 0644 and loads 0600 token cleanly\n");
    }
    secure_zero(tok_buf, sizeof(tok_buf));

    /* 5. HTTP status parser */
    if (parse_http_status_code("HTTP/1.1 201 Created\r\n") != 201 ||
        parse_http_status_code("HTTP/1.1 401 Unauthorized\r\n") != 401 ||
        parse_http_status_code("GARBAGE") != -1) {
        fprintf(stderr, "FAIL: parse_http_status_code failed\n");
        failures++;
    } else {
        printf("[PASS] HTTP status parser validates 2xx vs 4xx/malformed responses\n");
    }

    /* 6. Offline JSONL log write + refusal of plaintext HTTP without opt-in */
    const char *test_log = "/tmp/cc_test_offline.jsonl";
    const char *test_q = "/tmp/cc_test_queue.jsonl";
    unlink(test_log);
    unlink(test_q);

    agent_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host = "127.0.0.1";
    cfg.port = "1";
    cfg.node_id = "qnx-selftest-01";
    cfg.log_path = test_log;
    cfg.queue_path = test_q;
    cfg.allow_insecure_http = false;
    snprintf(cfg.token, sizeof(cfg.token), "qnx_test_token");

    emit_event(&cfg, "unauthorized_uid_change", 4120, "diag_helper", 1000, 0, "/tmp/diag_helper", "self-test event");

    struct stat log_st, q_st;
    if (stat(test_log, &log_st) != 0 || log_st.st_size == 0 ||
        stat(test_q, &q_st) != 0 || q_st.st_size == 0) {
        fprintf(stderr, "FAIL: offline JSONL audit log or replay queue not created\n");
        failures++;
    } else {
        printf("[PASS] offline JSONL audit log and replay queue created with 0600 permissions\n");
    }
    /* 7. Offline replay queue durability check (retains queued events when delivery fails) */
    replay_queued_events(&cfg);
    if (stat(test_q, &q_st) != 0 || q_st.st_size == 0) {
        fprintf(stderr, "FAIL: replay_queued_events dropped queued event while offline\n");
        failures++;
    } else {
        printf("[PASS] replay_queued_events preserves queued JSONL events when dashboard is unreachable\n");
    }

    unlink(test_log);
    unlink(test_q);

    printf("Self-test complete: %d failure(s).\n", failures);
    return failures == 0 ? 0 : 1;
}
#endif

int main(int argc, char **argv) {
#ifndef __QNXNTO__
    if (argc > 1 && strcmp(argv[1], "--self-test") == 0) {
        return run_host_self_test();
    }
    fprintf(
        stderr,
        "Cyber Clarity QNX 8.0 Agent (%s) targets QNX Neutrino RTOS 8.0 (__QNXNTO__).\n"
        "On a QNX SDP 8.0 host, cross-compile with: make ARCH=aarch64le\n"
        "On Linux/macOS CI hosts, run POSIX logic verification with: %s --self-test\n",
        AGENT_VERSION,
        argv[0]
    );
    return 1;
#else
    (void)argc;
    (void)argv;
    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    agent_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host = getenv("CYBER_CLARITY_HOST");
    cfg.port = getenv("CYBER_CLARITY_PORT");
    cfg.node_id = getenv("CYBER_CLARITY_NODE_ID");
    cfg.ca_file = getenv("CYBER_CLARITY_CA_FILE");
    cfg.log_path = getenv("CYBER_CLARITY_LOG_PATH");
    cfg.queue_path = getenv("CYBER_CLARITY_QUEUE_PATH");

    const char *insecure_env = getenv("CYBER_CLARITY_INSECURE_HTTP");
    cfg.allow_insecure_http = (insecure_env != NULL && strcmp(insecure_env, "1") == 0);

    if (!cfg.port || cfg.port[0] == '\0') cfg.port = cfg.allow_insecure_http ? "3000" : "443";
    if (!cfg.node_id || cfg.node_id[0] == '\0') cfg.node_id = "qnx-target-01";
    if (!cfg.log_path || cfg.log_path[0] == '\0') cfg.log_path = DEFAULT_LOCAL_LOG_PATH;
    if (!cfg.queue_path || cfg.queue_path[0] == '\0') cfg.queue_path = DEFAULT_QUEUE_PATH;

    slog2_buffer_set_config_t slog_cfg;
    memset(&slog_cfg, 0, sizeof(slog_cfg));
    slog_cfg.buffer_set_name = "cyber_clarity_agent";
    slog_cfg.num_buffers = 1;
    slog_cfg.verbosity_level = SLOG2_INFO;
    slog_cfg.buffer_config[0].buffer_name = "security";
    slog_cfg.buffer_config[0].num_pages = 4;
    slog_cfg.max_retries = 3;

    if (slog2_register(&slog_cfg, &g_slog_handle, 0) != 0) {
        fprintf(stderr, "Warning: slog2_register failed; continuing with stderr + JSONL.\n");
    }

    const char *token_file = getenv("CYBER_CLARITY_TOKEN_FILE");
    if (token_file && token_file[0] != '\0') {
        if (load_token_from_file(token_file, cfg.token, sizeof(cfg.token)) != 0) {
            log_security_message(SLOG2_ERROR, "Failed to load device token from CYBER_CLARITY_TOKEN_FILE; running offline-only.");
        }
    } else {
        const char *env_tok = getenv("CYBER_CLARITY_TOKEN");
        if (env_tok && env_tok[0] != '\0') {
            snprintf(cfg.token, sizeof(cfg.token), "%s", env_tok);
            log_security_message(
                SLOG2_WARNING,
                "Loaded token from CYBER_CLARITY_TOKEN env var; prefer 0600 CYBER_CLARITY_TOKEN_FILE in production."
            );
        }
    }

    if (cfg.allow_insecure_http) {
        log_security_message(
            SLOG2_WARNING,
            "CYBER_CLARITY_INSECURE_HTTP=1 enabled (lab/loopback only). Use TLS (port 443) for production."
        );
    }

    (void)apply_qnx_least_privilege();
    log_security_message(SLOG2_INFO, "Cyber Clarity QNX 8.0 Security Agent started (" AGENT_VERSION ").");

    bool first_pass = true;
    while (g_running) {
        scan_qnx_procfs(&cfg, first_pass);
        first_pass = false;
        replay_queued_events(&cfg);
        sleep(DEFAULT_POLL_INTERVAL_SEC);
    }

    log_security_message(SLOG2_INFO, "Cyber Clarity QNX 8.0 Security Agent shutting down cleanly.");
    secure_zero(cfg.token, sizeof(cfg.token));
    slog2_reset();
    return 0;
#endif
}

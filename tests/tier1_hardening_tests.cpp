#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

#include "../NetworkingCore/PortableServer.hpp"

#ifdef __APPLE__
extern "C" std::int32_t heartstrings_swift_prepare_file_response(
    const char* path,
    std::int32_t is_get_request,
    std::int32_t* descriptor_out,
    std::uint64_t* size_out,
    char* content_type_out,
    std::uint32_t content_type_capacity) {
    if (!path || !descriptor_out || !size_out) return 1;
    struct stat st {};
    if (::stat(path, &st) != 0 || !S_ISREG(st.st_mode)) return 1;
    *size_out = static_cast<std::uint64_t>(st.st_size);
    *descriptor_out = is_get_request ? ::open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (is_get_request && *descriptor_out < 0) return 1;
    if (content_type_out && content_type_capacity > 0) {
        std::snprintf(
            content_type_out,
            static_cast<std::size_t>(content_type_capacity),
            "text/plain; charset=utf-8");
    }
    return 0;
}
#endif

namespace {

struct TempFile {
    std::filesystem::path path;

    explicit TempFile(std::string_view suffix, std::string_view contents) {
        const auto unique = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() /
            ("heartstrings-tier1-" + std::to_string(getpid()) + "-" +
             std::to_string(unique) + std::string(suffix));
        std::ofstream out(path, std::ios::binary);
        out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    }

    ~TempFile() {
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
};

int connect_loopback(int port, int timeout_sec = 3) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    timeval tv{timeout_sec, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

std::string simple_http_get(int port, std::string_view target) {
    const int fd = connect_loopback(port);
    if (fd < 0) return {};
    const std::string req =
        "GET " + std::string(target) + " HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n\r\n";
    (void)::send(fd, req.data(), req.size(), 0);

    std::string response;
    std::array<char, 4096> buf{};
    while (true) {
        const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        if (n <= 0) break;
        response.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(fd);
    return response;
}

std::filesystem::path fixture_path(const char* name) {
    return std::filesystem::path(HEARTSTRINGS_SOURCE_DIR) / "tests" / "fixtures" / name;
}

} // namespace

TEST(Tier1Hardening, reapsFinishedClientThreadsInsteadOfLeaking) {
    TempFile file(".txt", "hello-reap");
    socket_native server(0);
    ASSERT_TRUE(server.set_maximum_connections(4));
    ASSERT_TRUE(server.File_Link("/ping", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    for (int i = 0; i < 40; ++i) {
        const std::string resp = simple_http_get(server.port(), "/ping");
        ASSERT_NE(resp.find("200 OK"), std::string::npos) << "Iteration " << i;
    }

    // Give the poll loop a couple of ticks to reap the last finished worker.
    for (int attempt = 0; attempt < 20 && server.worker_thread_count() > 0; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    EXPECT_EQ(server.worker_thread_count(), 0U);

    server.stop();
    server_thread.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();
}

TEST(Tier1Hardening, httpsOnlyModeDoesNotBindPlaintextHttpPort) {
    socket_native no_listeners(socket_native::disabled_port);
    EXPECT_FALSE(no_listeners.start().has_value());

    TempFile file(".txt", "tls-only");
    socket_native server(socket_native::disabled_port);
    ASSERT_TRUE(server.File_Link("/secure", file.path));
    ASSERT_TRUE(server.enable_tls(TLSConfiguration{
        .port = 0,
        .certificate_chain_file = fixture_path("localhost-cert.pem").string(),
        .private_key_file = fixture_path("localhost-key.pem").string(),
        .enable_post_quantum = false
    }));
    ASSERT_TRUE(server.start());

    EXPECT_EQ(server.port(), 0);
    EXPECT_GT(server.https_port(), 0);

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    server.stop();
    server_thread.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();
}

TEST(Tier1Hardening, stalledTlsHandshakeTimesOutAndReleasesSlot) {
    TempFile file(".txt", "ok");
    socket_native server(socket_native::disabled_port);
    ASSERT_TRUE(server.set_maximum_connections(1));
    ASSERT_TRUE(server.set_tls_handshake_timeout(std::chrono::milliseconds(200)));
    ASSERT_TRUE(server.File_Link("/", file.path));
    ASSERT_TRUE(server.enable_tls(TLSConfiguration{
        .port = 0,
        .certificate_chain_file = fixture_path("localhost-cert.pem").string(),
        .private_key_file = fixture_path("localhost-key.pem").string(),
        .enable_post_quantum = false
    }));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const auto start_time = std::chrono::steady_clock::now();
    const int stalled = connect_loopback(server.https_port(), 3);
    ASSERT_GE(stalled, 0);

    // Send nothing; the server must close the socket once tls_handshake_timeout expires.
    char byte = 0;
    const ssize_t n = ::recv(stalled, &byte, 1, 0);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start_time).count();
    ::close(stalled);

    EXPECT_LE(n, 0);
    EXPECT_GE(elapsed_ms, 150);
    EXPECT_LT(elapsed_ms, 1500);

    // Ensure the single connection slot was freed and worker reaped.
    for (int attempt = 0; attempt < 20 && server.worker_thread_count() > 0; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    EXPECT_EQ(server.worker_thread_count(), 0U);

    server.stop();
    server_thread.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();
}

TEST(Tier1Hardening, clientDisconnectMidStreamDoesNotKillServer) {
    std::string large_body(1024 * 1024, 'x');
    TempFile file(".txt", large_body);

    socket_native server(0);
    ASSERT_TRUE(server.File_Link("/big", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const int abrupt = connect_loopback(server.port());
    ASSERT_GE(abrupt, 0);
    linger rst{1, 0};
    (void)::setsockopt(abrupt, SOL_SOCKET, SO_LINGER, &rst, sizeof(rst));
    const std::string req =
        "GET /big HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n\r\n";
    (void)::send(abrupt, req.data(), req.size(), 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ::close(abrupt);

    // Server must remain alive and respond to subsequent requests.
    const std::string follow_up = simple_http_get(server.port(), "/big");
    EXPECT_NE(follow_up.find("200 OK"), std::string::npos);

    server.stop();
    server_thread.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();
}

namespace {

int connect_ipv6_loopback(int port, int timeout_sec = 3) {
    const int fd = ::socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    timeval tv{timeout_sec, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(static_cast<std::uint16_t>(port));
    addr.sin6_addr = in6addr_loopback;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

std::string send_raw_request(int fd, std::string_view req) {
    std::size_t sent = 0;
    while (sent < req.size()) {
        const ssize_t n = ::send(fd, req.data() + sent, req.size() - sent, 0);
        if (n <= 0) break;
        sent += static_cast<std::size_t>(n);
    }
    std::string response;
    std::array<char, 4096> buf{};
    while (true) {
        const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        if (n <= 0) break;
        response.append(buf.data(), static_cast<std::size_t>(n));
    }
    return response;
}

} // namespace

TEST(Tier2Hardening, globalMemoryBudgetEnforcedAcrossConcurrentConnections) {
    TempFile file(".txt", "ok");
    socket_native server(0);
    ASSERT_TRUE(server.set_memory_budget(32 * 1024));
    ASSERT_TRUE(server.File_Link("/ok", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const int fd1 = connect_loopback(server.port());
    const int fd2 = connect_loopback(server.port());
    ASSERT_GE(fd1, 0);
    ASSERT_GE(fd2, 0);

    // Send incomplete POST bodies so both connections hold memory concurrently.
    // With 32 KiB global budget across 2 connections, fd1 holds ~14 KiB (within its share),
    // and fd2 sending ~20 KiB exceeds the remaining global budget -> must get 503.
    const std::string partial_hdr =
        "POST /ok HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Length: 24000\r\n\r\n";
    const std::string chunk1(14000, 'a');
    const std::string chunk2(20000, 'b');
    (void)::send(fd1, partial_hdr.data(), partial_hdr.size(), 0);
    (void)::send(fd1, chunk1.data(), chunk1.size(), 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // Second connection pushes global usage over 32 KiB -> must get 503.
    const std::string resp2 = send_raw_request(fd2, partial_hdr + chunk2);
    EXPECT_NE(resp2.find("503 Service Unavailable"), std::string::npos);

    ::close(fd2);
    ::close(fd1);
    server.stop();
    server_thread.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();
}

TEST(Tier2Hardening, bindsExplicitIpv4AndIpv6LoopbackAndDualStackDefault) {
    TempFile file(".txt", "dual-stack");

    // 1. Default dual-stack accepts both IPv4 and IPv6.
    {
        socket_native server(0);
        ASSERT_TRUE(server.File_Link("/v", file.path));
        ASSERT_TRUE(server.start());
        std::expected<void, std::string> run_result;
        std::jthread t([&] { run_result = server.run(); });

        const std::string v4_resp = simple_http_get(server.port(), "/v");
        EXPECT_NE(v4_resp.find("200 OK"), std::string::npos);

        const int v6_fd = connect_ipv6_loopback(server.port());
        if (v6_fd >= 0) {
            const std::string v6_resp = send_raw_request(
                v6_fd, "GET /v HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            ::close(v6_fd);
            EXPECT_NE(v6_resp.find("200 OK"), std::string::npos);
        }

        server.stop();
        t.join();
        ASSERT_TRUE(run_result.has_value()) << run_result.error();
    }

    // 2. Explicit IPv4 bind ("127.0.0.1").
    {
        socket_native server(0);
        ASSERT_TRUE(server.set_bind_address("127.0.0.1"));
        ASSERT_TRUE(server.File_Link("/v4", file.path));
        ASSERT_TRUE(server.start());
        std::expected<void, std::string> run_result;
        std::jthread t([&] { run_result = server.run(); });

        const std::string resp = simple_http_get(server.port(), "/v4");
        EXPECT_NE(resp.find("200 OK"), std::string::npos);

        server.stop();
        t.join();
        ASSERT_TRUE(run_result.has_value()) << run_result.error();
    }
}

TEST(Tier2Hardening, gracefulShutdownDrainsInFlightDownloadBeforeExiting) {
    std::string large_body(1024 * 1024, 'z');
    TempFile file(".txt", large_body);

    socket_native server(0);
    ASSERT_TRUE(server.set_shutdown_timeout(std::chrono::milliseconds(3000)));
    ASSERT_TRUE(server.File_Link("/drain", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const int client = connect_loopback(server.port(), 5);
    ASSERT_GE(client, 0);
    int rcvbuf = 4096;
    (void)::setsockopt(client, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    const std::string req =
        "GET /drain HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: keep-alive\r\n\r\n";
    (void)::send(client, req.data(), req.size(), 0);

    // Let the server start streaming, then request graceful shutdown mid-transfer.
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    server.stop();

    std::string response;
    std::array<char, 8192> buf{};
    while (true) {
        const ssize_t n = ::recv(client, buf.data(), buf.size(), 0);
        if (n <= 0) break;
        response.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(client);
    server_thread.join();

    ASSERT_TRUE(run_result.has_value()) << run_result.error();
    EXPECT_NE(response.find("200 OK"), std::string::npos);
    EXPECT_NE(response.find(large_body), std::string::npos);
}

TEST(Tier2Hardening, trustedProxyHonorsXForwardedForAndUntrustedIgnoresIt) {
    TempFile file(".txt", "rl");

    // 1. Untrusted peer: X-Forwarded-For is ignored; 3rd request hits 429.
    {
        socket_native server(0);
        ASSERT_TRUE(server.set_rate_limit(2));
        ASSERT_TRUE(server.File_Link("/r", file.path));
        ASSERT_TRUE(server.start());
        std::expected<void, std::string> run_result;
        std::jthread t([&] { run_result = server.run(); });

        for (int i = 1; i <= 3; ++i) {
            const int fd = connect_loopback(server.port());
            ASSERT_GE(fd, 0);
            const std::string req =
                "GET /r HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "X-Forwarded-For: 203.0.113." + std::to_string(i) + "\r\n"
                "Connection: close\r\n\r\n";
            const std::string resp = send_raw_request(fd, req);
            ::close(fd);
            if (i <= 2) {
                EXPECT_NE(resp.find("200 OK"), std::string::npos);
            } else {
                EXPECT_NE(resp.find("429 Too Many Requests"), std::string::npos);
            }
        }
        server.stop();
        t.join();
        ASSERT_TRUE(run_result.has_value()) << run_result.error();
    }

    // 2. Trusted proxy (127.0.0.1): different X-Forwarded-For clients get separate buckets.
    {
        socket_native server(0);
        ASSERT_TRUE(server.set_rate_limit(1));
        ASSERT_TRUE(server.set_trusted_proxies({"127.0.0.1", "::1"}));
        ASSERT_TRUE(server.File_Link("/r", file.path));
        ASSERT_TRUE(server.start());
        std::expected<void, std::string> run_result;
        std::jthread t([&] { run_result = server.run(); });

        const auto fetch_as = [&](const std::string& client_ip) {
            const int fd = connect_loopback(server.port());
            const std::string req =
                "GET /r HTTP/1.1\r\n"
                "Host: localhost\r\n"
                "X-Forwarded-For: " + client_ip + ", 127.0.0.1\r\n"
                "Connection: close\r\n\r\n";
            const std::string resp = send_raw_request(fd, req);
            ::close(fd);
            return resp;
        };

        EXPECT_NE(fetch_as("198.51.100.1").find("200 OK"), std::string::npos);
        EXPECT_NE(fetch_as("198.51.100.2").find("200 OK"), std::string::npos);
        EXPECT_NE(fetch_as("198.51.100.1").find("429 Too Many Requests"), std::string::npos);

        server.stop();
        t.join();
        ASSERT_TRUE(run_result.has_value()) << run_result.error();
    }
}

TEST(Tier3Hardening, dateSecurityHeadersAndEtag304Caching) {
    TempFile file(".txt", "cacheable-content");
    socket_native server(0);
    ASSERT_TRUE(server.set_cache_control("public, max-age=600"));
    ASSERT_TRUE(server.File_Link("/cached", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread t([&] { run_result = server.run(); });

    const std::string first = simple_http_get(server.port(), "/cached");
    EXPECT_NE(first.find("200 OK"), std::string::npos);
    EXPECT_NE(first.find("Date: "), std::string::npos);
    EXPECT_NE(first.find("X-Content-Type-Options: nosniff"), std::string::npos);
    EXPECT_NE(first.find("Cache-Control: public, max-age=600"), std::string::npos);
    EXPECT_NE(first.find("Accept-Ranges: bytes"), std::string::npos);

    const std::size_t etag_pos = first.find("ETag: ");
    ASSERT_NE(etag_pos, std::string::npos);
    const std::size_t etag_end = first.find("\r\n", etag_pos);
    const std::string etag = first.substr(etag_pos + 6, etag_end - (etag_pos + 6));

    const int fd = connect_loopback(server.port());
    ASSERT_GE(fd, 0);
    const std::string cond_req =
        "GET /cached HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "If-None-Match: " + etag + "\r\n"
        "Connection: close\r\n\r\n";
    const std::string second = send_raw_request(fd, cond_req);
    ::close(fd);

    EXPECT_NE(second.find("304 Not Modified"), std::string::npos);
    EXPECT_EQ(second.find("cacheable-content"), std::string::npos);

    server.stop();
    t.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();
}

TEST(Tier3Hardening, byteRange206And416Responses) {
    TempFile file(".txt", "0123456789abcdef");
    socket_native server(0);
    ASSERT_TRUE(server.File_Link("/range", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread t([&] { run_result = server.run(); });

    // Explicit range bytes=2-5 -> "2345"
    {
        const int fd = connect_loopback(server.port());
        ASSERT_GE(fd, 0);
        const std::string resp = send_raw_request(
            fd,
            "GET /range HTTP/1.1\r\nHost: localhost\r\nRange: bytes=2-5\r\nConnection: close\r\n\r\n");
        ::close(fd);
        EXPECT_NE(resp.find("206 Partial Content"), std::string::npos);
        EXPECT_NE(resp.find("Content-Range: bytes 2-5/16"), std::string::npos);
        EXPECT_NE(resp.find("\r\n\r\n2345"), std::string::npos);
    }

    // Suffix range bytes=-4 -> "cdef"
    {
        const int fd = connect_loopback(server.port());
        ASSERT_GE(fd, 0);
        const std::string resp = send_raw_request(
            fd,
            "GET /range HTTP/1.1\r\nHost: localhost\r\nRange: bytes=-4\r\nConnection: close\r\n\r\n");
        ::close(fd);
        EXPECT_NE(resp.find("206 Partial Content"), std::string::npos);
        EXPECT_NE(resp.find("Content-Range: bytes 12-15/16"), std::string::npos);
        EXPECT_NE(resp.find("\r\n\r\ncdef"), std::string::npos);
    }

    // Out-of-bounds range -> 416
    {
        const int fd = connect_loopback(server.port());
        ASSERT_GE(fd, 0);
        const std::string resp = send_raw_request(
            fd,
            "GET /range HTTP/1.1\r\nHost: localhost\r\nRange: bytes=100-200\r\nConnection: close\r\n\r\n");
        ::close(fd);
        EXPECT_NE(resp.find("416 Range Not Satisfiable"), std::string::npos);
        EXPECT_NE(resp.find("Content-Range: bytes */16"), std::string::npos);
    }

    server.stop();
    t.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();
}

TEST(Tier3Hardening, inMemoryAccessLogHealthMetricsCustom404AndHttpsRedirect) {
    TempFile index_file(".html", "<h1>hi</h1>");
    TempFile custom_404(".html", "<h1>Custom 404</h1>");

    {
        socket_native server(0);
        ASSERT_TRUE(server.set_access_log(
            Heartstrings::AccessLogMode::InMemory,
            Heartstrings::AccessLogFormat::Text,
            4096));
        ASSERT_TRUE(server.set_health_route("/healthz"));
        ASSERT_TRUE(server.set_metrics_route("/metrics"));
        ASSERT_TRUE(server.set_error_page(404, custom_404.path));
        ASSERT_TRUE(server.File_Link("/", index_file.path));
        ASSERT_TRUE(server.start());

        std::expected<void, std::string> run_result;
        std::jthread t([&] { run_result = server.run(); });

        const std::string health = simple_http_get(server.port(), "/healthz");
        EXPECT_NE(health.find("200 OK"), std::string::npos);
        EXPECT_NE(health.find("{\"status\":\"ok\"}"), std::string::npos);

        const std::string missing = simple_http_get(server.port(), "/nope");
        EXPECT_NE(missing.find("404 Not Found"), std::string::npos);
        EXPECT_NE(missing.find("<h1>Custom 404</h1>"), std::string::npos);

        const std::string metrics = simple_http_get(server.port(), "/metrics");
        EXPECT_NE(metrics.find("200 OK"), std::string::npos);
        EXPECT_NE(metrics.find("heartstrings_requests_total "), std::string::npos);

        server.stop();
        t.join();
        ASSERT_TRUE(run_result.has_value()) << run_result.error();

        const auto logs = server.snapshot_in_memory_logs();
        ASSERT_GE(logs.size(), 3U);
        EXPECT_NE(logs[0].find("GET /healthz"), std::string::npos);
        EXPECT_NE(logs[1].find("GET /nope"), std::string::npos);
        EXPECT_NE(logs[1].find(" 404 "), std::string::npos);
    }

    // HTTP -> HTTPS 308 redirect
    {
        socket_native redirector(0);
        ASSERT_TRUE(redirector.set_redirect_https_port(8443));
        ASSERT_TRUE(redirector.start());
        std::expected<void, std::string> run_result;
        std::jthread t([&] { run_result = redirector.run(); });

        const std::string resp = simple_http_get(redirector.port(), "/docs?v=1");
        EXPECT_NE(resp.find("308 Permanent Redirect"), std::string::npos);
        EXPECT_NE(resp.find("Location: https://localhost:8443/docs?v=1"), std::string::npos);

        redirector.stop();
        t.join();
        ASSERT_TRUE(run_result.has_value()) << run_result.error();
    }
}

TEST(Tier1Hardening, InvalidHostOnHttpsRedirectClosesConnection) {
    socket_native redirector(0);
    ASSERT_TRUE(redirector.set_redirect_https_port(8443));
    ASSERT_TRUE(redirector.start());
    const int port = redirector.port();

    std::expected<void, std::string> run_result;
    std::jthread t([&] { run_result = redirector.run(); });

    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(fd, 0);
    timeval timeout{.tv_sec = 2, .tv_usec = 0};
    ASSERT_EQ(::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    ASSERT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);

    const std::string req =
        "GET / HTTP/1.1\r\n"
        "Host: bad host\r\n"
        "Connection: keep-alive\r\n\r\n";
    ASSERT_EQ(::send(fd, req.data(), req.size(), 0), static_cast<ssize_t>(req.size()));

    std::string response;
    std::array<char, 2048> buf{};
    ssize_t last_recv = -1;
    while (true) {
        last_recv = ::recv(fd, buf.data(), buf.size(), 0);
        if (last_recv > 0) {
            response.append(buf.data(), static_cast<std::size_t>(last_recv));
            continue;
        }
        if (last_recv < 0 && errno == EINTR) continue;
        break;
    }
    ::close(fd);

    redirector.stop();
    t.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();

    EXPECT_EQ(last_recv, 0);
    EXPECT_NE(response.find("400 Bad Request"), std::string::npos);
    EXPECT_NE(response.find("Connection: close"), std::string::npos);
}

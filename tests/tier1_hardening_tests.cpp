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

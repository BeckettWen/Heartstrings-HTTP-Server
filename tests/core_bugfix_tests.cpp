#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "../Subsystems/ThreadPool.hpp"
#if defined(__APPLE__)
#include "../NetworkingCore/non_blocking_native.h"
#endif

#if defined(__APPLE__)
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
            "application/octet-stream");
    }
    return 0;
}

namespace {

struct TempFile {
    std::filesystem::path path;

    TempFile(const std::string& name, const std::string& content) {
        path = std::filesystem::temp_directory_path() /
            ("heartstrings_core_bugfix_" + std::to_string(::getpid()) + "_" + name);
        std::ofstream out(path, std::ios::binary);
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
    }

    ~TempFile() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

std::string send_http_request(int port, const std::string& raw_request) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return {};

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return {};
    }

    std::size_t sent = 0;
    while (sent < raw_request.size()) {
        const ssize_t n = ::send(fd, raw_request.data() + sent, raw_request.size() - sent, 0);
        if (n <= 0) break;
        sent += static_cast<std::size_t>(n);
    }

    std::string response;
    std::array<char, 16384> buf{};
    while (true) {
        const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        if (n <= 0) break;
        response.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(fd);
    return response;
}

}  // namespace

TEST(NonBlockingNativeBugfixes, RangeRequestStreamsFromRequestedFileOffset) {
    std::string content(200000, '\0');
    for (std::size_t i = 0; i < content.size(); ++i) {
        content[i] = static_cast<char>('A' + (i / 10000) % 26);
    }
    TempFile file("range.bin", content);

    socket_native server(0);
    ASSERT_TRUE(server.File_Link("/range.bin", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const std::string response = send_http_request(
        server.port(),
        "GET /range.bin HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Range: bytes=70000-140000\r\n"
        "Connection: close\r\n\r\n");

    server.stop();
    server_thread.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();

    const std::size_t header_end = response.find("\r\n\r\n");
    ASSERT_NE(header_end, std::string::npos);
    const std::string headers = response.substr(0, header_end);
    const std::string body = response.substr(header_end + 4);

    EXPECT_NE(headers.find("206 Partial Content"), std::string::npos);
    EXPECT_NE(headers.find("Content-Range: bytes 70000-140000/200000"), std::string::npos);
    EXPECT_EQ(body, content.substr(70000, 70001));
}

TEST(NonBlockingNativeBugfixes, LargeMultiChunkFileStreamsPastPerEventCap) {
    std::string content(1024 * 1024, '\0');
    for (std::size_t i = 0; i < content.size(); ++i) {
        content[i] = static_cast<char>('0' + (i % 10));
    }
    TempFile file("large.bin", content);

    socket_native server(0);
    ASSERT_TRUE(server.File_Link("/large.bin", file.path));
    ASSERT_TRUE(server.start());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const std::string response = send_http_request(
        server.port(),
        "GET /large.bin HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n\r\n");

    server.stop();
    server_thread.join();
    ASSERT_TRUE(run_result.has_value()) << run_result.error();

    const std::size_t header_end = response.find("\r\n\r\n");
    ASSERT_NE(header_end, std::string::npos);
    const std::string headers = response.substr(0, header_end);
    const std::string body = response.substr(header_end + 4);

    EXPECT_NE(headers.find("200 OK"), std::string::npos);
    EXPECT_EQ(body.size(), content.size());
    EXPECT_EQ(body, content);
}
#endif

TEST(ThreadPoolShutdownBugfix, RapidConcurrentShutdownJoinsAllWorkersSafely) {
    for (int round = 0; round < 100; ++round) {
        std::atomic<int> completed{0};
        {
            Aegis_ThreadPool::thread_pool pool(4);
            for (int i = 0; i < 8; ++i) {
                auto handle = pool.Insert_Into_thread_pool([&completed, i] {
                    if (i % 2 == 0) {
                        std::this_thread::yield();
                    }
                    completed.fetch_add(1, std::memory_order_relaxed);
                });
                ASSERT_TRUE(handle.has_value());
            }
            auto shut = pool.shut_down();
            ASSERT_TRUE(shut.has_value());
        }
        EXPECT_EQ(completed.load(), 8);
    }
}

#if defined(__APPLE__)
TEST(HttpRequestStorageBugfix, StoresRetrievesAndRejectsDuplicateStore) {
    HttpRequestStorage storage;
    EXPECT_FALSE(storage.retrieve().has_value());

    const std::vector<std::uint8_t> payload{'H', 'e', 'a', 'r', 't', 's', 't', 'r', 'i', 'n', 'g', 's'};
    ASSERT_TRUE(storage.store(payload).has_value());
    EXPECT_FALSE(storage.store(payload).has_value());

    auto restored = storage.retrieve();
    ASSERT_TRUE(restored.has_value()) << restored.error();
    EXPECT_EQ(*restored, payload);
}
#endif

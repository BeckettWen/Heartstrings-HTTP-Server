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

#include "../Http_Handling/HttpParser.hpp"
#include "../Http_Handling/HttpSerializer.h"
#include "../NetworkingCore/ApplicationHandler.hpp"
#include "../NetworkingCore/ConfigParser.hpp"
#include "../NetworkingCore/ConnectionMemoryBudget.hpp"
#include "../Subsystems/AccessLogger.hpp"
#include "../Subsystems/IPRateLimiter.hpp"
#include "../Subsystems/StateMachine.hpp"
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

TEST(Batch1SecurityFixes, HttpSerializerRejectsCrlfAndEnforcesFraming) {
    httpSerializer serializer;

    // CRLF injection in header value must be rejected.
    httpresponse bad_value{
        .statusCode = 200,
        .statusReason = "OK",
        .headers = {{"X-Test", "ok\r\nSet-Cookie: evil=1"}},
        .body = "hi"
    };
    EXPECT_FALSE(serializer.Serialize(bad_value).has_value());

    // CRLF injection in status reason must be rejected.
    httpresponse bad_reason{
        .statusCode = 200,
        .statusReason = "OK\r\nX-Injected: 1",
        .body = "hi"
    };
    EXPECT_FALSE(serializer.Serialize(bad_reason).has_value());

    // 100 Continue / 204 No Content must omit Content-Length and body.
    httpresponse no_content{
        .statusCode = 204,
        .statusReason = "No Content",
        .body = "should-not-appear"
    };
    ASSERT_TRUE(serializer.Serialize(no_content).has_value());
    const std::string wire204(
        serializer.SerializedBytes().begin(), serializer.SerializedBytes().end());
    EXPECT_EQ(wire204.find("Content-Length"), std::string::npos);
    EXPECT_EQ(wire204.find("should-not-appear"), std::string::npos);

    // Case-insensitive header deduplication.
    httpresponse dup_case{
        .statusCode = 200,
        .statusReason = "OK",
        .headers = {{"Content-Type", "text/plain"}, {"content-type", "application/json"}},
        .body = "{}"
    };
    ASSERT_TRUE(serializer.Serialize(dup_case).has_value());
    const std::string wire_dup(
        serializer.SerializedBytes().begin(), serializer.SerializedBytes().end());
    std::size_t ct_occurrences = 0;
    for (std::size_t pos = 0; ; ) {
        std::string lower = wire_dup;
        for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        pos = lower.find("content-type:", pos);
        if (pos == std::string::npos) break;
        ++ct_occurrences;
        pos += 13;
    }
    EXPECT_EQ(ct_occurrences, 1U);
}

TEST(Batch1SecurityFixes, HttpParserCopyMoveSafeAndCookieAndLeadingCrlf) {
    // Copy-construct owning parser, destroy source, then parse copy.
    const std::string raw =
        "\r\nGET /test HTTP/1.1\r\nHost: example.com\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n";
    std::optional<HTTPParser> copied;
    {
        Data owned(raw.begin(), raw.end());
        HTTPParser source(std::move(owned));
        copied.emplace(source);
    }
    auto parsed = copied->parse();
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->target, "/test");
    EXPECT_EQ(parsed->headers.at("cookie"), "a=1; b=2");

    // More than 1 leading CRLF must be rejected.
    const std::string too_many_crlf = "\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    HTTPParser parser2(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(too_many_crlf.data()), too_many_crlf.size()));
    auto parsed2 = parser2.parse();
    EXPECT_FALSE(parsed2.has_value());
}

TEST(Batch1SecurityFixes, IPRateLimiterEpochPreventsCrossWindowUnderflow) {
    IPRateLimiter limiter;
    ASSERT_TRUE(limiter.set_window_duration(std::chrono::seconds(1)).has_value());
    ASSERT_TRUE(limiter.set_rate_limit(1).has_value());

    auto r1 = limiter.reserve_with_epoch("203.0.113.10");
    ASSERT_TRUE(r1.has_value());

    // Wait for window to roll over into a new epoch.
    std::this_thread::sleep_for(std::chrono::milliseconds(1050));

    auto r2 = limiter.reserve_with_epoch("203.0.113.10");
    ASSERT_TRUE(r2.has_value());
    EXPECT_NE(r1->epoch, r2->epoch);

    // Releasing the stale r1 reservation must NOT free r2's slot in the new window.
    limiter.release_reservation("203.0.113.10", r1->epoch);
    EXPECT_FALSE(limiter.reserve("203.0.113.10"));
}

TEST(Batch4Fixes, ConnectionMemoryBudgetNeverExceedsLimit) {
    constexpr std::size_t limit = 1024 * 1024 + 7;
    ConnectionMemoryBudget budget(limit);
    std::vector<ConnectionMemoryBudget::Lease> leases;
    for (int i = 0; i < 17; ++i) {
        leases.push_back(budget.register_connection());
    }
    std::size_t sum_allowances = 0;
    for (const auto& lease : leases) {
        sum_allowances += lease.allowance();
    }
    EXPECT_LE(sum_allowances, limit);
    EXPECT_GT(leases.front().allowance(), leases.back().allowance());
}

TEST(Batch4Fixes, StateMachineSupportsMultipleEventsPerState) {
    enum class S { Idle, Active, Closed };
    enum class E { Start, Close };
    Aegis_stateMachine::StateMachine<S, E> sm(S::Idle);
    sm.Register_Rules_With_Events(S::Idle, [] {}, E::Start, S::Active);
    sm.Register_Rules_With_Events(S::Idle, [] {}, E::Close, S::Closed);

    ASSERT_TRUE(sm.Transition(S::Idle, E::Close).has_value());
    EXPECT_EQ(sm.Current_State(), S::Closed);
}

TEST(Batch4Fixes, ConfigParserRejectsAliasesInvalidDomainAndQueryRoutes) {
    const std::string dup_alias = R"(
config bad {
    port = 8080
    pqc = on
    post_quantum = off
    rules(/ => ./index.html)
}
)";
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(dup_alias).has_value());

    const std::string bad_domain = R"(
config bad {
    port = 8080
    domain = "example.com:8080"
    rules(/ => ./index.html)
}
)";
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(bad_domain).has_value());

    const std::string bad_health = R"(
config bad {
    port = 8080
    health_route = "/health?x=1"
    rules(/ => ./index.html)
}
)";
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(bad_health).has_value());
}

TEST(Batch4Fixes, AccessLoggerEscapesTextAndPreservesStateOnFailedConfigure) {
    Heartstrings::AccessLogger logger;
    ASSERT_TRUE(logger.configure(
        Heartstrings::AccessLogMode::InMemory,
        Heartstrings::AccessLogFormat::Text,
        1024).has_value());

    // Invalid configure must not wipe out the active in-memory logger.
    EXPECT_FALSE(logger.configure(
        Heartstrings::AccessLogMode::InMemory,
        Heartstrings::AccessLogFormat::Text,
        4).has_value());
    EXPECT_EQ(logger.mode(), Heartstrings::AccessLogMode::InMemory);

    logger.record(Heartstrings::AccessLogEntry{
        .client_ip = "127.0.0.1",
        .method = "GET",
        .target = "/a\"b\nc",
        .http_version = "HTTP/1.1",
        .status_code = 200,
        .bytes_sent = 10,
        .latency_ms = 0.5,
        .user_agent = "ua\r\nforged"
    });
    const auto snap = logger.snapshot_in_memory();
    ASSERT_EQ(snap.size(), 1U);
    EXPECT_EQ(snap[0].find('\n'), std::string::npos);
    EXPECT_EQ(snap[0].find('\r'), std::string::npos);
    EXPECT_NE(snap[0].find("\\n"), std::string::npos);
}

TEST(ThreadPoolShutdownBugfix, ConcurrentShutdownWaitsForRunningTask) {
    Aegis_ThreadPool::thread_pool pool(2);
    std::atomic<bool> task_started{false};
    std::atomic<bool> task_completed{false};

    auto handle = pool.Insert_Into_thread_pool([&] {
        task_started.store(true, std::memory_order_release);
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        task_completed.store(true, std::memory_order_release);
    });
    ASSERT_TRUE(handle.has_value());

    while (!task_started.load(std::memory_order_acquire)) {
        std::this_thread::yield();
    }

    std::atomic<bool> caller1_saw_complete{false};
    std::atomic<bool> caller2_saw_complete{false};
    std::expected<void, Aegis_ThreadPool::thread_StatusCode> res1;
    std::expected<void, Aegis_ThreadPool::thread_StatusCode> res2;

    std::thread t1([&] {
        res1 = pool.shut_down();
        caller1_saw_complete.store(task_completed.load(std::memory_order_acquire), std::memory_order_release);
    });
    std::thread t2([&] {
        res2 = pool.shut_down();
        caller2_saw_complete.store(task_completed.load(std::memory_order_acquire), std::memory_order_release);
    });
    t1.join();
    t2.join();

    EXPECT_TRUE(res1.has_value());
    EXPECT_TRUE(res2.has_value());
    EXPECT_TRUE(caller1_saw_complete.load(std::memory_order_acquire));
    EXPECT_TRUE(caller2_saw_complete.load(std::memory_order_acquire));
}

TEST(ApplicationHandlerBugfix, DoubleSlashStaticUrlAndPathOracleRejection) {
    const std::filesystem::path root =
        std::filesystem::temp_directory_path() /
        ("heartstrings_dblslash_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    ASSERT_TRUE(std::filesystem::create_directories(root, ec));
    {
        std::ofstream out(root / "index.html", std::ios::binary);
        out << "ok";
    }
    const std::filesystem::path canonical_root = std::filesystem::canonical(root, ec);
    ASSERT_FALSE(ec);

    ApplicationHandler handler;
    ASSERT_TRUE(handler.Directory_Link("/", canonical_root).has_value());

    HTTPRequest double_slash_ok{
        .method = "GET",
        .target = "//index.html",
        .version = "HTTP/1.1"
    };
    const auto ok_resp = handler.handle(double_slash_ok);
    EXPECT_EQ(ok_resp.response.statusCode, 200);

    HTTPRequest path_oracle{
        .method = "GET",
        .target = "//" + canonical_root.string() + "/index.html",
        .version = "HTTP/1.1"
    };
    const auto oracle_resp = handler.handle(path_oracle);
    EXPECT_EQ(oracle_resp.response.statusCode, 404);

    std::filesystem::remove_all(root, ec);
}

TEST(ConfigParserBugfix, RejectsNullByteInUnquotedValueAndCrlfInCacheControl) {
    std::string null_in_unquoted = "config bad {\n    port = 80";
    null_in_unquoted.push_back('\0');
    null_in_unquoted += "80\n    rules(/ => ./index.html)\n}\n";
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(null_in_unquoted).has_value());

    const std::string bad_cache_control = R"(
config bad {
    port = 8080
    cache_control = "public\r\nX-Injected: 1"
    rules(/ => ./index.html)
}
)";
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(bad_cache_control).has_value());
}

TEST(GatewayValidationBugfix, ScriptCrudMethodAndFoundationDbTimeoutValidation) {
    const std::filesystem::path script_path =
        std::filesystem::temp_directory_path() /
        ("heartstrings_crud_method_" + std::to_string(::getpid()) + ".sh");
    {
        std::ofstream out(script_path, std::ios::binary);
        out << "#!/bin/sh\necho ok\n";
    }

    auto valid_lower = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "get", .route = "/api/items", .script_path = script_path}}
    });
    EXPECT_TRUE(valid_lower.has_value()) << (valid_lower ? "" : valid_lower.error());

    auto bad_method = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET\r\nEvil", .route = "/api/items", .script_path = script_path}}
    });
    EXPECT_FALSE(bad_method.has_value());

    std::error_code ec;
    std::filesystem::remove(script_path, ec);

    auto bad_fdb_timeout = Heartstrings::FoundationDBGateway::create(Heartstrings::FoundationDBConfig{
        .route = "/api/db",
        .timeout_ms = 0
    });
    EXPECT_FALSE(bad_fdb_timeout.has_value());
}

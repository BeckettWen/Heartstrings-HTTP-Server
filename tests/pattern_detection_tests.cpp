#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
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
#include <vector>

#include "NetworkingCore/ConfigParser.hpp"
#include "NetworkingCore/PortableServer.hpp"
#include "Subsystems/ConnectionPatternGuard.hpp"
#include "Subsystems/PatternDetector.hpp"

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

std::filesystem::path pattern_weights_path() {
    return std::filesystem::path(HEARTSTRINGS_SOURCE_DIR) / "tests/fixtures/pattern_cnn.bin";
}

struct TempFile {
    std::filesystem::path path;

    explicit TempFile(std::string_view suffix, std::string_view contents) {
        const auto unique = std::chrono::steady_clock::now().time_since_epoch().count();
        path = std::filesystem::temp_directory_path() /
            ("heartstrings-pattern-" + std::to_string(getpid()) + "-" +
             std::to_string(unique) + std::string(suffix));
        std::ofstream out(path, std::ios::binary);
        out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    }

    ~TempFile() {
        std::error_code ignored;
        std::filesystem::remove(path, ignored);
    }
};

std::string send_http_request(int port, std::string_view raw_request, int timeout_sec = 3) {
    const int client = ::socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0) {
        return {};
    }

    timeval tv{timeout_sec, 0};
    ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::connect(client, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(client);
        return {};
    }

    std::size_t sent = 0;
    while (sent < raw_request.size()) {
        const ssize_t n = ::send(client, raw_request.data() + sent, raw_request.size() - sent, 0);
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }

    std::string response;
    std::array<char, 4096> buf{};
    while (sent == raw_request.size()) {
        const ssize_t n = ::recv(client, buf.data(), buf.size(), 0);
        if (n > 0) {
            response.append(buf.data(), static_cast<std::size_t>(n));
        } else if (n == 0) {
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            break;
        }
    }

    ::close(client);
    return response;
}

std::string send_request_expecting_eof_capable(
    int port,
    std::string_view raw_request,
    bool& got_clean_eof,
    int timeout_sec = 3) {
    got_clean_eof = false;
    const int client = ::socket(AF_INET, SOCK_STREAM, 0);
    if (client < 0) {
        return {};
    }

    timeval tv{timeout_sec, 0};
    ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<std::uint16_t>(port));
    if (::connect(client, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(client);
        return {};
    }

    std::size_t sent = 0;
    while (sent < raw_request.size()) {
        const ssize_t n = ::send(client, raw_request.data() + sent, raw_request.size() - sent, 0);
        if (n > 0) {
            sent += static_cast<std::size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }

    std::string response;
    std::array<char, 4096> buf{};
    while (sent == raw_request.size()) {
        const ssize_t n = ::recv(client, buf.data(), buf.size(), 0);
        if (n > 0) {
            response.append(buf.data(), static_cast<std::size_t>(n));
        } else if (n == 0) {
            got_clean_eof = true;
            break;
        } else if (errno == EINTR) {
            continue;
        } else {
            break;
        }
    }

    ::close(client);
    return response;
}

bool parse_prometheus_counter(std::string_view metrics, std::string_view name, std::uint64_t& out) {
    const std::string needle = std::string(name) + " ";
    std::size_t pos = metrics.find(needle);
    while (pos != std::string_view::npos) {
        if (pos == 0 || metrics[pos - 1] == '\n') {
            const std::size_t val_start = pos + needle.size();
            const std::size_t val_end = metrics.find('\n', val_start);
            const std::string_view val_str = metrics.substr(
                val_start,
                val_end == std::string_view::npos ? std::string_view::npos : val_end - val_start);
            try {
                out = std::stoull(std::string(val_str));
                return true;
            } catch (...) {
                return false;
            }
        }
        pos = metrics.find(needle, pos + needle.size());
    }
    return false;
}

pds::ConnectionEvent make_benign_event() {
    pds::ConnectionEvent ev{};
    ev.inter_arrival_ms = 250.0f;
    ev.header_read_ms = 1.5f;
    ev.body_read_ms = 0.0f;
    ev.bytes_received = 320.0f;
    ev.bytes_per_sec = 200000.0f;
    ev.uri_length = 12.0f;
    ev.query_length = 0.0f;
    ev.header_count = 7.0f;
    ev.uri_special_char_ratio = pds::ConnectionEvent::compute_uri_special_ratio("/index.html");
    ev.method_code = static_cast<float>(pds::HttpMethodCode::Get);
    ev.has_user_agent = 1.0f;
    ev.is_keepalive_reuse = 1.0f;
    ev.status_class = static_cast<float>(pds::StatusClass::Status2xx);
    ev.is_parse_error = 0.0f;
    ev.ip_requests_in_window = 3.0f;
    ev.ip_error_ratio = 0.0f;
    return ev;
}

pds::ConnectionEvent make_attack_event() {
    constexpr std::string_view uri = "/../../etc/passwd?a='%20OR%201=1";
    pds::ConnectionEvent ev{};
    ev.inter_arrival_ms = 4.0f;
    ev.header_read_ms = 0.5f;
    ev.body_read_ms = 0.0f;
    ev.bytes_received = 120.0f;
    ev.bytes_per_sec = 240000.0f;
    ev.uri_length = static_cast<float>(uri.size());
    ev.query_length = 13.0f;
    ev.header_count = 2.0f;
    ev.uri_special_char_ratio = pds::ConnectionEvent::compute_uri_special_ratio(uri);
    ev.method_code = static_cast<float>(pds::HttpMethodCode::Get);
    ev.has_user_agent = 0.0f;
    ev.is_keepalive_reuse = 0.0f;
    ev.status_class = 2.0f;
    ev.is_parse_error = 0.0f;
    ev.ip_requests_in_window = 100.0f;
    ev.ip_error_ratio = 0.95f;
    return ev;
}

} // namespace

TEST(PatternDetection, ConnectionPatternGuard_OffModeNoOp) {
    Heartstrings::ConnectionPatternGuard guard;
    EXPECT_EQ(guard.mode(), Heartstrings::PatternDetectionMode::Off);
    EXPECT_EQ(guard.tracked_ip_count(), 0u);

    const auto result = guard.evaluate_and_record("127.0.0.1", make_attack_event());
    EXPECT_FALSE(result.suspicious);
    EXPECT_FALSE(result.should_drop);
    EXPECT_EQ(result.event_count, 0u);
    EXPECT_EQ(guard.tracked_ip_count(), 0u);
}

TEST(PatternDetection, ConnectionPatternGuard_InvalidConfigRejected) {
    Heartstrings::ConnectionPatternGuard guard;
    const auto weights = pattern_weights_path();
    ASSERT_TRUE(std::filesystem::exists(weights)) << "Missing fixture: " << weights;

    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Shadow,
        weights.parent_path() / "does_not_exist.bin").has_value());

    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Shadow, weights, 0.0f).has_value());
    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Shadow, weights, -0.25f).has_value());
    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Shadow, weights, 1.0f).has_value());
    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Shadow, weights, 1.5f).has_value());

    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Shadow, weights, 0.5f, 0, 4).has_value());

    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Enforce, weights, 0.5f, 64, 0).has_value());
    EXPECT_FALSE(guard.configure(
        Heartstrings::PatternDetectionMode::Enforce, weights, 0.5f, 64, pds::kSeqLen + 1).has_value());
}

TEST(PatternDetection, ConnectionPatternGuard_BoundedLRUEviction) {
    Heartstrings::ConnectionPatternGuard guard;
    const auto weights = pattern_weights_path();
    ASSERT_TRUE(std::filesystem::exists(weights)) << "Missing fixture: " << weights;

    ASSERT_TRUE(guard.configure(
        Heartstrings::PatternDetectionMode::Shadow,
        weights,
        0.5f,
        3,
        4).has_value());

    const std::array<std::string, 5> ips = {
        "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"
    };
    for (const auto& ip : ips) {
        (void)guard.evaluate_and_record(ip, make_benign_event());
    }
    EXPECT_EQ(guard.tracked_ip_count(), 3u);
}

TEST(PatternDetection, ConnectionPatternGuard_BenignVsAttackScoring) {
    const auto weights = pattern_weights_path();
    ASSERT_TRUE(std::filesystem::exists(weights)) << "Missing fixture: " << weights;

    // Shadow mode checks
    {
        Heartstrings::ConnectionPatternGuard shadow_guard;
        ASSERT_TRUE(shadow_guard.configure(
            Heartstrings::PatternDetectionMode::Shadow,
            weights,
            0.5f,
            64,
            4).has_value());

        Heartstrings::PatternEvalResult benign_last{};
        for (int i = 0; i < 16; ++i) {
            benign_last = shadow_guard.evaluate_and_record("192.0.2.10", make_benign_event());
        }
        EXPECT_FALSE(benign_last.suspicious) << "score=" << benign_last.score;
        EXPECT_FALSE(benign_last.should_drop);

        Heartstrings::PatternEvalResult attack_last{};
        for (int i = 0; i < 16; ++i) {
            attack_last = shadow_guard.evaluate_and_record("198.51.100.20", make_attack_event());
        }
        EXPECT_TRUE(attack_last.suspicious) << "score=" << attack_last.score;
        EXPECT_FALSE(attack_last.should_drop);
    }

    // Enforce mode checks
    {
        Heartstrings::ConnectionPatternGuard enforce_guard;
        ASSERT_TRUE(enforce_guard.configure(
            Heartstrings::PatternDetectionMode::Enforce,
            weights,
            0.5f,
            64,
            4).has_value());

        Heartstrings::PatternEvalResult last{};
        for (int i = 0; i < 16; ++i) {
            last = enforce_guard.evaluate_and_record("198.51.100.30", make_attack_event());
            if (last.event_count < 4) {
                EXPECT_FALSE(last.should_drop);
            }
        }
        EXPECT_TRUE(last.suspicious) << "score=" << last.score;
        EXPECT_TRUE(last.should_drop) << "score=" << last.score << " events=" << last.event_count;
    }
}

TEST(PatternDetection, ConfigParser_PatternDetectionDirectives) {
    const auto weights = pattern_weights_path();
    ASSERT_TRUE(std::filesystem::exists(weights)) << "Missing fixture: " << weights;

    // Valid shadow config with all optional fields
    {
        const std::string text =
            "config main\n"
            ":: port=8080\n"
            ":: pattern_detection=shadow\n"
            ":: pattern_weights_file=\"" + weights.string() + "\"\n"
            ":: pattern_threshold=0.65\n"
            ":: pattern_max_tracked_ips=1024\n"
            ":: pattern_min_events_before_enforce=6\n"
            ":: rules( \"/\" => \"/index.html\" )\n"
            ":: econfig\n";
        const auto parsed = Heartstrings::ConfigParser::parse(text);
        ASSERT_TRUE(parsed.has_value()) << parsed.error();
        ASSERT_EQ(parsed->size(), 1u);
        const auto& cfg = (*parsed)[0];
        EXPECT_EQ(cfg.pattern_detection_mode, "shadow");
        EXPECT_EQ(cfg.pattern_weights_file, weights);
        ASSERT_TRUE(cfg.pattern_threshold.has_value());
        EXPECT_FLOAT_EQ(*cfg.pattern_threshold, 0.65f);
        ASSERT_TRUE(cfg.pattern_max_tracked_ips.has_value());
        EXPECT_EQ(*cfg.pattern_max_tracked_ips, 1024u);
        ASSERT_TRUE(cfg.pattern_min_events_before_enforce.has_value());
        EXPECT_EQ(*cfg.pattern_min_events_before_enforce, 6u);
    }

    // Valid enforce config
    {
        const std::string text =
            "config main\n"
            ":: port=8080\n"
            ":: pattern_detection=enforce\n"
            ":: pattern_weights_file=\"" + weights.string() + "\"\n"
            ":: rules( \"/\" => \"/index.html\" )\n"
            ":: econfig\n";
        const auto parsed = Heartstrings::ConfigParser::parse(text);
        ASSERT_TRUE(parsed.has_value()) << parsed.error();
        EXPECT_EQ((*parsed)[0].pattern_detection_mode, "enforce");
    }

    // Valid off config without weights file
    {
        const std::string text =
            "config main\n"
            ":: port=8080\n"
            ":: pattern_detection=off\n"
            ":: rules( \"/\" => \"/index.html\" )\n"
            ":: econfig\n";
        const auto parsed = Heartstrings::ConfigParser::parse(text);
        ASSERT_TRUE(parsed.has_value()) << parsed.error();
        EXPECT_EQ((*parsed)[0].pattern_detection_mode, "off");
    }

    // Invalid mode
    {
        const std::string text =
            "config main\n"
            ":: port=8080\n"
            ":: pattern_detection=block\n"
            ":: rules( \"/\" => \"/index.html\" )\n"
            ":: econfig\n";
        const auto parsed = Heartstrings::ConfigParser::parse(text);
        EXPECT_FALSE(parsed.has_value());
        EXPECT_NE(parsed.error().find("pattern_detection"), std::string::npos);
    }

    // Invalid threshold (1.5)
    {
        const std::string text =
            "config main\n"
            ":: port=8080\n"
            ":: pattern_detection=shadow\n"
            ":: pattern_weights_file=\"" + weights.string() + "\"\n"
            ":: pattern_threshold=1.5\n"
            ":: rules( \"/\" => \"/index.html\" )\n"
            ":: econfig\n";
        const auto parsed = Heartstrings::ConfigParser::parse(text);
        EXPECT_FALSE(parsed.has_value());
        EXPECT_NE(parsed.error().find("pattern_threshold"), std::string::npos);
    }

    // Missing pattern_weights_file when enabled
    {
        const std::string text =
            "config main\n"
            ":: port=8080\n"
            ":: pattern_detection=enforce\n"
            ":: rules( \"/\" => \"/index.html\" )\n"
            ":: econfig\n";
        const auto parsed = Heartstrings::ConfigParser::parse(text);
        EXPECT_FALSE(parsed.has_value());
        EXPECT_NE(parsed.error().find("pattern_weights_file"), std::string::npos);
    }

    // pattern_min_events_before_enforce = 0
    {
        const std::string text =
            "config main\n"
            ":: port=8080\n"
            ":: pattern_detection=enforce\n"
            ":: pattern_weights_file=\"" + weights.string() + "\"\n"
            ":: pattern_min_events_before_enforce=0\n"
            ":: rules( \"/\" => \"/index.html\" )\n"
            ":: econfig\n";
        const auto parsed = Heartstrings::ConfigParser::parse(text);
        EXPECT_FALSE(parsed.has_value());
        EXPECT_NE(parsed.error().find("pattern_min_events_before_enforce"), std::string::npos);
    }
}

TEST(PatternDetection, PortableServer_ShadowModeFlagsWithoutBlocking) {
    const auto weights = pattern_weights_path();
    ASSERT_TRUE(std::filesystem::exists(weights)) << "Missing fixture: " << weights;

    socket_native server(0);
    ASSERT_TRUE(server.set_metrics_route("/metrics").has_value());
    ASSERT_TRUE(server.configure_pattern_detection(
        Heartstrings::PatternDetectionMode::Shadow,
        weights,
        0.5f,
        Heartstrings::ConnectionPatternGuard::default_max_tracked_ips,
        4).has_value());
    ASSERT_TRUE(server.start().has_value());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const int port = server.port();
    const std::string attack_req =
        "GET /../../etc/passwd?a='%20OR%201=1 HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "\r\n";

    std::ostringstream captured_stderr;
    std::streambuf* old_cerr_buf = std::cerr.rdbuf(captured_stderr.rdbuf());
    struct CerrRestorer {
        std::streambuf* buf;
        ~CerrRestorer() { std::cerr.rdbuf(buf); }
    } restore_cerr{old_cerr_buf};

    constexpr int kBurstCount = 12;
    for (int i = 0; i < kBurstCount; ++i) {
        const std::string resp = send_http_request(port, attack_req);
        EXPECT_FALSE(resp.empty()) << "Request " << i << " was unexpectedly dropped in shadow mode";
        EXPECT_NE(resp.find("HTTP/1.1 "), std::string::npos)
            << "Request " << i << " did not receive an HTTP response";
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    const std::string metrics_req =
        "GET /metrics HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "\r\n";
    const std::string metrics_resp = send_http_request(port, metrics_req);

    server.stop();
    server_thread.join();

    const std::string warnings = captured_stderr.str();
    EXPECT_NE(warnings.find("[WARN] [PatternDetection:shadow]"), std::string::npos)
        << "Expected real-time shadow console warning on stderr, got: " << warnings;
    EXPECT_NE(warnings.find("127.0.0.1"), std::string::npos) << warnings;
    EXPECT_NE(warnings.find("score="), std::string::npos) << warnings;

    ASSERT_TRUE(run_result.has_value()) << run_result.error();
    ASSERT_NE(metrics_resp.find("HTTP/1.1 200 OK"), std::string::npos);

    std::uint64_t flagged = 0;
    std::uint64_t dropped = 999;
    ASSERT_TRUE(parse_prometheus_counter(metrics_resp, "heartstrings_pattern_flagged_total", flagged));
    ASSERT_TRUE(parse_prometheus_counter(metrics_resp, "heartstrings_pattern_dropped_total", dropped));
    EXPECT_GT(flagged, 0u) << metrics_resp;
    EXPECT_EQ(dropped, 0u) << metrics_resp;
}

TEST(PatternDetection, PortableServer_EnforceModeSilentlyDropsSuspiciousSocket) {
    const auto weights = pattern_weights_path();
    ASSERT_TRUE(std::filesystem::exists(weights)) << "Missing fixture: " << weights;

    socket_native server(0);
    ASSERT_TRUE(server.set_metrics_route("/metrics").has_value());
    ASSERT_TRUE(server.configure_pattern_detection(
        Heartstrings::PatternDetectionMode::Enforce,
        weights,
        0.5f,
        Heartstrings::ConnectionPatternGuard::default_max_tracked_ips,
        4).has_value());
    ASSERT_TRUE(server.start().has_value());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const int port = server.port();
    const std::string attack_req =
        "GET /../../etc/passwd?a='%20OR%201=1 HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "\r\n";

    std::ostringstream captured_stderr;
    std::streambuf* old_cerr_buf = std::cerr.rdbuf(captured_stderr.rdbuf());
    struct CerrRestorer {
        std::streambuf* buf;
        ~CerrRestorer() { std::cerr.rdbuf(buf); }
    } restore_cerr{old_cerr_buf};

    bool observed_silent_drop = false;
    for (int i = 0; i < 16; ++i) {
        bool got_clean_eof = false;
        const std::string resp = send_request_expecting_eof_capable(port, attack_req, got_clean_eof);
        if (resp.empty() && got_clean_eof) {
            observed_silent_drop = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    const std::string metrics_req =
        "GET /metrics HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Connection: close\r\n"
        "\r\n";
    const std::string metrics_resp = send_http_request(port, metrics_req);

    server.stop();
    server_thread.join();

    EXPECT_EQ(captured_stderr.str().find("[PatternDetection:shadow]"), std::string::npos);

    ASSERT_TRUE(run_result.has_value()) << run_result.error();
    EXPECT_TRUE(observed_silent_drop)
        << "Expected enforce mode to silently drop socket (EOF with 0 bytes)";
    ASSERT_NE(metrics_resp.find("HTTP/1.1 200 OK"), std::string::npos);

    std::uint64_t dropped = 0;
    ASSERT_TRUE(parse_prometheus_counter(metrics_resp, "heartstrings_pattern_dropped_total", dropped));
    EXPECT_GT(dropped, 0u) << metrics_resp;
}

TEST(PatternDetection, PortableServer_BenignTrafficUnaffectedInEnforceMode) {
    const auto weights = pattern_weights_path();
    ASSERT_TRUE(std::filesystem::exists(weights)) << "Missing fixture: " << weights;

    TempFile ok_file(".txt", "hello world\n");

    socket_native server(0);
    ASSERT_TRUE(server.File_Link("/ok", ok_file.path).has_value());
    ASSERT_TRUE(server.configure_pattern_detection(
        Heartstrings::PatternDetectionMode::Enforce,
        weights,
        0.5f,
        Heartstrings::ConnectionPatternGuard::default_max_tracked_ips,
        4).has_value());
    ASSERT_TRUE(server.start().has_value());

    std::expected<void, std::string> run_result;
    std::jthread server_thread([&] { run_result = server.run(); });

    const int port = server.port();
    const std::string benign_req =
        "GET /ok HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "User-Agent: Mozilla/5.0\r\n"
        "Connection: close\r\n"
        "\r\n";

    for (int i = 0; i < 8; ++i) {
        const std::string resp = send_http_request(port, benign_req);
        EXPECT_NE(resp.find("HTTP/1.1 200 OK"), std::string::npos)
            << "Benign request " << i << " failed: " << resp;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    const std::uint64_t dropped = server.pattern_dropped_count();

    server.stop();
    server_thread.join();

    ASSERT_TRUE(run_result.has_value()) << run_result.error();
    EXPECT_EQ(dropped, 0u);
}

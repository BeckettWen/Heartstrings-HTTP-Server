#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <optional>
#include <poll.h>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <netdb.h>
#include <netinet/in.h>
#include <span>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>
#include <unistd.h>
#include <arpa/inet.h>

#include <openssl/err.h>
#include <openssl/ssl.h>

#include "../Http_Handling/HttpParser.hpp"
#include "../Http_Handling/HttpSerializer.h"
#include "../Subsystems/AccessLogger.hpp"
#include "../Subsystems/ConnectionPatternGuard.hpp"
#include "../Subsystems/IPRateLimiter.hpp"
#include "ApplicationHandler.hpp"
#include "ConnectionMemoryBudget.hpp"

struct TLSConfiguration {
    int port = 0;
    std::string certificate_chain_file;
    std::string private_key_file;
    bool require_client_certificate = false;
    std::string client_ca_file;
    bool enable_post_quantum = true;
};

class socket_native {
private:
    static constexpr std::size_t maximum_request_size_ = 16 * 1024 * 1024;
    static constexpr std::size_t file_transfer_chunk_size_ = 64 * 1024;
    static constexpr std::size_t default_maximum_connections_ = 128;
    static constexpr std::size_t default_memory_budget_ = 512 * 1024 * 1024;
    static constexpr auto default_request_read_timeout_ = std::chrono::seconds(30);
    static constexpr auto default_tls_handshake_timeout_ = std::chrono::seconds(10);
    static constexpr auto default_shutdown_timeout_ = std::chrono::seconds(5);
    static constexpr auto keep_alive_idle_timeout_ = std::chrono::seconds(30);

    struct RequestTiming {
        float header_read_ms = 0.0f;
        float body_read_ms = 0.0f;
        std::size_t raw_bytes_received = 0;
        bool is_keepalive_reuse = false;
    };

    struct ClientWorker {
        std::shared_ptr<std::atomic<bool>> finished;
        std::jthread thread;
    };

    int requested_port_ = 0;
    std::string bind_address_;
    std::chrono::milliseconds request_read_timeout_ = default_request_read_timeout_;
    std::chrono::milliseconds tls_handshake_timeout_ = default_tls_handshake_timeout_;
    std::chrono::milliseconds shutdown_timeout_ = default_shutdown_timeout_;
    std::size_t maximum_connections_ = default_maximum_connections_;
    ConnectionMemoryBudget memory_budget_{default_memory_budget_};
    int bound_port_ = 0;
    int listener_socket_ = -1;
    int bound_tls_port_ = 0;
    int tls_listener_socket_ = -1;
    SSL_CTX* tls_context_ = nullptr;
    std::optional<TLSConfiguration> tls_configuration_;
    std::atomic<bool> stop_requested_ = false;
    std::atomic<std::size_t> active_connections_ = 0;
    std::atomic<std::size_t> worker_thread_count_ = 0;
    bool started_ = false;
    bool run_finished_ = false;
    ApplicationHandler application_handler_;
    IPRateLimiter ip_rate_limiter_;
    Heartstrings::AccessLogger access_logger_;
    Heartstrings::ConnectionPatternGuard pattern_guard_;
    bool security_headers_enabled_ = true;
    bool hsts_enabled_ = false;
    std::uint64_t hsts_max_age_ = 31536000;
    std::string health_route_;
    std::string metrics_route_;
    int redirect_https_port_ = 0;
    std::atomic<std::uint64_t> total_requests_ = 0;
    std::atomic<std::uint64_t> total_bytes_sent_ = 0;
    std::atomic<std::uint64_t> total_rate_limited_ = 0;
    std::atomic<std::uint64_t> total_pattern_flagged_ = 0;
    std::atomic<std::uint64_t> total_pattern_dropped_ = 0;
    std::atomic<std::uint64_t> status_2xx_ = 0;
    std::atomic<std::uint64_t> status_3xx_ = 0;
    std::atomic<std::uint64_t> status_4xx_ = 0;
    std::atomic<std::uint64_t> status_5xx_ = 0;
    std::unordered_set<std::string> trusted_proxies_;
    std::mutex clients_mutex_;
    std::unordered_set<int> active_sockets_;
    std::vector<ClientWorker> client_threads_;

    static std::string socket_error(std::string_view operation) {
        return std::string(operation) + ": " +
            std::error_code(errno, std::generic_category()).message();
    }

    static std::string sanitize_console_token(std::string_view value, std::size_t max_len = 200) {
        std::string out;
        out.reserve(std::min(value.size(), max_len) + 3);
        const std::size_t limit = std::min(value.size(), max_len);
        for (std::size_t i = 0; i < limit; ++i) {
            const unsigned char ch = static_cast<unsigned char>(value[i]);
            if (ch < 0x20 || ch == 0x7f) {
                out.push_back('?');
            } else {
                out.push_back(static_cast<char>(ch));
            }
        }
        if (value.size() > max_len) {
            out += "...";
        }
        return out;
    }

    void emit_shadow_pattern_warning(
        std::string_view client_ip,
        const Heartstrings::PatternEvalResult& eval,
        std::string_view detail) const {
        const auto now = std::chrono::system_clock::now();
        const std::time_t now_t = std::chrono::system_clock::to_time_t(now);
        std::tm utc_tm{};
        gmtime_r(&now_t, &utc_tm);

        std::ostringstream oss;
        oss << '[' << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ") << "] "
            << "[WARN] [PatternDetection:shadow] Suspicious connection from "
            << sanitize_console_token(client_ip, 64)
            << " (score=" << std::fixed << std::setprecision(4) << eval.score
            << ", threshold=" << std::fixed << std::setprecision(4) << pattern_guard_.threshold()
            << ", events=" << eval.event_count
            << ", " << detail << ')';

        static std::mutex console_warn_mutex;
        std::lock_guard lock(console_warn_mutex);
        std::cerr << oss.str() << '\n' << std::flush;
    }

    static std::string normalize_ip_address(std::string_view raw) {
        std::string trimmed = string_utils::trim_ows(raw);
        constexpr std::string_view ipv4_mapped_prefix = "::ffff:";
        if (trimmed.size() > ipv4_mapped_prefix.size() &&
            string_utils::to_lower(std::string_view(trimmed).substr(0, ipv4_mapped_prefix.size())) ==
                ipv4_mapped_prefix) {
            return trimmed.substr(ipv4_mapped_prefix.size());
        }
        return trimmed;
    }

    static std::string format_peer_address(const sockaddr_storage& storage) {
        char ip_buffer[INET6_ADDRSTRLEN]{};
        if (storage.ss_family == AF_INET) {
            const auto& addr = reinterpret_cast<const sockaddr_in&>(storage);
            if (inet_ntop(AF_INET, &addr.sin_addr, ip_buffer, sizeof(ip_buffer)) != nullptr) {
                return ip_buffer;
            }
        } else if (storage.ss_family == AF_INET6) {
            const auto& addr = reinterpret_cast<const sockaddr_in6&>(storage);
            if (inet_ntop(AF_INET6, &addr.sin6_addr, ip_buffer, sizeof(ip_buffer)) != nullptr) {
                return normalize_ip_address(ip_buffer);
            }
        }
        return "unknown";
    }

    static std::expected<int, std::string> bind_listener_socket(
        int family,
        const sockaddr* address,
        socklen_t address_length,
        bool dual_stack,
        int& actual_port) {
        const int descriptor = ::socket(family, SOCK_STREAM, 0);
        if (descriptor == -1) return std::unexpected<std::string>(socket_error("socket"));

        int reuse_address = 1;
        (void)setsockopt(
            descriptor, SOL_SOCKET, SO_REUSEADDR, &reuse_address, sizeof(reuse_address));
        if (family == AF_INET6) {
            int v6_only = dual_stack ? 0 : 1;
            if (setsockopt(descriptor, IPPROTO_IPV6, IPV6_V6ONLY, &v6_only, sizeof(v6_only)) == -1) {
                const std::string error = socket_error("setsockopt IPV6_V6ONLY");
                close(descriptor);
                return std::unexpected<std::string>(error);
            }
        }

        if (bind(descriptor, address, address_length) == -1 ||
            listen(descriptor, SOMAXCONN) == -1) {
            const std::string error = socket_error("bind/listen");
            close(descriptor);
            return std::unexpected<std::string>(error);
        }

        const int flags = fcntl(descriptor, F_GETFL, 0);
        if (flags == -1 || fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == -1) {
            const std::string error = socket_error("set listener non-blocking");
            close(descriptor);
            return std::unexpected<std::string>(error);
        }

        sockaddr_storage bound_address{};
        socklen_t bound_length = sizeof(bound_address);
        if (getsockname(
                descriptor, reinterpret_cast<sockaddr*>(&bound_address), &bound_length) == -1) {
            const std::string error = socket_error("getsockname");
            close(descriptor);
            return std::unexpected<std::string>(error);
        }
        if (bound_address.ss_family == AF_INET6) {
            actual_port = ntohs(reinterpret_cast<const sockaddr_in6&>(bound_address).sin6_port);
        } else {
            actual_port = ntohs(reinterpret_cast<const sockaddr_in&>(bound_address).sin_port);
        }
        return descriptor;
    }

    static std::expected<int, std::string> create_listener(
        const std::string& bind_address, int port, int& actual_port) {
        if (bind_address.empty()) {
            sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_addr = in6addr_any;
            addr6.sin6_port = htons(static_cast<std::uint16_t>(port));
            if (auto v6 = bind_listener_socket(
                    AF_INET6, reinterpret_cast<const sockaddr*>(&addr6), sizeof(addr6),
                    true, actual_port)) {
                return *v6;
            }

            sockaddr_in addr4{};
            addr4.sin_family = AF_INET;
            addr4.sin_addr.s_addr = htonl(INADDR_ANY);
            addr4.sin_port = htons(static_cast<std::uint16_t>(port));
            return bind_listener_socket(
                AF_INET, reinterpret_cast<const sockaddr*>(&addr4), sizeof(addr4),
                false, actual_port);
        }

        addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICHOST | AI_PASSIVE;
        const std::string port_str = std::to_string(port);
        addrinfo* resolved = nullptr;
        const int gai = getaddrinfo(bind_address.c_str(), port_str.c_str(), &hints, &resolved);
        if (gai != 0 || resolved == nullptr) {
            return std::unexpected<std::string>(
                "Invalid bind address '" + bind_address + "': " + gai_strerror(gai));
        }

        const bool dual_stack = (bind_address == "::");
        auto result = bind_listener_socket(
            resolved->ai_family,
            resolved->ai_addr,
            static_cast<socklen_t>(resolved->ai_addrlen),
            dual_stack,
            actual_port);
        freeaddrinfo(resolved);
        return result;
    }

    static std::expected<SSL_CTX*, std::string> create_tls_context(
        const TLSConfiguration& configuration) {
        SSL_CTX* context = SSL_CTX_new(TLS_server_method());
        if (context == nullptr) {
            return std::unexpected<std::string>("Could not create TLS context");
        }
        if (SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1) {
            SSL_CTX_free(context);
            return std::unexpected<std::string>("Could not set minimum TLS version");
        }
        if (SSL_CTX_use_certificate_chain_file(
                context, configuration.certificate_chain_file.c_str()) != 1 ||
            SSL_CTX_use_PrivateKey_file(
                context, configuration.private_key_file.c_str(), SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(context) != 1) {
            ERR_print_errors_fp(stderr);
            SSL_CTX_free(context);
            return std::unexpected<std::string>("Could not load TLS certificate and private key");
        }
        if (configuration.require_client_certificate) {
            if (SSL_CTX_load_verify_locations(
                    context, configuration.client_ca_file.c_str(), nullptr) != 1) {
                SSL_CTX_free(context);
                return std::unexpected<std::string>("Could not load client CA file");
            }
            STACK_OF(X509_NAME)* ca_list = SSL_load_client_CA_file(
                configuration.client_ca_file.c_str());
            if (ca_list != nullptr) {
                SSL_CTX_set_client_CA_list(context, ca_list);
            }
            SSL_CTX_set_verify(
                context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        }
        if (configuration.enable_post_quantum) {
            // Prefer hybrid post-quantum key exchange (OpenSSL 3.5+) with classical fallbacks.
            if (SSL_CTX_set1_groups_list(context, "X25519MLKEM768:X25519:P-256:P-384") != 1) {
                ERR_clear_error();
                SSL_CTX_set1_groups_list(context, "X25519:P-256:P-384");
            }
        } else {
            SSL_CTX_set1_groups_list(context, "X25519:P-256:P-384");
        }
        return context;
    }

    static bool has_token(std::string_view value, std::string_view token) {
        std::size_t begin = 0;
        while (begin <= value.size()) {
            const std::size_t end = value.find(',', begin);
            std::string part = string_utils::to_lower(
                string_utils::trim_ows(value.substr(
                    begin, end == std::string_view::npos ? value.size() - begin : end - begin)));
            if (part == token) return true;
            if (end == std::string_view::npos) break;
            begin = end + 1;
        }
        return false;
    }

    static bool request_allows_keep_alive(const HTTPRequest& request) {
        const auto connection = request.headers.find("connection");
        const std::string_view value = connection == request.headers.end()
            ? std::string_view{}
            : std::string_view(connection->second);
        if (request.version == "HTTP/1.1") return !has_token(value, "close");
        return request.version == "HTTP/1.0" && has_token(value, "keep-alive");
    }

    static bool wait_for_socket(int descriptor, short events, int timeout_ms) {
        pollfd event{descriptor, events, 0};
        while (true) {
            const int result = ::poll(&event, 1, timeout_ms);
            if (result > 0) return (event.revents & events) != 0;
            if (result == 0) return false;
            if (errno != EINTR) return false;
        }
    }

    enum class IoWaitDirection { None, Read, Write };

    ssize_t read_client(
        int descriptor,
        SSL* session,
        void* buffer,
        std::size_t size,
        std::optional<std::chrono::steady_clock::time_point> deadline,
        bool abort_on_stop = true) const {
        if (session == nullptr) return recv(descriptor, buffer, size, 0);
        while (true) {
            if (abort_on_stop && stop_requested_.load()) {
                errno = EAGAIN;
                return -1;
            }
            if (deadline && std::chrono::steady_clock::now() >= *deadline) {
                errno = EAGAIN;
                return -1;
            }
            const int result = SSL_read(
                session, buffer, static_cast<int>(std::min<std::size_t>(size, INT32_MAX)));
            if (result > 0) return result;
            const int ssl_error = SSL_get_error(session, result);
            if (ssl_error == SSL_ERROR_ZERO_RETURN) return 0;
            if (ssl_error == SSL_ERROR_SYSCALL && errno == EINTR) return -1;
            if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE) {
                int wait_ms = 250;
                if (deadline) {
                    const auto now = std::chrono::steady_clock::now();
                    if (now >= *deadline) {
                        errno = EAGAIN;
                        return -1;
                    }
                    const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                        *deadline - now).count();
                    wait_ms = static_cast<int>(std::clamp<long long>(rem, 1, 250));
                }
                const short events = ssl_error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
                if (wait_for_socket(descriptor, events, wait_ms)) continue;
                errno = EAGAIN;
                return -1;
            }
            if (ssl_error != SSL_ERROR_SYSCALL || (errno != EAGAIN && errno != EWOULDBLOCK)) {
                errno = EIO;
            }
            return -1;
        }
    }

    static ssize_t write_client(
        int descriptor,
        SSL* session,
        const void* buffer,
        std::size_t size,
        IoWaitDirection& wait_dir) {
        wait_dir = IoWaitDirection::None;
        if (session == nullptr) {
#if defined(MSG_NOSIGNAL)
            const ssize_t n = send(descriptor, buffer, size, MSG_NOSIGNAL);
#else
            const ssize_t n = send(descriptor, buffer, size, 0);
#endif
            if (n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                wait_dir = IoWaitDirection::Write;
            }
            return n;
        }
        const int result = SSL_write(
            session, buffer, static_cast<int>(std::min<std::size_t>(size, INT32_MAX)));
        if (result > 0) return result;
        const int ssl_error = SSL_get_error(session, result);
        if (ssl_error == SSL_ERROR_ZERO_RETURN) {
            errno = EPIPE;
            return -1;
        }
        if (ssl_error == SSL_ERROR_SYSCALL && errno == EINTR) return -1;
        if (ssl_error == SSL_ERROR_WANT_READ) {
            wait_dir = IoWaitDirection::Read;
            errno = EAGAIN;
            return -1;
        }
        if (ssl_error == SSL_ERROR_WANT_WRITE) {
            wait_dir = IoWaitDirection::Write;
            errno = EAGAIN;
            return -1;
        }
        if (ssl_error != SSL_ERROR_SYSCALL || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            errno = EIO;
        } else {
            wait_dir = IoWaitDirection::Write;
        }
        return -1;
    }

    bool send_all(int descriptor, SSL* session, const void* data, std::size_t size) const {
        const auto* bytes = static_cast<const std::uint8_t*>(data);
        std::size_t offset = 0;
        const auto write_deadline = std::chrono::steady_clock::now() +
            std::max(request_read_timeout_, std::chrono::milliseconds(30000));
        while (offset < size) {
            IoWaitDirection wait_dir = IoWaitDirection::None;
            const ssize_t written = write_client(
                descriptor, session, bytes + offset, size - offset, wait_dir);
            if (written > 0) {
                offset += static_cast<std::size_t>(written);
                continue;
            }
            if (written == -1 && errno == EINTR) continue;
            if (written == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= write_deadline) return false;
                const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                    write_deadline - now).count();
                const int wait_ms = static_cast<int>(std::clamp<long long>(remaining_ms, 1, 500));
                const short events = wait_dir == IoWaitDirection::Read ? POLLIN : POLLOUT;
                (void)wait_for_socket(descriptor, events, wait_ms);
                continue;
            }
            return false;
        }
        return true;
    }

    static httpresponse parser_error_response(HTTPParserError error) {
        httpSerializer serializer;
        const auto [status_code, reason] = serializer.findTextWithCode(error);
        return httpresponse{
            .statusCode = status_code,
            .statusReason = reason,
            .headers = {{"Content-Type", "text/plain; charset=utf-8"}},
            .body = reason
        };
    }

    static bool is_valid_redirect_host(std::string_view host) noexcept {
        if (host.empty() || host.size() > 255) return false;
        if (host.front() == '[') {
            if (host.back() != ']' || host.size() < 3) return false;
            for (std::size_t i = 1; i + 1 < host.size(); ++i) {
                const char ch = host[i];
                const bool valid =
                    (ch >= '0' && ch <= '9') ||
                    (ch >= 'a' && ch <= 'f') ||
                    (ch >= 'A' && ch <= 'F') ||
                    ch == ':' || ch == '.';
                if (!valid) return false;
            }
            return true;
        }
        for (const char ch : host) {
            const auto byte = static_cast<unsigned char>(ch);
            const bool valid =
                (byte >= '0' && byte <= '9') ||
                (byte >= 'A' && byte <= 'Z') ||
                (byte >= 'a' && byte <= 'z') ||
                ch == '-' || ch == '.';
            if (!valid) return false;
        }
        return true;
    }

    std::optional<std::string> resolve_forwarded_ip(std::string_view xff_value) const {
        // Walk right-to-left: skip trusted proxies and return the first untrusted hop.
        std::string_view remaining(xff_value);
        while (!remaining.empty()) {
            const std::size_t comma = remaining.rfind(',');
            const std::string_view token = (comma == std::string_view::npos)
                ? remaining
                : remaining.substr(comma + 1);
            const std::string candidate = normalize_ip_address(token);
            if (!candidate.empty() && !trusted_proxies_.contains(candidate)) {
                return candidate;
            }
            if (comma == std::string_view::npos) break;
            remaining = remaining.substr(0, comma);
        }
        return std::nullopt;
    }

    std::string effective_client_ip(
        const std::string& peer_ip, const HTTPRequest& request) const {
        if (trusted_proxies_.contains(peer_ip)) {
            if (const auto xff = request.headers.find("x-forwarded-for");
                xff != request.headers.end()) {
                if (auto resolved = resolve_forwarded_ip(xff->second)) {
                    return *resolved;
                }
            }
        }
        return peer_ip;
    }

    std::optional<std::string> effective_client_ip_from_raw(
        const std::string& peer_ip, std::span<const std::uint8_t> raw_bytes) const {
        if (!trusted_proxies_.contains(peer_ip)) {
            return peer_ip;
        }
        const std::size_t scan_limit = std::min(
            raw_bytes.size(), HTTPParser::default_maximum_header_size);
        const std::string_view text(
            reinterpret_cast<const char*>(raw_bytes.data()), scan_limit);
        std::size_t pos = text.find('\n');
        if (pos == std::string_view::npos) return std::nullopt;
        ++pos;
        std::string combined_xff;
        while (pos < text.size()) {
            const std::size_t nl = text.find('\n', pos);
            std::string_view line = (nl == std::string_view::npos)
                ? text.substr(pos)
                : text.substr(pos, nl - pos);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (line.empty()) break;
            const std::size_t colon = line.find(':');
            if (colon != std::string_view::npos &&
                string_utils::to_lower(line.substr(0, colon)) == "x-forwarded-for") {
                if (!combined_xff.empty()) combined_xff += ", ";
                combined_xff += line.substr(colon + 1);
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
        if (combined_xff.empty()) return std::nullopt;
        return resolve_forwarded_ip(combined_xff);
    }

    void apply_security_headers(httpresponse& response, bool use_tls) const {
        if (security_headers_enabled_) {
            response.headers.try_emplace("X-Content-Type-Options", "nosniff");
            response.headers.try_emplace("X-Frame-Options", "SAMEORIGIN");
            response.headers.try_emplace("Referrer-Policy", "strict-origin-when-cross-origin");
        }
        if (use_tls && hsts_enabled_) {
            response.headers.try_emplace(
                "Strict-Transport-Security", "max-age=" + std::to_string(hsts_max_age_));
        }
    }

    void record_telemetry(
        const std::string& client_ip,
        const HTTPRequest& request,
        int status_code,
        std::uint64_t bytes_sent,
        std::chrono::steady_clock::time_point started_at) {
        total_requests_.fetch_add(1, std::memory_order_relaxed);
        total_bytes_sent_.fetch_add(bytes_sent, std::memory_order_relaxed);
        if (status_code >= 200 && status_code < 300) status_2xx_.fetch_add(1, std::memory_order_relaxed);
        else if (status_code >= 300 && status_code < 400) status_3xx_.fetch_add(1, std::memory_order_relaxed);
        else if (status_code >= 400 && status_code < 500) status_4xx_.fetch_add(1, std::memory_order_relaxed);
        else if (status_code >= 500) status_5xx_.fetch_add(1, std::memory_order_relaxed);

        if (access_logger_.mode() != Heartstrings::AccessLogMode::Off) {
            const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - started_at).count();
            std::string ua;
            if (const auto it = request.headers.find("user-agent"); it != request.headers.end()) {
                ua = it->second;
            }
            access_logger_.record(Heartstrings::AccessLogEntry{
                .client_ip = client_ip,
                .method = request.method,
                .target = request.target,
                .http_version = request.version,
                .status_code = status_code,
                .bytes_sent = bytes_sent,
                .latency_ms = static_cast<double>(elapsed_us) / 1000.0,
                .user_agent = std::move(ua)
            });
        }
    }

    std::string build_metrics_payload() const {
        std::ostringstream oss;
        oss << "# TYPE heartstrings_active_connections gauge\n"
            << "heartstrings_active_connections " << active_connections_.load(std::memory_order_relaxed) << "\n"
            << "# TYPE heartstrings_requests_total counter\n"
            << "heartstrings_requests_total " << total_requests_.load(std::memory_order_relaxed) << "\n"
            << "# TYPE heartstrings_bytes_sent_total counter\n"
            << "heartstrings_bytes_sent_total " << total_bytes_sent_.load(std::memory_order_relaxed) << "\n"
            << "# TYPE heartstrings_rate_limited_total counter\n"
            << "heartstrings_rate_limited_total " << total_rate_limited_.load(std::memory_order_relaxed) << "\n"
            << "# TYPE heartstrings_pattern_flagged_total counter\n"
            << "heartstrings_pattern_flagged_total " << total_pattern_flagged_.load(std::memory_order_relaxed) << "\n"
            << "# TYPE heartstrings_pattern_dropped_total counter\n"
            << "heartstrings_pattern_dropped_total " << total_pattern_dropped_.load(std::memory_order_relaxed) << "\n"
            << "# TYPE heartstrings_responses_total counter\n"
            << "heartstrings_responses_total{class=\"2xx\"} " << status_2xx_.load(std::memory_order_relaxed) << "\n"
            << "heartstrings_responses_total{class=\"3xx\"} " << status_3xx_.load(std::memory_order_relaxed) << "\n"
            << "heartstrings_responses_total{class=\"4xx\"} " << status_4xx_.load(std::memory_order_relaxed) << "\n"
            << "heartstrings_responses_total{class=\"5xx\"} " << status_5xx_.load(std::memory_order_relaxed) << "\n";
        return oss.str();
    }

    static std::string strip_host_port(std::string_view raw_host) {
        std::string trimmed = string_utils::trim_ows(raw_host);
        if (trimmed.empty()) return "localhost";
        if (trimmed.front() == '[') {
            const std::size_t close = trimmed.find(']');
            return close == std::string::npos ? trimmed : trimmed.substr(0, close + 1);
        }
        const std::size_t colon = trimmed.find(':');
        return colon == std::string::npos ? trimmed : trimmed.substr(0, colon);
    }

    bool send_simple_response(
        int descriptor,
        SSL* session,
        bool use_tls,
        const std::string& client_ip,
        const HTTPRequest& request,
        httpresponse response,
        bool close_after_response,
        std::chrono::steady_clock::time_point started_at) {
        response.httpVersion = request.version;
        response.headers.insert_or_assign(
            "Connection", close_after_response ? "close" : "keep-alive");
        apply_security_headers(response, use_tls);
        httpSerializer serializer;
        if (!serializer.Serialize(response)) return false;
        const auto bytes = serializer.ReturnSerializedResult();
        const bool ok = send_all(descriptor, session, bytes.data(), bytes.size());
        record_telemetry(
            client_ip, request, response.statusCode,
            response.suppressBody ? 0 : response.body.size(), started_at);
        return ok;
    }

    static float method_to_code(std::string_view method) noexcept {
        if (method == "GET") return static_cast<float>(pds::HttpMethodCode::Get);
        if (method == "HEAD") return static_cast<float>(pds::HttpMethodCode::Head);
        if (method == "POST") return static_cast<float>(pds::HttpMethodCode::Post);
        if (method == "PUT" || method == "PATCH") return static_cast<float>(pds::HttpMethodCode::PutOrPatch);
        if (method == "DELETE") return static_cast<float>(pds::HttpMethodCode::Delete);
        if (method == "OPTIONS") return static_cast<float>(pds::HttpMethodCode::Options);
        return static_cast<float>(pds::HttpMethodCode::Other);
    }

    bool send_application_response(
        int descriptor,
        SSL* session,
        bool use_tls,
        const std::string& ip_address,
        const HTTPRequest& request,
        bool close_after_response,
        const RequestTiming& timing) {
        const auto started_at = std::chrono::steady_clock::now();
        const std::string rate_limit_ip = effective_client_ip(ip_address, request);
        const std::string_view req_path = [&]() {
            const std::size_t q = request.target.find('?');
            return q == std::string::npos
                ? std::string_view(request.target)
                : std::string_view(request.target).substr(0, q);
        }();

        if (!health_route_.empty() && req_path == health_route_ &&
            (request.method == "GET" || request.method == "HEAD")) {
            httpresponse response{
                .statusCode = 200,
                .statusReason = "OK",
                .headers = {
                    {"Content-Type", "application/json"},
                    {"Cache-Control", "no-store"}
                },
                .body = "{\"status\":\"ok\"}",
                .suppressBody = request.method == "HEAD"
            };
            return send_simple_response(
                descriptor, session, use_tls, rate_limit_ip, request,
                std::move(response), close_after_response, started_at);
        }

        if (!metrics_route_.empty() && req_path == metrics_route_ &&
            (request.method == "GET" || request.method == "HEAD")) {
            httpresponse response{
                .statusCode = 200,
                .statusReason = "OK",
                .headers = {
                    {"Content-Type", "text/plain; version=0.0.4; charset=utf-8"},
                    {"Cache-Control", "no-store"}
                },
                .body = build_metrics_payload(),
                .suppressBody = request.method == "HEAD"
            };
            return send_simple_response(
                descriptor, session, use_tls, rate_limit_ip, request,
                std::move(response), close_after_response, started_at);
        }

        if (!use_tls && redirect_https_port_ > 0) {
            std::string host = "localhost";
            if (const auto it = request.headers.find("host"); it != request.headers.end()) {
                host = strip_host_port(it->second);
                if (!is_valid_redirect_host(host)) {
                    httpresponse bad_host{
                        .statusCode = 400,
                        .statusReason = "Bad Request",
                        .headers = {{"Content-Type", "text/plain; charset=utf-8"}},
                        .body = "Invalid Host header",
                        .suppressBody = request.method == "HEAD"
                    };
                    (void)send_simple_response(
                        descriptor, session, use_tls, rate_limit_ip, request,
                        std::move(bad_host), true, started_at);
                    return false;
                }
            }
            const std::string_view target_path =
                (!request.target.empty() && request.target.front() == '/')
                ? std::string_view(request.target)
                : std::string_view("/");
            std::string location = "https://" + host;
            if (redirect_https_port_ != 443) {
                location += ":" + std::to_string(redirect_https_port_);
            }
            location.append(target_path.data(), target_path.size());
            httpresponse response{
                .statusCode = 308,
                .statusReason = "Permanent Redirect",
                .headers = {
                    {"Location", std::move(location)},
                    {"Content-Type", "text/plain; charset=utf-8"}
                },
                .body = "Permanent Redirect",
                .suppressBody = request.method == "HEAD"
            };
            return send_simple_response(
                descriptor, session, use_tls, rate_limit_ip, request,
                std::move(response), close_after_response, started_at);
        }

        const auto rate_reservation = ip_rate_limiter_.reserve_with_epoch(rate_limit_ip);
        if (!rate_reservation) {
            total_rate_limited_.fetch_add(1, std::memory_order_relaxed);
            httpresponse response{
                .statusCode = 429,
                .statusReason = "Too Many Requests",
                .headers = {
                    {"Content-Type", "text/plain; charset=utf-8"},
                    {"Retry-After", std::to_string(ip_rate_limiter_.window_duration_value().count())}
                },
                .body = "Too Many Requests",
                .suppressBody = request.method == "HEAD"
            };
            return send_simple_response(
                descriptor, session, use_tls, rate_limit_ip, request,
                std::move(response), close_after_response, started_at);
        }

        if (pattern_guard_.mode() != Heartstrings::PatternDetectionMode::Off) {
            const std::size_t q_pos = request.target.find('?');
            const std::size_t query_len = (q_pos == std::string::npos)
                ? 0
                : (request.target.size() - q_pos - 1);
            const float total_bytes = static_cast<float>(timing.raw_bytes_received);
            const float total_sec = std::max(
                (timing.header_read_ms + timing.body_read_ms) / 1000.0f, 0.0005f);
            pds::ConnectionEvent ev{};
            ev.inter_arrival_ms = 0.0f;
            ev.header_read_ms = timing.header_read_ms;
            ev.body_read_ms = timing.body_read_ms;
            ev.bytes_received = total_bytes;
            ev.bytes_per_sec = total_bytes / total_sec;
            ev.uri_length = static_cast<float>(req_path.size());
            ev.query_length = static_cast<float>(query_len);
            ev.header_count = static_cast<float>(request.headers.size());
            ev.uri_special_char_ratio = pds::ConnectionEvent::compute_uri_special_ratio(request.target);
            ev.method_code = method_to_code(request.method);
            ev.has_user_agent = request.headers.contains("user-agent") ? 1.0f : 0.0f;
            ev.is_keepalive_reuse = timing.is_keepalive_reuse ? 1.0f : 0.0f;
            ev.status_class = 0.0f;
            ev.is_parse_error = 0.0f;
            ev.ip_requests_in_window = 0.0f;
            ev.ip_error_ratio = 0.0f;

            const auto eval = pattern_guard_.evaluate_and_record(rate_limit_ip, ev);
            if (eval.suspicious) {
                total_pattern_flagged_.fetch_add(1, std::memory_order_relaxed);
                if (pattern_guard_.mode() == Heartstrings::PatternDetectionMode::Shadow) {
                    emit_shadow_pattern_warning(
                        rate_limit_ip,
                        eval,
                        "method=" + sanitize_console_token(request.method, 16) +
                        " target=" + sanitize_console_token(request.target));
                }
            }
            if (eval.should_drop) {
                total_pattern_dropped_.fetch_add(1, std::memory_order_relaxed);
                ip_rate_limiter_.release_reservation(rate_limit_ip, rate_reservation->epoch);
                return false;
            }
        }

        const std::size_t budget_limit = memory_budget_.limit();
        if (request.method == "POST" && application_handler_.is_post_quantum_request(request) &&
            (budget_limit < 10 * 1024 * 1024 ||
             request.body.size() > budget_limit - 10 * 1024 * 1024)) {
            ip_rate_limiter_.release_reservation(rate_limit_ip, rate_reservation->epoch);
            httpresponse response{
                .statusCode = 503,
                .statusReason = "Service Unavailable",
                .headers = {{"Content-Type", "text/plain; charset=utf-8"}},
                .body = "Memory budget exhausted",
                .suppressBody = request.method == "HEAD"
            };
            return send_simple_response(
                descriptor, session, use_tls, rate_limit_ip, request,
                std::move(response), close_after_response, started_at);
        }
        ApplicationResponse application_response = application_handler_.handle(request);
        httpresponse response = std::move(application_response.response);
        pattern_guard_.record_status(rate_limit_ip, response.statusCode);
        if (!IPRateLimiter::is_success_status(response.statusCode)) {
            ip_rate_limiter_.release_reservation(rate_limit_ip, rate_reservation->epoch);
        }
        response.httpVersion = request.version;
        response.headers.insert_or_assign(
            "Connection", close_after_response ? "close" : "keep-alive");
        apply_security_headers(response, use_tls);
        httpSerializer serializer;
        if (!serializer.Serialize(response)) return false;
        const auto response_bytes = serializer.ReturnSerializedResult();
        if (!send_all(descriptor, session, response_bytes.data(), response_bytes.size())) {
            return false;
        }

        if (!application_response.file) {
            record_telemetry(
                rate_limit_ip, request, response.statusCode,
                response.suppressBody ? 0 : response.body.size(), started_at);
            return true;
        }
        std::array<std::uint8_t, file_transfer_chunk_size_> chunk{};
        std::uint64_t file_offset = 0;
        const StreamedFileBody& file = *application_response.file;
        while (file_offset < file.size()) {
            const std::size_t amount = static_cast<std::size_t>(
                std::min<std::uint64_t>(file.size() - file_offset, chunk.size()));
            ssize_t bytes_read;
            do {
                bytes_read = pread(
                    file.descriptor(),
                    chunk.data(),
                    amount,
                    static_cast<off_t>(file.offset() + file_offset));
            } while (bytes_read == -1 && errno == EINTR);
            if (bytes_read <= 0 ||
                !send_all(descriptor, session, chunk.data(), static_cast<std::size_t>(bytes_read))) {
                return false;
            }
            file_offset += static_cast<std::uint64_t>(bytes_read);
        }
        record_telemetry(rate_limit_ip, request, response.statusCode, file_offset, started_at);
        return true;
    }

    bool complete_tls_handshake(int descriptor, SSL* session) {
        const int original_flags = fcntl(descriptor, F_GETFL, 0);
        if (original_flags == -1 ||
            fcntl(descriptor, F_SETFL, original_flags | O_NONBLOCK) == -1) {
            return false;
        }

        const auto deadline = std::chrono::steady_clock::now() + tls_handshake_timeout_;
        bool handshake_ok = false;

        while (!stop_requested_.load()) {
            const int result = SSL_accept(session);
            if (result == 1) {
                handshake_ok = true;
                break;
            }
            const int ssl_error = SSL_get_error(session, result);
            if (ssl_error != SSL_ERROR_WANT_READ && ssl_error != SSL_ERROR_WANT_WRITE) {
                break;
            }

            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                break;
            }
            const auto remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - now).count();
            const int wait_ms = static_cast<int>(
                std::clamp<long long>(remaining_ms, 1, 100));
            const short events = (ssl_error == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
            pollfd pfd{descriptor, events, 0};
            const int poll_res = ::poll(&pfd, 1, wait_ms);
            if (poll_res < 0 && errno != EINTR) {
                break;
            }
            if (poll_res > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                break;
            }
        }

        if (handshake_ok &&
            fcntl(descriptor, F_SETFL, original_flags & ~O_NONBLOCK) == -1) {
            return false;
        }
        return handshake_ok;
    }

    void reap_finished_threads() {
        std::erase_if(client_threads_, [](const ClientWorker& worker) {
            return worker.finished->load(std::memory_order_acquire);
        });
        worker_thread_count_.store(client_threads_.size(), std::memory_order_relaxed);
    }

    void serve_client(int descriptor, bool use_tls, const std::string& ip_address) {
        SSL* session = nullptr;
        if (use_tls) {
            session = SSL_new(tls_context_);
            if (session == nullptr || SSL_set_fd(session, descriptor) != 1 ||
                !complete_tls_handshake(descriptor, session)) {
                if (session != nullptr) SSL_free(session);
                close_and_forget_client(descriptor, false);
                return;
            }
        }

        timeval receive_timeout{1, 0};
        (void)setsockopt(
            descriptor, SOL_SOCKET, SO_RCVTIMEO, &receive_timeout, sizeof(receive_timeout));
        timeval send_timeout{1, 0};
        (void)setsockopt(
            descriptor, SOL_SOCKET, SO_SNDTIMEO, &send_timeout, sizeof(send_timeout));
        ConnectionMemoryBudget::Lease memory_lease = memory_budget_.register_connection();
        std::vector<std::uint8_t> request_bytes;
        std::size_t scanned_for_header_end = 0;
        std::optional<std::size_t> header_end;
        std::optional<std::size_t> expected_request_bytes;
        std::optional<std::chrono::steady_clock::time_point> request_started;
        std::optional<std::chrono::steady_clock::time_point> headers_completed_at;
        std::size_t requests_on_connection = 0;
        auto last_activity = std::chrono::steady_clock::now();
        std::array<std::uint8_t, 8192> read_buffer{};
        bool should_close = false;

        auto record_parse_error_pattern = [&](std::size_t raw_bytes, std::string_view reason) -> bool {
            if (pattern_guard_.mode() == Heartstrings::PatternDetectionMode::Off) {
                return false;
            }
            const auto client_ip = effective_client_ip_from_raw(ip_address, request_bytes);
            if (!client_ip) {
                return false;
            }
            const auto now = std::chrono::steady_clock::now();
            const float header_ms = request_started
                ? std::max(0.0f, std::chrono::duration<float, std::milli>(
                    headers_completed_at.value_or(now) - *request_started).count())
                : 0.0f;
            const float body_ms = headers_completed_at
                ? std::max(0.0f, std::chrono::duration<float, std::milli>(
                    now - *headers_completed_at).count())
                : 0.0f;
            const float total_bytes = static_cast<float>(raw_bytes);
            const float total_sec = std::max((header_ms + body_ms) / 1000.0f, 0.0005f);
            pds::ConnectionEvent ev{};
            ev.inter_arrival_ms = 0.0f;
            ev.header_read_ms = header_ms;
            ev.body_read_ms = body_ms;
            ev.bytes_received = total_bytes;
            ev.bytes_per_sec = total_bytes / total_sec;
            ev.has_user_agent = 0.0f;
            ev.is_keepalive_reuse = (requests_on_connection > 0) ? 1.0f : 0.0f;
            ev.status_class = static_cast<float>(pds::StatusClass::ParseErrorOrDropped);
            ev.is_parse_error = 1.0f;
            ev.ip_requests_in_window = 0.0f;
            ev.ip_error_ratio = 0.0f;
            const auto eval = pattern_guard_.evaluate_and_record(*client_ip, ev);
            if (eval.suspicious) {
                total_pattern_flagged_.fetch_add(1, std::memory_order_relaxed);
                if (pattern_guard_.mode() == Heartstrings::PatternDetectionMode::Shadow) {
                    emit_shadow_pattern_warning(
                        *client_ip,
                        eval,
                        "reason=" + sanitize_console_token(reason, 32));
                }
            }
            if (eval.should_drop) {
                total_pattern_dropped_.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
            return false;
        };

        auto peek_content_length_total = [](
            std::span<const std::uint8_t> buf, std::size_t hdr_end) -> std::optional<std::size_t> {
            std::string_view headers(
                reinterpret_cast<const char*>(buf.data()), hdr_end);
            std::size_t pos = headers.find("\r\n");
            if (pos == std::string_view::npos) return std::nullopt;
            pos += 2;
            std::optional<std::size_t> content_length;
            while (pos < hdr_end) {
                const std::size_t line_end = headers.find("\r\n", pos);
                if (line_end == std::string_view::npos || line_end == pos) break;
                const std::string_view line = headers.substr(pos, line_end - pos);
                pos = line_end + 2;
                const std::size_t colon = line.find(':');
                if (colon == std::string_view::npos) continue;
                const std::string name = string_utils::to_lower(line.substr(0, colon));
                if (name == "transfer-encoding") {
                    return std::nullopt; // Let full parser handle chunked framing.
                }
                if (name == "content-length") {
                    const std::string val = string_utils::trim_ows(line.substr(colon + 1));
                    std::size_t len = 0;
                    const auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), len);
                    if (ec != std::errc{} || end != val.data() + val.size()) {
                        return std::nullopt; // Let full parser reject malformed Content-Length.
                    }
                    if (content_length && *content_length != len) {
                        return std::nullopt; // Let full parser reject conflicting values.
                    }
                    content_length = len;
                }
            }
            if (!content_length) return hdr_end;
            if (*content_length > maximum_request_size_ || hdr_end > maximum_request_size_ - *content_length) {
                return std::nullopt; // Let full parser emit 413 immediately.
            }
            return hdr_end + *content_length;
        };

        while (!should_close) {
            if (stop_requested_.load() && request_bytes.empty()) {
                break;
            }
            if (!request_bytes.empty() && request_started &&
                std::chrono::steady_clock::now() - *request_started >= request_read_timeout_) {
                if (record_parse_error_pattern(request_bytes.size(), "request_timeout")) {
                    break;
                }
                httpresponse timeout_response{
                    .statusCode = 408,
                    .statusReason = "Request Timeout",
                    .headers = {{"Content-Type", "text/plain; charset=utf-8"}},
                    .body = "Request Timeout"
                };
                timeout_response.headers["Connection"] = "close";
                httpSerializer serializer;
                if (serializer.Serialize(timeout_response)) {
                    const auto response_bytes = serializer.ReturnSerializedResult();
                    (void)send_all(
                        descriptor, session, response_bytes.data(), response_bytes.size());
                }
                break;
            }
            if (request_bytes.empty() &&
                std::chrono::steady_clock::now() - last_activity >= keep_alive_idle_timeout_) {
                break;
            }

            if (!request_bytes.empty()) {
                if (!header_end) {
                    header_end = HTTPParser::find_header_end(request_bytes, scanned_for_header_end);
                    scanned_for_header_end = request_bytes.size();
                    if (header_end) {
                        headers_completed_at = std::chrono::steady_clock::now();
                        expected_request_bytes = peek_content_length_total(request_bytes, *header_end);
                    }
                }

                const bool ready_to_parse =
                    (!header_end && request_bytes.size() > HTTPParser::default_maximum_header_size) ||
                    (header_end &&
                     (!expected_request_bytes || request_bytes.size() >= *expected_request_bytes));

                if (ready_to_parse) {
                    HTTPParser parser{std::span<const std::uint8_t>(request_bytes)};
                    auto parsed = parser.parse();
                    if (parsed) {
                        const std::size_t consumed = parser.bytesConsumed();
                        const auto completed_at = std::chrono::steady_clock::now();
                        const float header_ms = (request_started && headers_completed_at)
                            ? std::max(0.0f, std::chrono::duration<float, std::milli>(
                                *headers_completed_at - *request_started).count())
                            : 0.0f;
                        const float body_ms = headers_completed_at
                            ? std::max(0.0f, std::chrono::duration<float, std::milli>(
                                completed_at - *headers_completed_at).count())
                            : 0.0f;
                        const RequestTiming timing{
                            .header_read_ms = header_ms,
                            .body_read_ms = body_ms,
                            .raw_bytes_received = consumed,
                            .is_keepalive_reuse = (requests_on_connection > 0),
                        };
                        ++requests_on_connection;
                        const bool close_after_response =
                            stop_requested_.load() || !request_allows_keep_alive(*parsed);
                        if (!send_application_response(
                                descriptor, session, use_tls, ip_address, *parsed, close_after_response, timing)) {
                            break;
                        }
                        request_bytes.erase(
                            request_bytes.begin(),
                            request_bytes.begin() + static_cast<std::ptrdiff_t>(consumed));
                        if (request_bytes.empty() && request_bytes.capacity() > 65536) {
                            std::vector<std::uint8_t>().swap(request_bytes);
                        }
                        memory_lease.release(consumed);
                        scanned_for_header_end = 0;
                        header_end.reset();
                        headers_completed_at.reset();
                        expected_request_bytes.reset();
                        request_started = request_bytes.empty()
                            ? std::nullopt
                            : std::optional(std::chrono::steady_clock::now());
                        last_activity = std::chrono::steady_clock::now();
                        should_close = close_after_response;
                        continue;
                    }
                    if (parsed.error() != HTTPParserError::UnexpectedEOF) {
                        if (record_parse_error_pattern(request_bytes.size(), "parse_error")) {
                            break;
                        }
                        httpresponse response = parser_error_response(parsed.error());
                        response.headers["Connection"] = "close";
                        httpSerializer serializer;
                        if (serializer.Serialize(response)) {
                            const auto response_bytes = serializer.ReturnSerializedResult();
                            (void)send_all(
                                descriptor, session, response_bytes.data(), response_bytes.size());
                        }
                        break;
                    }
                }
            }

            const auto read_deadline = request_started
                ? std::optional(*request_started + request_read_timeout_)
                : std::optional(last_activity + keep_alive_idle_timeout_);
            const ssize_t bytes_read = read_client(
                descriptor, session, read_buffer.data(), read_buffer.size(), read_deadline,
                request_bytes.empty());
            if (bytes_read > 0) {
                if (request_bytes.empty()) request_started = std::chrono::steady_clock::now();
                const auto read_count = static_cast<std::size_t>(bytes_read);
                const bool exceeds_request_limit =
                    request_bytes.size() + read_count > maximum_request_size_;
                const bool reserved = !exceeds_request_limit && memory_lease.try_reserve(read_count);
                if (exceeds_request_limit || !reserved) {
                    if (exceeds_request_limit &&
                        record_parse_error_pattern(request_bytes.size() + read_count, "request_too_large")) {
                        break;
                    }
                    httpresponse response{
                        .statusCode = exceeds_request_limit ? 413 : 503,
                        .statusReason = exceeds_request_limit
                            ? "Payload Too Large"
                            : "Service Unavailable",
                        .headers = {{"Content-Type", "text/plain; charset=utf-8"}},
                        .body = exceeds_request_limit
                            ? "Payload Too Large"
                            : "Memory budget exhausted"
                    };
                    response.headers["Connection"] = "close";
                    httpSerializer serializer;
                    if (serializer.Serialize(response)) {
                        const auto response_bytes = serializer.ReturnSerializedResult();
                        (void)send_all(
                            descriptor, session, response_bytes.data(), response_bytes.size());
                    }
                    break;
                }
                request_bytes.insert(
                    request_bytes.end(), read_buffer.begin(),
                    read_buffer.begin() + bytes_read);
                last_activity = std::chrono::steady_clock::now();
                continue;
            }
            if (bytes_read == 0) break;
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }

        if (session != nullptr) {
            (void)SSL_shutdown(session);
            SSL_free(session);
        }
        close_and_forget_client(descriptor, true);
    }

    void close_and_forget_client(int descriptor, bool send_shutdown) {
        {
            std::lock_guard lock(clients_mutex_);
            active_sockets_.erase(descriptor);
        }
        if (send_shutdown) {
            shutdown(descriptor, SHUT_RDWR);
        }
        close(descriptor);
        active_connections_.fetch_sub(1);
    }

    void accept_clients(int listener, bool use_tls) {
        while (!stop_requested_.load()) {
            sockaddr_storage client_address{};
            socklen_t address_length = sizeof(client_address);
            const int descriptor = accept(
                listener, reinterpret_cast<sockaddr*>(&client_address), &address_length);
            if (descriptor == -1) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                return;
            }
            // Some POSIX systems inherit the listener's non-blocking flag.
            // Client threads expect blocking sockets after the TLS handshake.
            const int client_flags = fcntl(descriptor, F_GETFL, 0);
            if (client_flags == -1 ||
                fcntl(descriptor, F_SETFL, client_flags & ~O_NONBLOCK) == -1) {
                close(descriptor);
                continue;
            }
#if defined(SO_NOSIGPIPE)
            int no_sigpipe = 1;
            (void)setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe));
#endif
            reap_finished_threads();
            const std::size_t active = active_connections_.fetch_add(1);
            if (active >= maximum_connections_) {
                active_connections_.fetch_sub(1);
                close(descriptor);
                continue;
            }
            {
                std::lock_guard lock(clients_mutex_);
                active_sockets_.insert(descriptor);
            }
            struct AcceptRollbackGuard {
                socket_native* self;
                int fd;
                bool active = true;
                ~AcceptRollbackGuard() {
                    if (active) {
                        self->close_and_forget_client(fd, false);
                    }
                }
            } rollback_guard{this, descriptor, true};

            const std::string ip_address = format_peer_address(client_address);
            auto finished = std::make_shared<std::atomic<bool>>(false);
            client_threads_.reserve(client_threads_.size() + 1);
            std::jthread worker([this, descriptor, use_tls, ip_address, finished] {
                struct FinishGuard {
                    std::shared_ptr<std::atomic<bool>> flag;
                    ~FinishGuard() { flag->store(true, std::memory_order_release); }
                } guard{finished};
                serve_client(descriptor, use_tls, ip_address);
            });
            rollback_guard.active = false;
            client_threads_.push_back(ClientWorker{
                .finished = std::move(finished),
                .thread = std::move(worker)
            });
            worker_thread_count_.store(client_threads_.size(), std::memory_order_relaxed);
        }
    }

public:
    static constexpr int disabled_port = -1;

    explicit socket_native(int port) : requested_port_(port) {}

    socket_native(int port, std::chrono::milliseconds request_read_timeout)
        : requested_port_(port), request_read_timeout_(request_read_timeout) {}

    socket_native(const socket_native&) = delete;
    socket_native& operator=(const socket_native&) = delete;

    ~socket_native() {
        stop();
        {
            std::lock_guard lock(clients_mutex_);
            for (const int descriptor : active_sockets_) {
                shutdown(descriptor, SHUT_RDWR);
            }
        }
        client_threads_.clear();
        worker_thread_count_.store(0, std::memory_order_relaxed);
        if (listener_socket_ >= 0) close(listener_socket_);
        if (tls_listener_socket_ >= 0) close(tls_listener_socket_);
        if (tls_context_ != nullptr) SSL_CTX_free(tls_context_);
    }

    std::expected<void, std::string> enable_tls(TLSConfiguration configuration) {
        if (started_) return std::unexpected<std::string>("TLS must be configured before start()");
        if (configuration.port < 0 || configuration.port > 65535) {
            return std::unexpected<std::string>("TLS port must be between 0 and 65535");
        }
        if (configuration.certificate_chain_file.empty() ||
            configuration.private_key_file.empty()) {
            return std::unexpected<std::string>("TLS requires a certificate chain and private key file");
        }
        if (configuration.require_client_certificate &&
            configuration.client_ca_file.empty()) {
            return std::unexpected<std::string>("Client certificate verification requires a CA file");
        }
        tls_configuration_ = std::move(configuration);
        return {};
    }

    std::expected<void, std::string> enable_post_quantum(
        std::filesystem::path module, std::string route, Heartstrings::EncryptedHandler handler) {
        if (started_) return std::unexpected<std::string>("Post-quantum module must be configured before start()");
        return application_handler_.enable_post_quantum(std::move(module), std::move(route), std::move(handler));
    }

    std::expected<std::vector<std::uint8_t>, std::string> post_quantum_configuration() const {
        return application_handler_.post_quantum_configuration();
    }

    std::expected<void, std::string> enable_foundationdb_crud(
        Heartstrings::FoundationDBConfig config) {
        if (started_) return std::unexpected<std::string>("FoundationDB CRUD must be configured before start()");
        return application_handler_.enable_foundationdb_crud(std::move(config));
    }

    std::expected<void, std::string> enable_script_crud(
        Heartstrings::ScriptCrudConfig config) {
        if (started_) return std::unexpected<std::string>("Script CRUD must be configured before start()");
        return application_handler_.enable_script_crud(std::move(config));
    }

    std::expected<void, std::string> set_maximum_connections(std::size_t limit) {
        if (started_) {
            return std::unexpected<std::string>(
                "Maximum connections must be configured before start()");
        }
        if (limit == 0) {
            return std::unexpected<std::string>("Maximum connections must be greater than zero");
        }
        maximum_connections_ = limit;
        return {};
    }

    std::expected<void, std::string> set_memory_budget(std::size_t bytes) {
        if (started_) {
            return std::unexpected<std::string>("Memory budget must be configured before start()");
        }
        if (bytes == 0 || !memory_budget_.set_limit(bytes)) {
            return std::unexpected<std::string>("Memory budget must be greater than zero");
        }
        return {};
    }

    std::expected<void, std::string> set_bind_address(std::string address) {
        if (started_) {
            return std::unexpected<std::string>("Bind address must be configured before start()");
        }
        bind_address_ = std::move(address);
        return {};
    }

    std::expected<void, std::string> set_shutdown_timeout(std::chrono::milliseconds timeout) {
        if (started_) {
            return std::unexpected<std::string>("Shutdown timeout must be configured before start()");
        }
        if (timeout <= std::chrono::milliseconds::zero()) {
            return std::unexpected<std::string>("Shutdown timeout must be greater than zero");
        }
        shutdown_timeout_ = timeout;
        return {};
    }

    std::expected<void, std::string> set_rate_limit(std::size_t limit) {
        if (started_) {
            return std::unexpected<std::string>("Rate limit must be configured before start()");
        }
        return ip_rate_limiter_.set_rate_limit(limit);
    }

    std::expected<void, std::string> set_rate_limit_window(std::chrono::seconds window) {
        if (started_) {
            return std::unexpected<std::string>("Rate limit window must be configured before start()");
        }
        return ip_rate_limiter_.set_window_duration(window);
    }

    std::expected<void, std::string> set_rate_limit_max_tracked_ips(std::size_t max_ips) {
        if (started_) {
            return std::unexpected<std::string>("Rate limit max tracked IPs must be configured before start()");
        }
        return ip_rate_limiter_.set_max_tracked_ips(max_ips);
    }

    std::expected<void, std::string> set_trusted_proxies(const std::vector<std::string>& proxies) {
        if (started_) {
            return std::unexpected<std::string>("Trusted proxies must be configured before start()");
        }
        trusted_proxies_.clear();
        for (const auto& proxy : proxies) {
            const std::string normalized = normalize_ip_address(proxy);
            if (!normalized.empty()) trusted_proxies_.insert(normalized);
        }
        return {};
    }

    std::expected<void, std::string> set_access_log(
        Heartstrings::AccessLogMode mode,
        Heartstrings::AccessLogFormat format = Heartstrings::AccessLogFormat::Text,
        std::size_t memory_bytes = Heartstrings::InMemoryLogRing::default_capacity_bytes,
        std::filesystem::path file_path = {}) {
        if (started_) {
            return std::unexpected<std::string>("Access log must be configured before start()");
        }
        return access_logger_.configure(mode, format, memory_bytes, std::move(file_path));
    }

    std::expected<void, std::string> configure_pattern_detection(
        Heartstrings::PatternDetectionMode mode,
        const std::filesystem::path& weights_file,
        std::optional<float> threshold_override = std::nullopt,
        std::size_t max_tracked_ips = Heartstrings::ConnectionPatternGuard::default_max_tracked_ips,
        std::size_t min_events_before_enforce = Heartstrings::ConnectionPatternGuard::default_min_events_before_enforce) {
        if (started_) {
            return std::unexpected<std::string>(
                "Pattern detection must be configured before start()");
        }
        return pattern_guard_.configure(
            mode, weights_file, threshold_override, max_tracked_ips, min_events_before_enforce);
    }

    std::uint64_t pattern_flagged_count() const noexcept {
        return total_pattern_flagged_.load(std::memory_order_relaxed);
    }

    std::uint64_t pattern_dropped_count() const noexcept {
        return total_pattern_dropped_.load(std::memory_order_relaxed);
    }

    std::vector<std::string> snapshot_in_memory_logs() const {
        return access_logger_.snapshot_in_memory();
    }

    std::expected<void, std::string> set_security_headers(bool enabled) {
        if (started_) {
            return std::unexpected<std::string>("Security headers must be configured before start()");
        }
        security_headers_enabled_ = enabled;
        return {};
    }

    std::expected<void, std::string> set_hsts(bool enabled, std::uint64_t max_age = 31536000) {
        if (started_) {
            return std::unexpected<std::string>("HSTS must be configured before start()");
        }
        hsts_enabled_ = enabled;
        hsts_max_age_ = max_age;
        return {};
    }

    std::expected<void, std::string> set_cache_control(std::string value) {
        if (started_) {
            return std::unexpected<std::string>("Cache-Control must be configured before start()");
        }
        application_handler_.set_cache_control(std::move(value));
        return {};
    }

    std::expected<void, std::string> set_error_page(int status_code, std::filesystem::path file) {
        if (started_) {
            return std::unexpected<std::string>("Error pages must be configured before start()");
        }
        return application_handler_.set_error_page(status_code, std::move(file));
    }

    std::expected<void, std::string> set_health_route(std::string route) {
        if (started_) {
            return std::unexpected<std::string>("Health route must be configured before start()");
        }
        if (!route.empty() && route.front() != '/') {
            return std::unexpected<std::string>("Health route must start with '/'");
        }
        health_route_ = std::move(route);
        return {};
    }

    std::expected<void, std::string> set_metrics_route(std::string route) {
        if (started_) {
            return std::unexpected<std::string>("Metrics route must be configured before start()");
        }
        if (!route.empty() && route.front() != '/') {
            return std::unexpected<std::string>("Metrics route must start with '/'");
        }
        metrics_route_ = std::move(route);
        return {};
    }

    std::expected<void, std::string> set_redirect_https_port(int port) {
        if (started_) {
            return std::unexpected<std::string>("HTTPS redirect port must be configured before start()");
        }
        if (port < 0 || port > 65535) {
            return std::unexpected<std::string>("HTTPS redirect port must be between 0 and 65535");
        }
        redirect_https_port_ = port;
        return {};
    }

    std::expected<void, std::string> set_request_read_timeout(std::chrono::milliseconds timeout) {
        if (started_) {
            return std::unexpected<std::string>("Request read timeout must be configured before start()");
        }
        if (timeout <= std::chrono::milliseconds::zero()) {
            return std::unexpected<std::string>("Request read timeout must be greater than zero");
        }
        request_read_timeout_ = timeout;
        return {};
    }

    std::expected<void, std::string> set_tls_handshake_timeout(std::chrono::milliseconds timeout) {
        if (started_) {
            return std::unexpected<std::string>("TLS handshake timeout must be configured before start()");
        }
        if (timeout <= std::chrono::milliseconds::zero()) {
            return std::unexpected<std::string>("TLS handshake timeout must be greater than zero");
        }
        tls_handshake_timeout_ = timeout;
        return {};
    }

    std::expected<void, std::string> File_Link(
        std::string route, std::filesystem::path file) {
        return application_handler_.File_Link(std::move(route), std::move(file));
    }

    std::expected<void, std::string> File_Link(
        std::string host, std::string route, std::filesystem::path file) {
        return application_handler_.File_Link(std::move(host), std::move(route), std::move(file));
    }

    std::expected<void, std::string> Directory_Link(
        std::string route_prefix, std::filesystem::path directory) {
        return application_handler_.Directory_Link(std::move(route_prefix), std::move(directory));
    }

    std::expected<void, std::string> Directory_Link(
        std::string host, std::string route_prefix, std::filesystem::path directory) {
        return application_handler_.Directory_Link(
            std::move(host), std::move(route_prefix), std::move(directory));
    }

    std::expected<int, std::string> execute_script(
        const std::filesystem::path& script,
        Heartstrings::ScriptShell shell) {
        return application_handler_.execute_script(script, shell);
    }

    std::expected<void, std::string> start() {
        if (started_) return std::unexpected<std::string>("Server has already been started");
        if (requested_port_ != disabled_port &&
            (requested_port_ < 0 || requested_port_ > 65535)) {
            return std::unexpected<std::string>("Port must be between 0 and 65535");
        }
        if (requested_port_ == disabled_port && !tls_configuration_) {
            return std::unexpected<std::string>(
                "HTTP listener is disabled and TLS is not configured");
        }
        if (request_read_timeout_ <= std::chrono::milliseconds::zero()) {
            return std::unexpected<std::string>("Request read timeout must be greater than zero");
        }
        if (tls_handshake_timeout_ <= std::chrono::milliseconds::zero()) {
            return std::unexpected<std::string>("TLS handshake timeout must be greater than zero");
        }

        if (tls_configuration_) {
            auto context = create_tls_context(*tls_configuration_);
            if (!context) return std::unexpected<std::string>(context.error());
            tls_context_ = *context;
        }
        if (requested_port_ >= 0) {
            auto http_listener = create_listener(bind_address_, requested_port_, bound_port_);
            if (!http_listener) {
                if (tls_context_ != nullptr) {
                    SSL_CTX_free(tls_context_);
                    tls_context_ = nullptr;
                }
                return std::unexpected<std::string>(http_listener.error());
            }
            listener_socket_ = *http_listener;
        }

        if (tls_configuration_) {
            auto tls_listener = create_listener(bind_address_, tls_configuration_->port, bound_tls_port_);
            if (!tls_listener) {
                if (listener_socket_ >= 0) {
                    close(listener_socket_);
                    listener_socket_ = -1;
                }
                SSL_CTX_free(tls_context_);
                tls_context_ = nullptr;
                return std::unexpected<std::string>(tls_listener.error());
            }
            tls_listener_socket_ = *tls_listener;
        }
        stop_requested_.store(false);
        started_ = true;
        return {};
    }

    std::expected<void, std::string> run() {
        if (!started_) return std::unexpected<std::string>("Call start() before run()");
        if (run_finished_) return std::unexpected<std::string>("Server run loop can only run once");

        std::string run_error;
        while (!stop_requested_.load()) {
            reap_finished_threads();
            std::array<pollfd, 2> events{};
            nfds_t event_count = 0;
            if (listener_socket_ >= 0) {
                events[event_count++] = {listener_socket_, POLLIN, 0};
            }
            if (tls_listener_socket_ >= 0) {
                events[event_count++] = {tls_listener_socket_, POLLIN, 0};
            }
            const int result = ::poll(events.data(), event_count, 100);
            if (result == -1) {
                if (errno == EINTR) continue;
                run_error = socket_error("poll wait");
                break;
            }
            if (stop_requested_.load()) break;
            for (nfds_t index = 0; index < event_count; ++index) {
                if ((events[index].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    run_error = "poll listener event failed";
                    stop_requested_.store(true);
                    break;
                }
                if ((events[index].revents & POLLIN) == 0) continue;
                accept_clients(
                    events[index].fd, events[index].fd == tls_listener_socket_);
            }
            if (!run_error.empty()) break;
        }

        // Phase 1: Graceful drain — wait up to shutdown_timeout_ for in-flight requests to finish.
        const auto drain_deadline = std::chrono::steady_clock::now() + shutdown_timeout_;
        while (active_connections_.load() > 0 &&
               std::chrono::steady_clock::now() < drain_deadline) {
            reap_finished_threads();
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }

        // Phase 2: Force-close any connections still open past the grace deadline.
        {
            std::lock_guard lock(clients_mutex_);
            for (const int descriptor : active_sockets_) {
                shutdown(descriptor, SHUT_RDWR);
            }
        }
        client_threads_.clear();
        worker_thread_count_.store(0, std::memory_order_relaxed);
        run_finished_ = true;
        if (!run_error.empty()) return std::unexpected<std::string>(std::move(run_error));
        return {};
    }

    void stop() noexcept {
        stop_requested_.store(true);
        if (listener_socket_ >= 0) shutdown(listener_socket_, SHUT_RDWR);
        if (tls_listener_socket_ >= 0) shutdown(tls_listener_socket_, SHUT_RDWR);
    }

    int port() const noexcept { return bound_port_; }
    int https_port() const noexcept { return bound_tls_port_; }
    std::size_t worker_thread_count() const noexcept {
        return worker_thread_count_.load(std::memory_order_relaxed);
    }
};

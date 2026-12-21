#pragma once

#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unordered_map>
#include <utility>
#include <unistd.h>

#include "../Http_Handling/HttpParser.hpp"
#include "../Http_Handling/HttpSerializer.h"
#include "FoundationDBGateway.hpp"
#include "ScriptCrudGateway.hpp"
#include "ScriptExecution.hpp"
#include "PostQuantumGateway.hpp"

#if defined(__APPLE__)
extern "C" std::int32_t heartstrings_swift_prepare_file_response(
    const char* path,
    std::int32_t is_get_request,
    std::int32_t* descriptor_out,
    std::uint64_t* size_out,
    char* content_type_out,
    std::uint32_t content_type_capacity);
#endif

namespace Heartstrings {

inline std::string mime_type_for_path(const std::filesystem::path& file) {
    std::string extension = file.extension().string();
    for (char& character : extension) {
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    }

    static const std::unordered_map<std::string, std::string> types{
        {".avif", "image/avif"},
        {".css", "text/css; charset=utf-8"},
        {".csv", "text/csv; charset=utf-8"},
        {".gif", "image/gif"},
        {".htm", "text/html; charset=utf-8"},
        {".html", "text/html; charset=utf-8"},
        {".ico", "image/x-icon"},
        {".jpeg", "image/jpeg"},
        {".jpg", "image/jpeg"},
        {".js", "text/javascript; charset=utf-8"},
        {".json", "application/json"},
        {".map", "application/json"},
        {".mjs", "text/javascript; charset=utf-8"},
        {".mp3", "audio/mpeg"},
        {".mp4", "video/mp4"},
        {".ogg", "audio/ogg"},
        {".otf", "font/otf"},
        {".pdf", "application/pdf"},
        {".png", "image/png"},
        {".svg", "image/svg+xml"},
        {".ttf", "font/ttf"},
        {".txt", "text/plain; charset=utf-8"},
        {".wasm", "application/wasm"},
        {".wav", "audio/wav"},
        {".webm", "video/webm"},
        {".webp", "image/webp"},
        {".woff", "font/woff"},
        {".woff2", "font/woff2"},
        {".xml", "application/xml; charset=utf-8"}
    };
    const auto found = types.find(extension);
    return found == types.end() ? "application/octet-stream" : found->second;
}

} // namespace Heartstrings

class StreamedFileBody {
private:
    int descriptor_ = -1;
    std::uint64_t offset_ = 0;
    std::uint64_t size_ = 0;
    std::string expected_name_;

    void close_descriptor() noexcept {
        if (descriptor_ >= 0) ::close(descriptor_);
        descriptor_ = -1;
    }

public:
    StreamedFileBody(
        int descriptor,
        std::uint64_t size,
        std::string expected_name,
        std::uint64_t offset = 0)
        : descriptor_(descriptor),
          offset_(offset),
          size_(size),
          expected_name_(std::move(expected_name)) {}

    StreamedFileBody(const StreamedFileBody&) = delete;
    StreamedFileBody& operator=(const StreamedFileBody&) = delete;

    StreamedFileBody(StreamedFileBody&& other) noexcept
        : descriptor_(std::exchange(other.descriptor_, -1)),
          offset_(other.offset_),
          size_(other.size_),
          expected_name_(std::move(other.expected_name_)) {}

    StreamedFileBody& operator=(StreamedFileBody&& other) noexcept {
        if (this == &other) return *this;
        close_descriptor();
        descriptor_ = std::exchange(other.descriptor_, -1);
        offset_ = other.offset_;
        size_ = other.size_;
        expected_name_ = std::move(other.expected_name_);
        return *this;
    }

    ~StreamedFileBody() { close_descriptor(); }

    int descriptor() const noexcept { return descriptor_; }
    std::uint64_t offset() const noexcept { return offset_; }
    std::uint64_t size() const noexcept { return size_; }
    const std::string& expected_name() const noexcept { return expected_name_; }
};

struct ApplicationResponse {
    httpresponse response;
    std::optional<StreamedFileBody> file;
};

class Routing {
public:
    struct FileEntry {
        std::filesystem::path path;
        std::string expected_name;
    };

private:
    struct DirectoryEntry {
        std::string prefix;
        std::filesystem::path root_directory;
    };

    mutable std::shared_mutex mutex_;
    std::unordered_map<std::string, FileEntry> routes_;
    std::unordered_map<std::string, std::unordered_map<std::string, FileEntry>> host_routes_;
    std::vector<DirectoryEntry> dir_routes_;
    std::unordered_map<std::string, std::vector<DirectoryEntry>> host_dir_routes_;

    static std::string route_path(std::string_view request_target) {
        const std::size_t query_position = request_target.find('?');
        return std::string(request_target.substr(0, query_position));
    }

    static std::string normalize_route(std::string_view route) {
        std::string normalized(route);
        while (normalized.size() > 1 && normalized.back() == '/') {
            normalized.pop_back();
        }
        return normalized;
    }

    static bool is_safe_relative_subpath(std::string_view rel) {
        if (!rel.empty() && rel.front() == '/') {
            return false;
        }
        if (rel.find('\0') != std::string_view::npos ||
            rel.find('\\') != std::string_view::npos) {
            return false;
        }
        const std::string lower = string_utils::to_lower(rel);
        if (lower.find("%2e") != std::string::npos ||
            lower.find("%2f") != std::string::npos ||
            lower.find("%5c") != std::string::npos ||
            lower.find("%00") != std::string::npos) {
            return false;
        }

        std::size_t start = 0;
        while (start < rel.size()) {
            const std::size_t slash = rel.find('/', start);
            const std::string_view segment = (slash == std::string_view::npos)
                ? rel.substr(start)
                : rel.substr(start, slash - start);
            if (segment == "." || segment == "..") {
                return false;
            }
            if (slash == std::string_view::npos) break;
            start = slash + 1;
        }
        return true;
    }

    static bool is_within_root(
        const std::filesystem::path& canonical_root,
        const std::filesystem::path& canonical_candidate) {
        auto root_it = canonical_root.begin();
        auto cand_it = canonical_candidate.begin();
        for (; root_it != canonical_root.end(); ++root_it, ++cand_it) {
            if (cand_it == canonical_candidate.end() || *cand_it != *root_it) {
                return false;
            }
        }
        return cand_it != canonical_candidate.end();
    }

    static std::optional<std::string> percent_decode(std::string_view input) {
        std::string decoded;
        decoded.reserve(input.size());
        auto hex_val = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            return -1;
        };
        for (std::size_t i = 0; i < input.size(); ++i) {
            if (input[i] == '%') {
                if (i + 2 >= input.size()) return std::nullopt;
                const int hi = hex_val(input[i + 1]);
                const int lo = hex_val(input[i + 2]);
                if (hi < 0 || lo < 0) return std::nullopt;
                const char ch = static_cast<char>((hi << 4) | lo);
                if (ch == '\0' || ch == '/' || ch == '\\') return std::nullopt;
                decoded.push_back(ch);
                i += 2;
            } else {
                decoded.push_back(input[i]);
            }
        }
        return decoded;
    }

    static std::optional<FileEntry> resolve_from_directories(
        const std::vector<DirectoryEntry>& directories,
        std::string_view request_path) {
        const DirectoryEntry* best_match = nullptr;
        std::string best_relative;

        for (const auto& entry : directories) {
            std::string_view rel;
            bool matched = false;
            if (entry.prefix == "/") {
                if (!request_path.empty() && request_path.front() == '/') {
                    matched = true;
                    rel = request_path.substr(1);
                }
            } else if (request_path == entry.prefix) {
                matched = true;
                rel = "";
            } else if (request_path.size() > entry.prefix.size() &&
                       request_path.starts_with(entry.prefix) &&
                       request_path[entry.prefix.size()] == '/') {
                matched = true;
                rel = request_path.substr(entry.prefix.size() + 1);
            }

            if (matched && (!best_match || entry.prefix.size() > best_match->prefix.size())) {
                best_match = &entry;
                best_relative = std::string(rel);
            }
        }

        if (!best_match) return std::nullopt;
        while (!best_relative.empty() && best_relative.front() == '/') {
            best_relative.erase(best_relative.begin());
        }
        if (!is_safe_relative_subpath(best_relative)) return std::nullopt;
        auto decoded = percent_decode(best_relative);
        if (!decoded || !is_safe_relative_subpath(*decoded)) return std::nullopt;
        best_relative = std::move(*decoded);

        if (best_relative.empty() || best_relative.back() == '/') {
            best_relative += "index.html";
        }

        std::error_code ec;
        const auto& canonical_root = best_match->root_directory;

        const auto canonical_candidate =
            std::filesystem::weakly_canonical(canonical_root / best_relative, ec);
        if (ec || !is_within_root(canonical_root, canonical_candidate)) {
            return std::nullopt;
        }
        if (!std::filesystem::is_regular_file(canonical_candidate, ec) || ec) {
            return std::nullopt;
        }

        const std::string expected_name = canonical_candidate.filename().string();
        if (expected_name.empty()) return std::nullopt;
        return FileEntry{canonical_candidate, expected_name};
    }

    static std::string normalize_host(std::string_view raw_host) {
        std::string trimmed = string_utils::trim_ows(raw_host);
        if (trimmed.empty()) return {};

        std::string_view view(trimmed);
        if (view.front() == '[') {
            const std::size_t close_bracket = view.find(']');
            if (close_bracket != std::string_view::npos) {
                view = view.substr(0, close_bracket + 1);
            }
        } else {
            const std::size_t colon = view.find(':');
            if (colon != std::string_view::npos) {
                view = view.substr(0, colon);
            }
        }

        std::string normalized = string_utils::to_lower(view);
        while (!normalized.empty() && normalized.back() == '.') {
            normalized.pop_back();
        }
        return normalized;
    }

public:
    std::expected<void, std::string> set(std::string route, std::filesystem::path file) {
        if (route.empty() || route.front() != '/' ||
            route.find('?') != std::string::npos || route.find('#') != std::string::npos) {
            return std::unexpected<std::string>("Route must be an absolute URL path without a query or fragment");
        }
        const std::string expected_name = file.filename().string();
        if (expected_name.empty()) {
            return std::unexpected<std::string>("File path must include a filename");
        }

        std::unique_lock lock(mutex_);
        routes_.insert_or_assign(
            normalize_route(route), FileEntry{std::move(file), expected_name});
        return {};
    }

    std::expected<void, std::string> set_host_route(
        std::string host,
        std::string route,
        std::filesystem::path file) {
        if (host.empty()) {
            return set(std::move(route), std::move(file));
        }
        if (route.empty() || route.front() != '/' ||
            route.find('?') != std::string::npos || route.find('#') != std::string::npos) {
            return std::unexpected<std::string>("Route must be an absolute URL path without a query or fragment");
        }
        const std::string expected_name = file.filename().string();
        if (expected_name.empty()) {
            return std::unexpected<std::string>("File path must include a filename");
        }
        std::string normalized_host = normalize_host(host);
        if (normalized_host.empty()) {
            return std::unexpected<std::string>("Host must not be empty");
        }

        std::unique_lock lock(mutex_);
        host_routes_[std::move(normalized_host)].insert_or_assign(
            normalize_route(route), FileEntry{std::move(file), expected_name});
        return {};
    }

    std::expected<void, std::string> set_directory(
        std::string host,
        std::string route_prefix,
        std::filesystem::path directory) {
        if (route_prefix.empty() || route_prefix.front() != '/' ||
            route_prefix.find('?') != std::string::npos ||
            route_prefix.find('#') != std::string::npos) {
            return std::unexpected<std::string>("Route prefix must be an absolute URL path without a query or fragment");
        }
        if (directory.empty()) {
            return std::unexpected<std::string>("Directory path must not be empty");
        }
        const std::string normalized_prefix = normalize_route(route_prefix);
        std::string normalized_host;
        if (!host.empty()) {
            normalized_host = normalize_host(host);
            if (normalized_host.empty()) {
                return std::unexpected<std::string>("Host must not be whitespace-only");
            }
        }
        std::error_code ec;
        std::filesystem::path canonical_dir = std::filesystem::weakly_canonical(directory, ec);
        if (ec) {
            canonical_dir = std::move(directory);
        }

        std::unique_lock lock(mutex_);
        auto& target_list = [&]() -> std::vector<DirectoryEntry>& {
            if (normalized_host.empty()) return dir_routes_;
            return host_dir_routes_[normalized_host];
        }();
        for (auto& existing : target_list) {
            if (existing.prefix == normalized_prefix) {
                existing.root_directory = std::move(canonical_dir);
                return {};
            }
        }
        target_list.push_back(DirectoryEntry{
            .prefix = normalized_prefix,
            .root_directory = std::move(canonical_dir)
        });
        return {};
    }

    std::expected<FileEntry, std::string> retrieve_file(const HTTPRequest& request) const {
        const std::string raw_path = route_path(request.target);
        const std::string exact_path = normalize_route(raw_path);
        std::shared_lock lock(mutex_);

        if (!host_routes_.empty() || !host_dir_routes_.empty()) {
            if (const auto host_header = request.headers.find("host");
                host_header != request.headers.end()) {
                const std::string host = normalize_host(host_header->second);
                if (const auto host_it = host_routes_.find(host); host_it != host_routes_.end()) {
                    if (const auto route_it = host_it->second.find(exact_path);
                        route_it != host_it->second.end()) {
                        return route_it->second;
                    }
                }
                if (const auto dir_it = host_dir_routes_.find(host); dir_it != host_dir_routes_.end()) {
                    if (auto found = resolve_from_directories(dir_it->second, raw_path)) {
                        return *found;
                    }
                }
            }
        }

        if (const auto route = routes_.find(exact_path); route != routes_.end()) {
            return route->second;
        }
        if (!dir_routes_.empty()) {
            if (auto found = resolve_from_directories(dir_routes_, raw_path)) {
                return *found;
            }
        }
        return std::unexpected<std::string>("Route not found");
    }

    std::expected<std::filesystem::path, std::string> retrieve(const HTTPRequest& request) const {
        auto file = retrieve_file(request);
        if (!file) return std::unexpected<std::string>(file.error());
        return file->path;
    }
};

class ApplicationHandler {
private:
    Routing routing_;
    mutable std::shared_mutex post_quantum_mutex_;
    std::shared_ptr<PostQuantumGateway> post_quantum_;
    mutable std::shared_mutex crud_mutex_;
    std::shared_ptr<Heartstrings::FoundationDBGateway> fdb_gateway_;
    std::shared_ptr<Heartstrings::ScriptCrudGateway> script_crud_gateway_;
    mutable std::shared_mutex config_mutex_;
    std::string cache_control_;
    std::unordered_map<int, std::filesystem::path> error_pages_;

    static std::string content_type(const std::filesystem::path& file) {
        return Heartstrings::mime_type_for_path(file);
    }

    static std::string make_etag(const struct stat& st) {
        std::ostringstream oss;
        oss << "\"" << std::hex
            << static_cast<std::uint64_t>(st.st_mtime) << "-"
            << static_cast<std::uint64_t>(st.st_size) << "-"
            << static_cast<std::uint64_t>(st.st_ino) << "\"";
        return oss.str();
    }

    static std::optional<std::time_t> parse_http_date(std::string_view value) noexcept {
        // IMF-fixdate (RFC 9110): "Sun, 06 Nov 1994 08:49:37 GMT"
        if (value.size() != 29) return std::nullopt;
        if (value[3] != ',' || value[4] != ' ' || value[7] != ' ' || value[11] != ' ' ||
            value[16] != ' ' || value[19] != ':' || value[22] != ':' ||
            value.substr(25) != " GMT") {
            return std::nullopt;
        }

        static constexpr std::array<std::string_view, 7> days = {
            "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
        };
        const std::string_view dow = value.substr(0, 3);
        bool valid_dow = false;
        for (const auto d : days) {
            if (d == dow) {
                valid_dow = true;
                break;
            }
        }
        if (!valid_dow) return std::nullopt;

        static constexpr std::array<std::string_view, 12> months = {
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
        };
        const std::string_view mon_str = value.substr(8, 3);
        int month = 0;
        for (int i = 0; i < 12; ++i) {
            if (months[static_cast<std::size_t>(i)] == mon_str) {
                month = i + 1;
                break;
            }
        }
        if (month == 0) return std::nullopt;

        auto parse_digits = [](std::string_view s) noexcept -> std::optional<int> {
            int out = 0;
            for (const char ch : s) {
                if (ch < '0' || ch > '9') return std::nullopt;
                out = out * 10 + (ch - '0');
            }
            return out;
        };

        const auto day = parse_digits(value.substr(5, 2));
        const auto year = parse_digits(value.substr(12, 4));
        const auto hour = parse_digits(value.substr(17, 2));
        const auto minute = parse_digits(value.substr(20, 2));
        const auto second = parse_digits(value.substr(23, 2));
        if (!day || !year || !hour || !minute || !second) return std::nullopt;
        if (*year < 1970 || *day < 1 || *day > 31 ||
            *hour > 23 || *minute > 59 || *second > 60) {
            return std::nullopt;
        }

        const std::int64_t y = static_cast<std::int64_t>(*year) - (month <= 2 ? 1 : 0);
        const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
        const std::int64_t yoe = y - era * 400;
        const std::int64_t doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + *day - 1;
        const std::int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        const std::int64_t epoch_days = era * 146097 + doe - 719468;
        const std::int64_t total_seconds =
            epoch_days * 86400 +
            static_cast<std::int64_t>(*hour) * 3600 +
            static_cast<std::int64_t>(*minute) * 60 +
            static_cast<std::int64_t>(*second);
        return static_cast<std::time_t>(total_seconds);
    }

    static bool etag_matches(std::string_view if_none_match, std::string_view current_etag) {
        std::size_t pos = 0;
        while (pos <= if_none_match.size()) {
            const std::size_t comma = if_none_match.find(',', pos);
            std::string token = string_utils::trim_ows(
                comma == std::string_view::npos
                    ? if_none_match.substr(pos)
                    : if_none_match.substr(pos, comma - pos));
            if (token == "*") return true;
            if (token.starts_with("W/") || token.starts_with("w/")) {
                token = string_utils::trim_ows(std::string_view(token).substr(2));
            }
            if (token == current_etag) return true;
            if (comma == std::string_view::npos) break;
            pos = comma + 1;
        }
        return false;
    }

    enum class RangeStatus { None, Valid, Invalid };
    struct ByteRange {
        RangeStatus status = RangeStatus::None;
        std::uint64_t start = 0;
        std::uint64_t end = 0;
    };

    static ByteRange parse_byte_range(std::string_view header, std::uint64_t file_size) {
        const std::string trimmed = string_utils::trim_ows(header);
        if (trimmed.empty()) return {};
        if (!string_utils::to_lower(std::string_view(trimmed).substr(0, 6)).starts_with("bytes=")) {
            return {};
        }
        const std::string_view spec = std::string_view(trimmed).substr(6);
        if (spec.empty() || spec.find(',') != std::string_view::npos) {
            return {}; // Multi-range falls back to full 200 per RFC 9110.
        }
        const std::size_t dash = spec.find('-');
        if (dash == std::string_view::npos) {
            return ByteRange{.status = RangeStatus::Invalid};
        }
        const std::string_view start_str = spec.substr(0, dash);
        const std::string_view end_str = spec.substr(dash + 1);
        if (file_size == 0) {
            return ByteRange{.status = RangeStatus::Invalid};
        }
        auto parse_u64 = [](std::string_view s) -> std::optional<std::uint64_t> {
            if (s.empty()) return std::nullopt;
            std::uint64_t val = 0;
            const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), val);
            if (ec != std::errc{} || ptr != s.data() + s.size()) return std::nullopt;
            return val;
        };

        if (start_str.empty()) {
            // Suffix range: bytes=-N
            auto suffix = parse_u64(end_str);
            if (!suffix || *suffix == 0) return ByteRange{.status = RangeStatus::Invalid};
            const std::uint64_t length = std::min<std::uint64_t>(*suffix, file_size);
            return ByteRange{
                .status = RangeStatus::Valid,
                .start = file_size - length,
                .end = file_size - 1
            };
        }

        auto start = parse_u64(start_str);
        if (!start || *start >= file_size) {
            return ByteRange{.status = RangeStatus::Invalid};
        }
        if (end_str.empty()) {
            return ByteRange{
                .status = RangeStatus::Valid,
                .start = *start,
                .end = file_size - 1
            };
        }
        auto end = parse_u64(end_str);
        if (!end || *end < *start) {
            return ByteRange{.status = RangeStatus::Invalid};
        }
        return ByteRange{
            .status = RangeStatus::Valid,
            .start = *start,
            .end = std::min<std::uint64_t>(*end, file_size - 1)
        };
    }

    httpresponse custom_or_default_error(
        int status_code, std::string reason, std::string fallback_body) const {
        std::filesystem::path custom_path;
        {
            std::shared_lock lock(config_mutex_);
            if (const auto it = error_pages_.find(status_code); it != error_pages_.end()) {
                custom_path = it->second;
            }
        }
        if (!custom_path.empty()) {
            std::ifstream in(custom_path, std::ios::binary);
            if (in.is_open()) {
                std::ostringstream buf;
                buf << in.rdbuf();
                if (!in.bad()) {
                    return httpresponse{
                        .statusCode = status_code,
                        .statusReason = std::move(reason),
                        .headers = {{"Content-Type", Heartstrings::mime_type_for_path(custom_path)}},
                        .body = buf.str()
                    };
                }
            }
        }
        return error_response(status_code, std::move(reason), std::move(fallback_body));
    }

    static httpresponse error_response(int status_code, std::string reason, std::string body) {
        return httpresponse{
            .statusCode = status_code,
            .statusReason = std::move(reason),
            .headers = {{"Content-Type", "text/plain; charset=utf-8"}},
            .body = std::move(body)
        };
    }

#if defined(_WIN32)
    static bool is_safe_windows_path(std::string_view path) {
        return path.find_first_of("%!&|<>^()\"\r\n") == std::string_view::npos;
    }
#else
    static std::string quote_posix_path(std::string_view path) {
        std::string quoted = "'";
        for (const char character : path) {
            if (character == '\'') {
                quoted += "'\\''";
            } else {
                quoted += character;
            }
        }
        quoted += '\'';
        return quoted;
    }
#endif

public:
    std::expected<void, std::string> enable_post_quantum(
        std::filesystem::path module, std::string route, Heartstrings::EncryptedHandler handler) {
        auto gateway = PostQuantumGateway::create(module, std::move(route), std::move(handler));
        if (!gateway) return std::unexpected<std::string>(gateway.error());
        std::unique_lock lock(post_quantum_mutex_);
        if (post_quantum_) return std::unexpected<std::string>("Post-quantum module is already enabled");
        post_quantum_ = std::move(*gateway);
        return {};
    }

    std::expected<std::vector<std::uint8_t>, std::string> post_quantum_configuration() const {
        std::shared_lock lock(post_quantum_mutex_);
        if (!post_quantum_) return std::unexpected<std::string>("Post-quantum module is not enabled");
        return post_quantum_->configuration();
    }

    bool is_post_quantum_request(const HTTPRequest& request) const {
        std::shared_lock lock(post_quantum_mutex_);
        if (!post_quantum_) return false;
        const std::size_t query = request.target.find('?');
        return request.target.substr(0, query) == post_quantum_->route();
    }

    std::expected<void, std::string> enable_foundationdb_crud(
        Heartstrings::FoundationDBConfig config) {
        auto gateway = Heartstrings::FoundationDBGateway::create(std::move(config));
        if (!gateway) return std::unexpected<std::string>(gateway.error());
        std::unique_lock lock(crud_mutex_);
        if (fdb_gateway_) {
            return std::unexpected<std::string>("FoundationDB CRUD backend is already enabled");
        }
        fdb_gateway_ = std::move(*gateway);
        return {};
    }

    std::expected<void, std::string> enable_script_crud(
        Heartstrings::ScriptCrudConfig config) {
        auto gateway = Heartstrings::ScriptCrudGateway::create(std::move(config));
        if (!gateway) return std::unexpected<std::string>(gateway.error());
        std::unique_lock lock(crud_mutex_);
        if (script_crud_gateway_) {
            return std::unexpected<std::string>("Script CRUD backend is already enabled");
        }
        script_crud_gateway_ = std::move(*gateway);
        return {};
    }

    std::expected<void, std::string> File_Link(std::string route, std::filesystem::path file) {
        return routing_.set(std::move(route), std::move(file));
    }

    std::expected<void, std::string> File_Link(
        std::string host,
        std::string route,
        std::filesystem::path file) {
        return routing_.set_host_route(std::move(host), std::move(route), std::move(file));
    }

    std::expected<void, std::string> Directory_Link(
        std::string route_prefix,
        std::filesystem::path directory) {
        return routing_.set_directory({}, std::move(route_prefix), std::move(directory));
    }

    std::expected<void, std::string> Directory_Link(
        std::string host,
        std::string route_prefix,
        std::filesystem::path directory) {
        return routing_.set_directory(std::move(host), std::move(route_prefix), std::move(directory));
    }

    void set_cache_control(std::string value) {
        std::unique_lock lock(config_mutex_);
        cache_control_ = std::move(value);
    }

    std::expected<void, std::string> set_error_page(int status_code, std::filesystem::path file) {
        if (file.empty()) {
            return std::unexpected<std::string>("Error page path cannot be empty");
        }
        std::error_code ec;
        if (!std::filesystem::is_regular_file(file, ec) || ec) {
            return std::unexpected<std::string>(
                "Error page file does not exist: " + file.string());
        }
        std::unique_lock lock(config_mutex_);
        error_pages_[status_code] = std::move(file);
        return {};
    }

    std::expected<int, std::string> execute_script(
        const std::filesystem::path& script,
        Heartstrings::ScriptShell shell) const {
        if (script.empty() || script.string().find('\0') != std::string::npos) {
            return std::unexpected<std::string>("Script path must not be empty or contain NUL");
        }

        std::error_code filesystem_error;
        const auto resolved_script = std::filesystem::canonical(script, filesystem_error);
        if (filesystem_error || !std::filesystem::is_regular_file(resolved_script, filesystem_error) ||
            filesystem_error) {
            return std::unexpected<std::string>("Script must be an existing regular file");
        }

        std::string command;
#if defined(_WIN32)
        if (shell != Heartstrings::ScriptShell::PowerShell) {
            return std::unexpected<std::string>("Windows script execution requires PowerShell");
        }
        const std::string path = resolved_script.string();
        if (!is_safe_windows_path(path)) {
            return std::unexpected<std::string>("Script path contains unsupported Windows command characters");
        }
        command = "powershell.exe -NoProfile -NonInteractive -File \"" + path + "\"";
#else
        const std::string path = resolved_script.string();
        switch (shell) {
            case Heartstrings::ScriptShell::Bash:
                command = "/bin/bash -- " + quote_posix_path(path);
                break;
            case Heartstrings::ScriptShell::Zsh:
                command = "/bin/zsh -- " + quote_posix_path(path);
                break;
            case Heartstrings::ScriptShell::PowerShell:
                return std::unexpected<std::string>("PowerShell is only supported on Windows");
            default:
                return std::unexpected<std::string>("Unsupported script shell");
        }
#endif

        const int result = std::system(command.c_str());
        if (result == -1) {
            return std::unexpected<std::string>("Could not launch the script shell");
        }
        return result;
    }

    ApplicationResponse handle(const HTTPRequest& request) const {
        std::shared_ptr<PostQuantumGateway> gateway;
        {
            std::shared_lock lock(post_quantum_mutex_);
            if (post_quantum_) {
                const std::size_t query = request.target.find('?');
                if (request.target.substr(0, query) == post_quantum_->route()) gateway = post_quantum_;
            }
        }
        if (gateway) {
            if (request.method != "POST") {
                auto response = error_response(405, "Method Not Allowed", "Method Not Allowed");
                response.headers["Allow"] = "POST";
                response.suppressBody = request.method == "HEAD";
                return ApplicationResponse{.response = std::move(response)};
            }
            const auto content_type = request.headers.find("content-type");
            if (request.target != gateway->route() || content_type == request.headers.end() ||
                string_utils::to_lower(string_utils::trim_ows(content_type->second)) != "message/ohttp-req") {
                return ApplicationResponse{.response = error_response(400, "Bad Request", "Invalid encrypted request")};
            }
            auto encrypted = gateway->handle(request.body);
            if (!encrypted) return ApplicationResponse{.response = error_response(400, "Bad Request", "Invalid encrypted request")};
            return ApplicationResponse{.response = httpresponse{
                .statusCode = 200,
                .statusReason = "OK",
                .headers = {{"Content-Type", "message/ohttp-res"}, {"Cache-Control", "no-store"}},
                .body = std::string(encrypted->begin(), encrypted->end())
            }};
        }

        // Dynamic server-side CRUD routing (allowlisted preset scripts and/or FoundationDB)
        {
            std::shared_ptr<Heartstrings::ScriptCrudGateway> script_gw;
            std::shared_ptr<Heartstrings::FoundationDBGateway> fdb_gw;
            const std::size_t query = request.target.find('?');
            const std::string_view req_path = (query == std::string::npos)
                ? std::string_view(request.target)
                : std::string_view(request.target).substr(0, query);
            {
                std::shared_lock lock(crud_mutex_);
                if (script_crud_gateway_ && script_crud_gateway_->matches_path(req_path)) {
                    script_gw = script_crud_gateway_;
                } else if (fdb_gateway_ && fdb_gateway_->matches_path(req_path)) {
                    fdb_gw = fdb_gateway_;
                }
            }
            if (script_gw) {
                auto response = script_gw->handle(request);
                response.suppressBody = (request.method == "HEAD");
                return ApplicationResponse{.response = std::move(response)};
            }
            if (fdb_gw) {
                auto response = fdb_gw->handle(request);
                response.suppressBody = (request.method == "HEAD");
                return ApplicationResponse{.response = std::move(response)};
            }
        }

        if (request.method != "GET" && request.method != "HEAD") {
            auto response = error_response(405, "Method Not Allowed", "Method Not Allowed");
            response.headers["Allow"] = "GET, HEAD";
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        auto file_entry = routing_.retrieve_file(request);
        if (!file_entry) {
            auto response = custom_or_default_error(404, "Not Found", "Not Found");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        if (file_entry->expected_name != file_entry->path.filename().string()) {
            auto response = custom_or_default_error(404, "Not Found", "Linked file name is no longer available");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        std::string cache_control;
        {
            std::shared_lock lock(config_mutex_);
            cache_control = cache_control_;
        }

        std::string response_content_type;
        struct stat meta_stat{};
        bool has_meta_stat = false;
#if defined(__APPLE__)
        std::int32_t opened_descriptor = -1;
        std::uint64_t file_size = 0;
        std::array<char, 64> content_type_buffer{};
        const std::int32_t open_result = heartstrings_swift_prepare_file_response(
            file_entry->path.c_str(),
            request.method == "GET" ? 1 : 0,
            &opened_descriptor,
            &file_size,
            content_type_buffer.data(),
            static_cast<std::uint32_t>(content_type_buffer.size()));
        const int descriptor = opened_descriptor;
        if (open_result != 0) {
            if (open_result == 1 || open_result == 2) {
                auto response = custom_or_default_error(404, "Not Found", "Not Found");
                response.suppressBody = request.method == "HEAD";
                return ApplicationResponse{.response = std::move(response)};
            }
            const char* message = open_result == 4
                ? "File could not be inspected"
                : open_result == 3
                    ? "File could not be opened"
                    : "File response metadata could not be prepared";
            auto response = custom_or_default_error(500, "Internal Server Error", message);
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }
        if (descriptor >= 0) {
            if (::fstat(descriptor, &meta_stat) == 0 && S_ISREG(meta_stat.st_mode) && meta_stat.st_size >= 0) {
                has_meta_stat = true;
                file_size = static_cast<std::uint64_t>(meta_stat.st_size);
            }
        } else {
            has_meta_stat = (::stat(file_entry->path.c_str(), &meta_stat) == 0 && S_ISREG(meta_stat.st_mode));
        }
        response_content_type = content_type_buffer.data();
        if (response_content_type == "application/octet-stream") {
            response_content_type = content_type(file_entry->path);
        }
#else
        const int descriptor = ::open(file_entry->path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (descriptor == -1) {
            if (errno == ENOENT || errno == ENOTDIR) {
                auto response = custom_or_default_error(404, "Not Found", "Not Found");
                response.suppressBody = request.method == "HEAD";
                return ApplicationResponse{.response = std::move(response)};
            }
            auto response = custom_or_default_error(500, "Internal Server Error", "File could not be opened");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        if (::fstat(descriptor, &meta_stat) == -1) {
            ::close(descriptor);
            auto response = custom_or_default_error(500, "Internal Server Error", "File could not be inspected");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }
        if (!S_ISREG(meta_stat.st_mode) || meta_stat.st_size < 0) {
            ::close(descriptor);
            auto response = custom_or_default_error(404, "Not Found", "Not Found");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }
        has_meta_stat = true;
        const auto file_size = static_cast<std::uint64_t>(meta_stat.st_size);
        response_content_type = content_type(file_entry->path);
#endif

        std::string etag;
        std::string last_modified;
        if (has_meta_stat) {
            etag = make_etag(meta_stat);
            last_modified = format_http_date(meta_stat.st_mtime);

            bool not_modified = false;
            if (const auto inm = request.headers.find("if-none-match");
                inm != request.headers.end()) {
                not_modified = etag_matches(inm->second, etag);
            } else if (const auto ims = request.headers.find("if-modified-since");
                       ims != request.headers.end()) {
                const std::string trimmed_ims = string_utils::trim_ows(ims->second);
                if (const auto ims_time = parse_http_date(trimmed_ims)) {
                    not_modified = (meta_stat.st_mtime <= *ims_time);
                } else {
                    not_modified = (trimmed_ims == last_modified);
                }
            }
            if (not_modified) {
                if (descriptor >= 0) ::close(descriptor);
                httpresponse response{
                    .statusCode = 304,
                    .statusReason = "Not Modified",
                    .headers = {
                        {"ETag", std::move(etag)},
                        {"Last-Modified", std::move(last_modified)}
                    },
                    .suppressBody = true
                };
                if (!cache_control.empty()) {
                    response.headers["Cache-Control"] = std::move(cache_control);
                }
                return ApplicationResponse{.response = std::move(response)};
            }
        }
        std::uint64_t stream_offset = 0;
        std::uint64_t stream_length = file_size;
        int status_code = 200;
        std::string status_reason = "OK";
        std::string content_range;

        if (request.method == "GET") {
            if (const auto range_hdr = request.headers.find("range");
                range_hdr != request.headers.end()) {
                const ByteRange parsed_range = parse_byte_range(range_hdr->second, file_size);
                if (parsed_range.status == RangeStatus::Invalid) {
                    if (descriptor >= 0) ::close(descriptor);
                    httpresponse response{
                        .statusCode = 416,
                        .statusReason = "Range Not Satisfiable",
                        .headers = {
                            {"Content-Type", "text/plain; charset=utf-8"},
                            {"Content-Range", "bytes */" + std::to_string(file_size)}
                        },
                        .body = "Range Not Satisfiable"
                    };
                    return ApplicationResponse{.response = std::move(response)};
                }
                if (parsed_range.status == RangeStatus::Valid) {
                    status_code = 206;
                    status_reason = "Partial Content";
                    stream_offset = parsed_range.start;
                    stream_length = parsed_range.end - parsed_range.start + 1;
                    content_range = "bytes " + std::to_string(parsed_range.start) + "-" +
                        std::to_string(parsed_range.end) + "/" + std::to_string(file_size);
                }
            }
        }

        StreamedFileBody opened_file(
            descriptor, stream_length, std::move(file_entry->expected_name), stream_offset);
        httpresponse response{
            .statusCode = status_code,
            .statusReason = std::move(status_reason),
            .headers = {
                {"Content-Type", std::move(response_content_type)},
                {"Accept-Ranges", "bytes"}
            },
            .suppressBody = true,
            .contentLength = stream_length
        };
        if (!content_range.empty()) {
            response.headers["Content-Range"] = std::move(content_range);
        }
        if (!etag.empty()) response.headers["ETag"] = std::move(etag);
        if (!last_modified.empty()) response.headers["Last-Modified"] = std::move(last_modified);
        if (!cache_control.empty()) response.headers["Cache-Control"] = std::move(cache_control);

        std::optional<StreamedFileBody> file;
        if (request.method == "GET" && stream_length > 0) {
            file.emplace(std::move(opened_file));
        }
        return ApplicationResponse{
            .response = std::move(response),
            .file = std::move(file)
        };
    }
};

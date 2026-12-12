#pragma once

#include <array>
#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unordered_map>
#include <utility>
#include <unistd.h>

#include "../Http_Handling/HttpParser.hpp"
#include "../Http_Handling/HttpSerializer.h"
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

class StreamedFileBody {
private:
    int descriptor_ = -1;
    std::uint64_t size_ = 0;
    std::string expected_name_;

    void close_descriptor() noexcept {
        if (descriptor_ >= 0) ::close(descriptor_);
        descriptor_ = -1;
    }

public:
    StreamedFileBody(int descriptor, std::uint64_t size, std::string expected_name)
        : descriptor_(descriptor), size_(size), expected_name_(std::move(expected_name)) {}

    StreamedFileBody(const StreamedFileBody&) = delete;
    StreamedFileBody& operator=(const StreamedFileBody&) = delete;

    StreamedFileBody(StreamedFileBody&& other) noexcept
        : descriptor_(std::exchange(other.descriptor_, -1)),
          size_(other.size_),
          expected_name_(std::move(other.expected_name_)) {}

    StreamedFileBody& operator=(StreamedFileBody&& other) noexcept {
        if (this == &other) return *this;
        close_descriptor();
        descriptor_ = std::exchange(other.descriptor_, -1);
        size_ = other.size_;
        expected_name_ = std::move(other.expected_name_);
        return *this;
    }

    ~StreamedFileBody() { close_descriptor(); }

    int descriptor() const noexcept { return descriptor_; }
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
        if (!is_safe_relative_subpath(best_relative)) return std::nullopt;

        if (best_relative.empty() || best_relative.back() == '/') {
            best_relative += "index.html";
        }

        std::error_code ec;
        const auto canonical_root = std::filesystem::weakly_canonical(best_match->root_directory, ec);
        if (ec) return std::nullopt;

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

        std::unique_lock lock(mutex_);
        auto& target_list = [&]() -> std::vector<DirectoryEntry>& {
            if (host.empty()) return dir_routes_;
            return host_dir_routes_[normalize_host(host)];
        }();
        for (auto& existing : target_list) {
            if (existing.prefix == normalized_prefix) {
                existing.root_directory = std::move(directory);
                return {};
            }
        }
        target_list.push_back(DirectoryEntry{
            .prefix = normalized_prefix,
            .root_directory = std::move(directory)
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

#if !defined(__APPLE__)
    static std::string content_type(const std::filesystem::path& file) {
        std::string extension = file.extension().string();
        for (char& character : extension) {
            character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
        }

        static const std::unordered_map<std::string, std::string> types{
            {".css", "text/css; charset=utf-8"},
            {".htm", "text/html; charset=utf-8"},
            {".html", "text/html; charset=utf-8"},
            {".js", "text/javascript; charset=utf-8"},
            {".json", "application/json"},
            {".jpg", "image/jpeg"},
            {".jpeg", "image/jpeg"},
            {".png", "image/png"},
            {".svg", "image/svg+xml"},
            {".txt", "text/plain; charset=utf-8"}
        };
        const auto found = types.find(extension);
        return found == types.end() ? "application/octet-stream" : found->second;
    }
#endif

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
        if (request.method != "GET" && request.method != "HEAD") {
            auto response = error_response(405, "Method Not Allowed", "Method Not Allowed");
            response.headers["Allow"] = "GET, HEAD";
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        auto file_entry = routing_.retrieve_file(request);
        if (!file_entry) {
            auto response = error_response(404, "Not Found", "Not Found");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        if (file_entry->expected_name != file_entry->path.filename().string()) {
            auto response = error_response(404, "Not Found", "Linked file name is no longer available");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        std::string response_content_type;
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
                auto response = error_response(404, "Not Found", "Not Found");
                response.suppressBody = request.method == "HEAD";
                return ApplicationResponse{.response = std::move(response)};
            }
            const char* message = open_result == 4
                ? "File could not be inspected"
                : open_result == 3
                    ? "File could not be opened"
                    : "File response metadata could not be prepared";
            auto response = error_response(500, "Internal Server Error", message);
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }
        response_content_type = content_type_buffer.data();
#else
        const int descriptor = ::open(file_entry->path.c_str(), O_RDONLY | O_CLOEXEC);
        if (descriptor == -1) {
            if (errno == ENOENT || errno == ENOTDIR) {
                auto response = error_response(404, "Not Found", "Not Found");
                response.suppressBody = request.method == "HEAD";
                return ApplicationResponse{.response = std::move(response)};
            }
            auto response = error_response(500, "Internal Server Error", "File could not be opened");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        struct stat file_status{};
        if (fstat(descriptor, &file_status) == -1) {
            ::close(descriptor);
            auto response = error_response(500, "Internal Server Error", "File could not be inspected");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }
        if (!S_ISREG(file_status.st_mode) || file_status.st_size < 0) {
            ::close(descriptor);
            auto response = error_response(404, "Not Found", "Not Found");
            response.suppressBody = request.method == "HEAD";
            return ApplicationResponse{.response = std::move(response)};
        }

        const auto file_size = static_cast<std::uint64_t>(file_status.st_size);
        response_content_type = content_type(file_entry->path);
#endif
        StreamedFileBody opened_file(
            descriptor, file_size, std::move(file_entry->expected_name));
        httpresponse response{
            .statusCode = 200,
            .statusReason = "OK",
            .headers = {{"Content-Type", std::move(response_content_type)}},
            .suppressBody = true,
            .contentLength = file_size
        };

        std::optional<StreamedFileBody> file;
        if (request.method == "GET" && file_size > 0) {
            file.emplace(std::move(opened_file));
        }
        return ApplicationResponse{
            .response = std::move(response),
            .file = std::move(file)
        };
    }
};

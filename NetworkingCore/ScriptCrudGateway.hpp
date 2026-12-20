#pragma once

#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <memory>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

#include "../Http_Handling/HttpParser.hpp"
#include "../Http_Handling/HttpSerializer.h"
#include "FoundationDBGateway.hpp"

namespace Heartstrings {

struct ScriptCrudRoute {
    std::string method; // GET, POST, PUT, DELETE, PATCH, or *
    std::string route;
    std::filesystem::path script_path;
};

struct ScriptCrudConfig {
    std::vector<ScriptCrudRoute> routes;
    std::size_t timeout_ms = 5000;
    std::size_t max_output_bytes = 1024 * 1024;
    std::string auth_token;
};

// Executes server-configured, allowlisted preset CRUD scripts via posix_spawn + pipes.
// Client input is passed strictly through stdin and a minimal allowlisted environment — never via shell interpolation.
class ScriptCrudGateway {
public:
    static std::expected<std::shared_ptr<ScriptCrudGateway>, std::string> create(
        ScriptCrudConfig config) {
        if (config.routes.empty()) {
            return std::unexpected<std::string>("ScriptCrudGateway requires at least one allowlisted route");
        }
        if (config.timeout_ms == 0) {
            return std::unexpected<std::string>("Script CRUD timeout_ms must be > 0");
        }
        if (config.max_output_bytes == 0) {
            return std::unexpected<std::string>("Script CRUD max_output_bytes must be > 0");
        }

        auto resolved_token = detail::resolve_auth_token(config.auth_token);
        if (!resolved_token) {
            return std::unexpected<std::string>(resolved_token.error());
        }

        auto gateway = std::shared_ptr<ScriptCrudGateway>(new ScriptCrudGateway());
        gateway->timeout_ms_ = config.timeout_ms;
        gateway->max_output_bytes_ = config.max_output_bytes;
        gateway->auth_token_ = std::move(*resolved_token);

        for (auto& entry : config.routes) {
            if (entry.route.empty() || entry.route.front() != '/' ||
                entry.route.find_first_of("?#") != std::string::npos) {
                return std::unexpected<std::string>("Invalid script route: " + entry.route);
            }
            while (entry.route.size() > 1 && entry.route.back() == '/') {
                entry.route.pop_back();
            }

            for (char& ch : entry.method) {
                ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
            }
            const bool valid_method =
                entry.method == "GET" || entry.method == "POST" ||
                entry.method == "PUT" || entry.method == "DELETE" ||
                entry.method == "PATCH" || entry.method == "*";
            if (!valid_method) {
                return std::unexpected<std::string>(
                    "Invalid script CRUD HTTP method: " + entry.method);
            }

            std::error_code ec;
            auto canonical = std::filesystem::canonical(entry.script_path, ec);
            if (ec || !std::filesystem::is_regular_file(canonical, ec) || ec) {
                return std::unexpected<std::string>(
                    "Allowlisted CRUD script does not exist or is not a regular file: " +
                    entry.script_path.string());
            }
            entry.script_path = std::move(canonical);
            gateway->routes_.push_back(std::move(entry));
        }

        return gateway;
    }

    bool matches_path(std::string_view path) const noexcept {
        std::string_view normalized = path;
        while (normalized.size() > 1 && normalized.back() == '/') {
            normalized.remove_suffix(1);
        }
        for (const auto& entry : routes_) {
            if (entry.route == normalized) return true;
        }
        return false;
    }

    httpresponse handle(const HTTPRequest& request) const {
        if (!detail::authorize_crud_request(request, auth_token_)) {
            auto resp = detail::json_error(401, "Unauthorized", "Missing or invalid Bearer token");
            resp.headers["WWW-Authenticate"] = "Bearer";
            return resp;
        }

        const std::size_t qpos = request.target.find('?');
        std::string_view path = (qpos == std::string::npos)
            ? std::string_view(request.target)
            : std::string_view(request.target).substr(0, qpos);
        const std::string_view query = (qpos == std::string::npos)
            ? std::string_view{}
            : std::string_view(request.target).substr(qpos + 1);
        while (path.size() > 1 && path.back() == '/') {
            path.remove_suffix(1);
        }

        const ScriptCrudRoute* matched = nullptr;
        std::string allowed_methods;
        for (const auto& entry : routes_) {
            if (entry.route != path) continue;
            if (!allowed_methods.empty()) allowed_methods += ", ";
            allowed_methods += entry.method;
            if (entry.method == request.method || entry.method == "*") {
                matched = &entry;
                break;
            }
        }

        if (!matched) {
            if (!allowed_methods.empty()) {
                auto resp = detail::json_error(405, "Method Not Allowed", "Method Not Allowed");
                resp.headers["Allow"] = allowed_methods;
                return resp;
            }
            return detail::json_error(404, "Not Found", "Script route not found");
        }

        return execute_preset_script(*matched, request, path, query);
    }

private:
    ScriptCrudGateway() = default;

    std::vector<ScriptCrudRoute> routes_;
    std::size_t timeout_ms_ = 5000;
    std::size_t max_output_bytes_ = 1024 * 1024;
    std::string auth_token_;

    static void set_nonblocking(int fd) {
        const int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags != -1) {
            (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
    }

    static void set_cloexec(int fd) {
        const int flags = ::fcntl(fd, F_GETFD, 0);
        if (flags != -1) {
            (void)::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
        }
    }

    static bool relocate_above_stdio(int& fd) {
        if (fd > STDERR_FILENO) return true;
        const int relocated = ::fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (relocated < 0) return false;
        ::close(fd);
        fd = relocated;
        return true;
    }

    static ssize_t write_no_sigpipe(int fd, const void* buf, std::size_t len) {
#if defined(__APPLE__)
        return ::write(fd, buf, len);
#else
        sigset_t block_set;
        sigemptyset(&block_set);
        sigaddset(&block_set, SIGPIPE);
        sigset_t old_set;
        const bool masked = (::pthread_sigmask(SIG_BLOCK, &block_set, &old_set) == 0);
        const ssize_t written = ::write(fd, buf, len);
        const int saved_errno = errno;
        if (masked) {
            if (written < 0 && saved_errno == EPIPE) {
                struct timespec zero_ts{};
                while (::sigtimedwait(&block_set, nullptr, &zero_ts) > 0) {}
            }
            (void)::pthread_sigmask(SIG_SETMASK, &old_set, nullptr);
        }
        errno = saved_errno;
        return written;
#endif
    }

    httpresponse execute_preset_script(
        const ScriptCrudRoute& route,
        const HTTPRequest& request,
        std::string_view path,
        std::string_view query) const {
        int stdin_pipe[2] = {-1, -1};
        int stdout_pipe[2] = {-1, -1};
        if (::pipe(stdin_pipe) != 0) {
            return detail::json_error(500, "Internal Server Error", "Failed to create stdin pipe");
        }
        if (!relocate_above_stdio(stdin_pipe[0]) || !relocate_above_stdio(stdin_pipe[1])) {
            ::close(stdin_pipe[0]);
            ::close(stdin_pipe[1]);
            return detail::json_error(500, "Internal Server Error", "Failed to relocate stdin pipe");
        }
        set_cloexec(stdin_pipe[0]);
        set_cloexec(stdin_pipe[1]);
#if defined(__APPLE__) && defined(F_SETNOSIGPIPE)
        (void)::fcntl(stdin_pipe[1], F_SETNOSIGPIPE, 1);
#endif
        if (::pipe(stdout_pipe) != 0) {
            ::close(stdin_pipe[0]);
            ::close(stdin_pipe[1]);
            return detail::json_error(500, "Internal Server Error", "Failed to create stdout pipe");
        }
        if (!relocate_above_stdio(stdout_pipe[0]) || !relocate_above_stdio(stdout_pipe[1])) {
            ::close(stdin_pipe[0]);
            ::close(stdin_pipe[1]);
            ::close(stdout_pipe[0]);
            ::close(stdout_pipe[1]);
            return detail::json_error(500, "Internal Server Error", "Failed to relocate stdout pipe");
        }
        set_cloexec(stdout_pipe[0]);
        set_cloexec(stdout_pipe[1]);

        const std::string script_str = route.script_path.string();
        std::string ext = route.script_path.extension().string();
        for (char& ch : ext) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }

        std::vector<std::string> argv_storage;
        if (::access(script_str.c_str(), X_OK) == 0) {
            argv_storage.push_back(script_str);
        } else if (ext == ".py") {
            argv_storage.push_back("/usr/bin/env");
            argv_storage.push_back("python3");
            argv_storage.push_back(script_str);
        } else if (ext == ".js" || ext == ".mjs") {
            argv_storage.push_back("/usr/bin/env");
            argv_storage.push_back("node");
            argv_storage.push_back(script_str);
        } else if (ext == ".zsh") {
            argv_storage.push_back("/bin/zsh");
            argv_storage.push_back("--");
            argv_storage.push_back(script_str);
        } else {
            argv_storage.push_back("/bin/bash");
            argv_storage.push_back("--");
            argv_storage.push_back(script_str);
        }

        std::string content_type;
        if (const auto ct = request.headers.find("content-type"); ct != request.headers.end()) {
            content_type = ct->second;
        }

        // Build argv and a minimal, allowlisted environment strictly BEFORE spawning
        // so no parent secrets are leaked and no allocations occur in a child process.
        std::vector<char*> argv_ptrs;
        argv_ptrs.reserve(argv_storage.size() + 1);
        for (auto& arg : argv_storage) {
            argv_ptrs.push_back(arg.data());
        }
        argv_ptrs.push_back(nullptr);

        std::vector<std::string> env_storage;
        const char* host_path = std::getenv("PATH");
        env_storage.push_back(
            std::string("PATH=") + (host_path != nullptr && *host_path != '\0'
                                        ? host_path
                                        : "/usr/local/bin:/usr/bin:/bin"));
        for (const char* safe_key : {"TMPDIR", "LANG", "LC_ALL"}) {
            if (const char* val = std::getenv(safe_key); val != nullptr) {
                env_storage.push_back(std::string(safe_key) + "=" + val);
            }
        }
        env_storage.push_back("HEARTSTRINGS_METHOD=" + request.method);
        env_storage.push_back("HEARTSTRINGS_PATH=" + std::string(path));
        env_storage.push_back("HEARTSTRINGS_QUERY=" + std::string(query));
        env_storage.push_back("HEARTSTRINGS_CONTENT_TYPE=" + content_type);

        std::vector<char*> env_ptrs;
        env_ptrs.reserve(env_storage.size() + 1);
        for (auto& entry : env_storage) {
            env_ptrs.push_back(entry.data());
        }
        env_ptrs.push_back(nullptr);

        posix_spawn_file_actions_t file_actions;
        if (::posix_spawn_file_actions_init(&file_actions) != 0) {
            ::close(stdin_pipe[0]);
            ::close(stdin_pipe[1]);
            ::close(stdout_pipe[0]);
            ::close(stdout_pipe[1]);
            return detail::json_error(500, "Internal Server Error", "Failed to initialize spawn file actions");
        }
        posix_spawnattr_t spawn_attr;
        if (::posix_spawnattr_init(&spawn_attr) != 0) {
            ::posix_spawn_file_actions_destroy(&file_actions);
            ::close(stdin_pipe[0]);
            ::close(stdin_pipe[1]);
            ::close(stdout_pipe[0]);
            ::close(stdout_pipe[1]);
            return detail::json_error(500, "Internal Server Error", "Failed to initialize spawn attributes");
        }

        int spawn_setup_err = 0;
        spawn_setup_err |= ::posix_spawn_file_actions_adddup2(&file_actions, stdin_pipe[0], STDIN_FILENO);
        spawn_setup_err |= ::posix_spawn_file_actions_adddup2(&file_actions, stdout_pipe[1], STDOUT_FILENO);
        short spawn_flags = POSIX_SPAWN_SETPGROUP;
        spawn_setup_err |= ::posix_spawnattr_setpgroup(&spawn_attr, 0);
#if defined(__APPLE__) && defined(POSIX_SPAWN_CLOEXEC_DEFAULT)
        spawn_setup_err |= ::posix_spawn_file_actions_addinherit_np(&file_actions, STDERR_FILENO);
        spawn_flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#else
        spawn_setup_err |= ::posix_spawn_file_actions_addclose(&file_actions, stdin_pipe[0]);
        spawn_setup_err |= ::posix_spawn_file_actions_addclose(&file_actions, stdin_pipe[1]);
        spawn_setup_err |= ::posix_spawn_file_actions_addclose(&file_actions, stdout_pipe[0]);
        spawn_setup_err |= ::posix_spawn_file_actions_addclose(&file_actions, stdout_pipe[1]);
#endif
        spawn_setup_err |= ::posix_spawnattr_setflags(&spawn_attr, spawn_flags);

        pid_t pid = -1;
        int spawn_err = spawn_setup_err;
        if (spawn_err == 0) {
            spawn_err = ::posix_spawn(
                &pid,
                argv_ptrs[0],
                &file_actions,
                &spawn_attr,
                argv_ptrs.data(),
                env_ptrs.data());
        }

        ::posix_spawnattr_destroy(&spawn_attr);
        ::posix_spawn_file_actions_destroy(&file_actions);

        if (spawn_err != 0) {
            ::close(stdin_pipe[0]);
            ::close(stdin_pipe[1]);
            ::close(stdout_pipe[0]);
            ::close(stdout_pipe[1]);
            return detail::json_error(500, "Internal Server Error", "Failed to spawn script process");
        }

        // Parent process
        ::close(stdin_pipe[0]);
        ::close(stdout_pipe[1]);
        set_nonblocking(stdin_pipe[1]);
        set_nonblocking(stdout_pipe[0]);

        int write_fd = stdin_pipe[1];
        int read_fd = stdout_pipe[0];
        std::size_t write_offset = 0;
        if (request.body.empty()) {
            ::close(write_fd);
            write_fd = -1;
        }

        std::string output;
        bool timed_out = false;
        bool output_exceeded = false;
        bool io_error = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms_);

        while (write_fd >= 0 || read_fd >= 0) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                timed_out = true;
                break;
            }
            const int remaining_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());

            pollfd fds[2];
            nfds_t count = 0;
            int write_idx = -1;
            int read_idx = -1;
            if (write_fd >= 0) {
                write_idx = static_cast<int>(count);
                fds[count++] = {write_fd, POLLOUT, 0};
            }
            if (read_fd >= 0) {
                read_idx = static_cast<int>(count);
                fds[count++] = {read_fd, POLLIN, 0};
            }

            const int ready = ::poll(fds, count, std::max(1, std::min(remaining_ms, 50)));
            if (ready < 0) {
                if (errno == EINTR) continue;
                io_error = true;
                break;
            }
            if (ready == 0) continue;

            if (write_idx >= 0) {
                if ((fds[write_idx].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                    // Child closed stdin early; close without writing to avoid SIGPIPE.
                    ::close(write_fd);
                    write_fd = -1;
                } else if ((fds[write_idx].revents & POLLOUT) != 0) {
                    const ssize_t written = write_no_sigpipe(
                        write_fd,
                        request.body.data() + write_offset,
                        request.body.size() - write_offset);
                    if (written > 0) {
                        write_offset += static_cast<std::size_t>(written);
                        if (write_offset >= request.body.size()) {
                            ::close(write_fd);
                            write_fd = -1;
                        }
                    } else if (written == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        ::close(write_fd);
                        write_fd = -1;
                    }
                }
            }

            if (read_idx >= 0 && (fds[read_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
                char buf[8192];
                const ssize_t n = ::read(read_fd, buf, sizeof(buf));
                if (n > 0) {
                    if (output.size() + static_cast<std::size_t>(n) > max_output_bytes_) {
                        output_exceeded = true;
                        break;
                    }
                    output.append(buf, static_cast<std::size_t>(n));
                } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    ::close(read_fd);
                    read_fd = -1;
                }
            }
        }

        if (write_fd >= 0) ::close(write_fd);
        if (read_fd >= 0) ::close(read_fd);

        auto kill_and_reap = [pid](int& out_status) {
            (void)::kill(-pid, SIGKILL);
            (void)::kill(pid, SIGKILL);
            while (::waitpid(pid, &out_status, 0) < 0 && errno == EINTR) {}
        };

        int status = 0;
        if (timed_out || output_exceeded || io_error) {
            kill_and_reap(status);
            if (timed_out) {
                return detail::json_error(504, "Gateway Timeout", "CRUD script timed out");
            }
            if (output_exceeded) {
                return detail::json_error(502, "Bad Gateway", "CRUD script output exceeded maximum size");
            }
            return detail::json_error(500, "Internal Server Error", "CRUD script I/O error");
        }

        // Wait for child to exit within remaining deadline using short progressive backoff
        bool reaped = false;
        useconds_t backoff_us = 100;
        while (true) {
            const pid_t w = ::waitpid(pid, &status, WNOHANG);
            if (w == pid) {
                reaped = true;
                break;
            }
            if (w < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                kill_and_reap(status);
                return detail::json_error(504, "Gateway Timeout", "CRUD script timed out");
            }
            ::usleep(backoff_us);
            if (backoff_us < 1000) {
                backoff_us = std::min<useconds_t>(backoff_us * 2, 1000);
            }
        }

        if (!reaped || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            return detail::json_error(500, "Internal Server Error",
                "CRUD script exited with non-zero status");
        }

        std::string resp_content_type = "application/json; charset=utf-8";
        if (output.empty() || (output.front() != '{' && output.front() != '[')) {
            resp_content_type = "text/plain; charset=utf-8";
        }
        return httpresponse{
            .statusCode = 200,
            .statusReason = "OK",
            .headers = {
                {"Content-Type", std::move(resp_content_type)},
                {"Cache-Control", "no-store"}
            },
            .body = std::move(output)
        };
    }
};

} // namespace Heartstrings

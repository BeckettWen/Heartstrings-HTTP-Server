#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <chrono>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <netinet/in.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

#include "../NetworkingCore/ConfigParser.hpp"

namespace {

std::filesystem::path current_executable_dir() {
#ifdef __APPLE__
    std::uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    if (size > 0) {
        std::string buffer(size, '\0');
        if (_NSGetExecutablePath(buffer.data(), &size) == 0) {
            return std::filesystem::weakly_canonical(std::filesystem::path(buffer.c_str())).parent_path();
        }
    }
#elif defined(__linux__)
    std::error_code ec;
    auto exe_path = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && !exe_path.empty()) {
        return exe_path.parent_path();
    }
#endif
    return std::filesystem::current_path();
}

int connect_loopback(int port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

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

std::string send_http_request(int port, std::string_view target, std::string_view host) {
    const int fd = connect_loopback(port);
    if (fd < 0) return {};

    timeval tv{};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    const std::string request =
        "GET " + std::string(target) + " HTTP/1.1\r\n"
        "Host: " + std::string(host) + "\r\n"
        "Connection: close\r\n\r\n";

    std::size_t total_sent = 0;
    while (total_sent < request.size()) {
        const ssize_t sent = ::send(fd, request.data() + total_sent, request.size() - total_sent, 0);
        if (sent <= 0) {
            ::close(fd);
            return {};
        }
        total_sent += static_cast<std::size_t>(sent);
    }

    std::string response;
    char buffer[4096];
    while (true) {
        const ssize_t received = ::recv(fd, buffer, sizeof(buffer), 0);
        if (received <= 0) break;
        response.append(buffer, static_cast<std::size_t>(received));
    }
    ::close(fd);
    return response;
}

struct ChildProcessGuard {
    pid_t pid = -1;

    ~ChildProcessGuard() {
        stop_and_wait();
    }

    int stop_and_wait() {
        if (pid <= 0) return 0;
        ::kill(pid, SIGTERM);
        int status = 0;
        ::waitpid(pid, &status, 0);
        pid = -1;
        return status;
    }
};

} // namespace

TEST(GeneralServerTest, loadsSiblingConfigAndServesOnlyConfiguredRules) {
    const std::filesystem::path exe_dir = current_executable_dir();
    const std::filesystem::path server_exe = exe_dir / "heartstrings_server_release";
    const std::filesystem::path config_file = exe_dir / "heartstrings.conf";

    ASSERT_TRUE(std::filesystem::exists(server_exe)) << "Missing executable: " << server_exe;
    ASSERT_TRUE(std::filesystem::exists(config_file)) << "Missing sibling config: " << config_file;

    auto configs = Heartstrings::ConfigParser::parse_file(config_file);
    ASSERT_TRUE(configs.has_value()) << configs.error();
    ASSERT_FALSE(configs->empty());
    const int port = (*configs)[0].port;

    ChildProcessGuard child;
    const pid_t pid = ::fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        // Launch with NO arguments so the executable must load sibling heartstrings.conf.
        ::execl(server_exe.c_str(), server_exe.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    child.pid = pid;

    // Wait for server to bind and accept connections.
    bool ready = false;
    for (int attempt = 0; attempt < 50; ++attempt) {
        const int fd = connect_loopback(port);
        if (fd >= 0) {
            ::close(fd);
            ready = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ASSERT_TRUE(ready) << "Server failed to start listening on port " << port;

    const std::string port_suffix = ":" + std::to_string(port);

    // 1. Root domain rule ("@")
    const std::string root_resp = send_http_request(port, "/", "localhost" + port_suffix);
    EXPECT_NE(root_resp.find("HTTP/1.1 200 OK"), std::string::npos) << root_resp;
    EXPECT_NE(root_resp.find("Heartstrings Root Page"), std::string::npos) << root_resp;

    // 2. Subdomain rule ("blog")
    const std::string blog_resp = send_http_request(port, "/", "blog.localhost" + port_suffix);
    EXPECT_NE(blog_resp.find("HTTP/1.1 200 OK"), std::string::npos) << blog_resp;
    EXPECT_NE(blog_resp.find("Heartstrings Blog Subdomain"), std::string::npos) << blog_resp;

    // 3. Subdomain + path rule ("docs/guide") and trailing-slash normalization
    const std::string guide_resp = send_http_request(port, "/guide", "docs.localhost" + port_suffix);
    EXPECT_NE(guide_resp.find("HTTP/1.1 200 OK"), std::string::npos) << guide_resp;
    EXPECT_NE(guide_resp.find("Heartstrings Docs Guide"), std::string::npos) << guide_resp;

    // 4. Exact URL path rule ("/about" and "/about/")
    const std::string about_resp = send_http_request(port, "/about", "localhost" + port_suffix);
    EXPECT_NE(about_resp.find("HTTP/1.1 200 OK"), std::string::npos) << about_resp;
    EXPECT_NE(about_resp.find("Heartstrings About Path"), std::string::npos) << about_resp;

    const std::string about_slash_resp = send_http_request(port, "/about/", "localhost" + port_suffix);
    EXPECT_NE(about_slash_resp.find("HTTP/1.1 200 OK"), std::string::npos) << about_slash_resp;
    EXPECT_NE(about_slash_resp.find("Heartstrings About Path"), std::string::npos) << about_slash_resp;

    // 5. Directory prefix URL path routing ("/static/*")
    const std::string static_js_resp = send_http_request(port, "/static/app.js", "localhost" + port_suffix);
    EXPECT_NE(static_js_resp.find("HTTP/1.1 200 OK"), std::string::npos) << static_js_resp;
    EXPECT_NE(static_js_resp.find("heartstrings-static-ok"), std::string::npos) << static_js_resp;

    const std::string static_index_resp = send_http_request(port, "/static/", "localhost" + port_suffix);
    EXPECT_NE(static_index_resp.find("HTTP/1.1 200 OK"), std::string::npos) << static_index_resp;
    EXPECT_NE(static_index_resp.find("Heartstrings Static Index"), std::string::npos) << static_index_resp;

    // 6. Path traversal attempts must be rejected with 404
    const std::string traversal_resp = send_http_request(port, "/static/../index.html", "localhost" + port_suffix);
    EXPECT_NE(traversal_resp.find("HTTP/1.1 404 Not Found"), std::string::npos) << traversal_resp;

    const std::string encoded_traversal_resp = send_http_request(port, "/static/%2e%2e/index.html", "localhost" + port_suffix);
    EXPECT_NE(encoded_traversal_resp.find("HTTP/1.1 404 Not Found"), std::string::npos) << encoded_traversal_resp;

    // 7. Unconfigured subdomain must return 404
    const std::string unknown_host_resp = send_http_request(port, "/", "unknown.localhost" + port_suffix);
    EXPECT_NE(unknown_host_resp.find("HTTP/1.1 404 Not Found"), std::string::npos) << unknown_host_resp;

    // 8. Unconfigured path on configured domain must return 404
    const std::string unknown_path_resp = send_http_request(port, "/secret", "localhost" + port_suffix);
    EXPECT_NE(unknown_path_resp.find("HTTP/1.1 404 Not Found"), std::string::npos) << unknown_path_resp;

    const int status = child.stop_and_wait();
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);
}

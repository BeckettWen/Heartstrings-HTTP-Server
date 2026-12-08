#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>
#include <string>
#include <thread>
#include <sys/wait.h>
#include <unistd.h>

#include "../NetworkingCore/PortableServer.hpp"

#if defined(__APPLE__)
// This portable-backend test never serves files; the regular macOS server
// tests link the real Swift file handler instead.
extern "C" std::int32_t heartstrings_swift_prepare_file_response(
    const char*, std::int32_t, std::int32_t*, std::uint64_t*, char*, std::uint32_t) {
    return 1;
}
#endif

TEST(PostQuantumPortable, exchanges_over_http_and_https) {
    const char* module = std::getenv("HEARTSTRINGS_PQ_MODULE");
    const char* client = std::getenv("HEARTSTRINGS_PQ_CLIENT");
    if (!module || !client) GTEST_SKIP() << "Set HEARTSTRINGS_PQ_MODULE and HEARTSTRINGS_PQ_CLIENT";
    std::string temp = (std::filesystem::temp_directory_path() / "heartstrings-poll-pq-XXXXXX").string();
    std::vector<char> name(temp.begin(), temp.end());
    name.push_back('\0');
    const char* made = mkdtemp(name.data());
    ASSERT_NE(made, nullptr);
    const std::filesystem::path dir(made);
    const auto config = dir / "config", input = dir / "input", output = dir / "output";
    struct Cleanup {
        std::filesystem::path config, input, output, dir;
        ~Cleanup() {
            std::error_code error;
            std::filesystem::remove(config, error);
            std::filesystem::remove(input, error);
            std::filesystem::remove(output, error);
            std::filesystem::remove(dir, error);
        }
    } cleanup{config, input, output, dir};
    const auto fixtures = std::filesystem::path(__FILE__).parent_path() / "fixtures";
    const std::string certificate = (fixtures / "localhost-cert.pem").string();
    socket_native server(0);
    ASSERT_TRUE(server.enable_post_quantum(module, "/secure", [](const auto& body) {
        return std::vector<std::uint8_t>(body.rbegin(), body.rend());
    }));
    auto key = server.post_quantum_configuration();
    ASSERT_TRUE(key);
    {
        std::ofstream file(config, std::ios::binary);
        file.write(reinterpret_cast<const char*>(key->data()), key->size());
        ASSERT_TRUE(file.good());
        std::ofstream request(input, std::ios::binary);
        request << "portable";
        ASSERT_TRUE(request.good());
    }
    ASSERT_TRUE(server.enable_tls(TLSConfiguration{
        .port = 0, .certificate_chain_file = certificate,
        .private_key_file = (fixtures / "localhost-key.pem").string()
    }));
    ASSERT_TRUE(server.start());
    std::expected<void, std::string> result;
    std::jthread thread([&] { result = server.run(); });
    const auto run = [&](int port, bool tls) {
        const int in = open(input.c_str(), O_RDONLY);
        const int out = open(output.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (in < 0 || out < 0) {
            if (in >= 0) close(in);
            if (out >= 0) close(out);
            return false;
        }
        const std::string url = std::string(tls ? "https" : "http") +
            "://localhost:" + std::to_string(port) + "/secure";
        const auto key_path = config.string();
        const pid_t pid = fork();
        if (pid == 0) {
            if (dup2(in, STDIN_FILENO) < 0 || dup2(out, STDOUT_FILENO) < 0) _exit(127);
            close(in);
            close(out);
            if (tls) execl(client, client, key_path.c_str(), "/secure", url.c_str(), certificate.c_str(), nullptr);
            else execl(client, client, key_path.c_str(), "/secure", url.c_str(), nullptr);
            _exit(127);
        }
        close(in);
        close(out);
        int status = 0;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status)) return false;
        std::ifstream file(output, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(file), {}) == "elbatrop";
    };
    const bool http = run(server.port(), false);
    const bool https = run(server.https_port(), true);
    server.stop();
    thread.join();
    EXPECT_TRUE(result);
    EXPECT_TRUE(http);
    EXPECT_TRUE(https);
}

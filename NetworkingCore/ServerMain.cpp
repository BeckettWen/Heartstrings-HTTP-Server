#include "ConfigParser.hpp"
#include "PortableServer.hpp"
#include "../ProjectVersionInfo.h"

#include <atomic>
#include <cctype>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unordered_map>
#include <vector>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#else
#include <unistd.h>
#endif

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
    *descriptor_out = is_get_request ? ::open(path, O_RDONLY) : -1;
    if (is_get_request && *descriptor_out < 0) return 1;
    if (content_type_out && content_type_capacity > 0) {
        std::string ext = std::filesystem::path(path).extension().string();
        for (char& ch : ext) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        static const std::unordered_map<std::string, const char*> mime_types{
            {".css", "text/css; charset=utf-8"},
            {".htm", "text/html; charset=utf-8"},
            {".html", "text/html; charset=utf-8"},
            {".js", "text/javascript; charset=utf-8"},
            {".json", "application/json"},
            {".jpg", "image/jpeg"},
            {".jpeg", "image/jpeg"},
            {".png", "image/png"},
            {".svg", "image/svg+xml"},
            {".txt", "text/plain; charset=utf-8"},
        };
        const auto it = mime_types.find(ext);
        const char* mime = (it == mime_types.end()) ? "application/octet-stream" : it->second;
        std::snprintf(content_type_out, static_cast<std::size_t>(content_type_capacity), "%s", mime);
    }
    return 0;
}
#endif

namespace {

volatile std::sig_atomic_t g_shutdown_requested = 0;

void handle_signal(int) {
    g_shutdown_requested = 1;
}

void print_usage(const char* argv0) {
    std::cerr << "Usage: " << argv0 << " [config_file]\n"
              << "       " << argv0 << " --config=<config_file>\n\n"
              << "By default, loads 'heartstrings.conf' from the same folder as the executable.\n"
              << "All ports, domains, TLS/PQC settings, and routing rules must be defined in the config file.\n\n"
              << "Example config (heartstrings.conf):\n"
              << "  config main\n"
              << "  :: protocol=https\n"
              << "  :: post_quantum=on\n"
              << "  :: port=35894\n"
              << "  :: domain=localhost\n"
              << "  :: tls_cert=\"certs/cert.pem\"\n"
              << "  :: tls_key=\"certs/key.pem\"\n"
              << "  :: rules(\n"
              << "      \"blog\" => \"www/blog.html\",\n"
              << "      \"@\"    => \"www/index.html\"\n"
              << "  )\n"
              << "  :: econfig\n";
}

std::filesystem::path executable_directory(const char* argv0) {
#ifdef __APPLE__
    std::uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    if (size > 0) {
        std::string buffer(size, '\0');
        if (_NSGetExecutablePath(buffer.data(), &size) == 0) {
            std::error_code ec;
            auto canonical = std::filesystem::weakly_canonical(std::filesystem::path(buffer.c_str()), ec);
            if (!ec) return canonical.parent_path();
            return std::filesystem::path(buffer.c_str()).parent_path();
        }
    }
#elif defined(__linux__)
    std::error_code ec;
    auto exe_path = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && !exe_path.empty()) {
        return exe_path.parent_path();
    }
#endif
    if (argv0 && *argv0 != '\0') {
        std::error_code ec;
        auto canonical = std::filesystem::weakly_canonical(std::filesystem::path(argv0), ec);
        if (!ec) return canonical.parent_path();
        return std::filesystem::path(argv0).parent_path();
    }
    return std::filesystem::current_path();
}

std::filesystem::path resolve_path(
    const std::filesystem::path& base_dir,
    const std::filesystem::path& candidate) {
    if (candidate.empty() || candidate.is_absolute() || base_dir.empty()) {
        return candidate;
    }
    return base_dir / candidate;
}

} // namespace

int main(int argc, char* argv[]) {
    std::signal(SIGPIPE, SIG_IGN);

    std::filesystem::path config_path;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        }
        if (arg.starts_with("--config=")) {
            if (!config_path.empty()) {
                std::cerr << "Multiple config files specified.\n";
                print_usage(argv[0]);
                return 1;
            }
            config_path = std::string(arg.substr(9));
        } else if (!arg.starts_with("-")) {
            if (!config_path.empty()) {
                std::cerr << "Unexpected extra argument: " << arg << "\n";
                print_usage(argv[0]);
                return 1;
            }
            config_path = std::string(arg);
        } else {
            std::cerr << "Unknown option: " << arg
                      << " (all server settings and rules must be specified in the config file)\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (config_path.empty()) {
        config_path = executable_directory(argv[0]) / "heartstrings.conf";
        if (!std::filesystem::exists(config_path)) {
            std::cerr << "Config file not found next to executable: " << config_path.string() << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    auto parsed_configs = Heartstrings::ConfigParser::parse_file(config_path);
    if (!parsed_configs) {
        std::cerr << parsed_configs.error() << "\n";
        return 1;
    }

    const std::filesystem::path config_dir = config_path.parent_path();

    struct RunningInstance {
        Heartstrings::ServerConfig config;
        std::unique_ptr<socket_native> server;
    };

    std::vector<RunningInstance> instances;
    instances.reserve(parsed_configs->size());

    for (auto& cfg : *parsed_configs) {
        const int http_port = (cfg.protocol == "http") ? cfg.port : socket_native::disabled_port;
        auto server = std::make_unique<socket_native>(http_port);

        if (cfg.max_connections) {
            if (auto res = server->set_maximum_connections(*cfg.max_connections); !res) {
                std::cerr << "[" << cfg.name << "] set_maximum_connections failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.memory_budget) {
            if (auto res = server->set_memory_budget(*cfg.memory_budget); !res) {
                std::cerr << "[" << cfg.name << "] set_memory_budget failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.request_timeout_ms) {
            if (auto res = server->set_request_read_timeout(
                    std::chrono::milliseconds(*cfg.request_timeout_ms));
                !res) {
                std::cerr << "[" << cfg.name << "] set_request_read_timeout failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.tls_handshake_timeout_ms) {
            if (auto res = server->set_tls_handshake_timeout(
                    std::chrono::milliseconds(*cfg.tls_handshake_timeout_ms));
                !res) {
                std::cerr << "[" << cfg.name << "] set_tls_handshake_timeout failed: " << res.error() << "\n";
                return 1;
            }
        }

        auto resolved_rules = cfg.resolve_rules();
        if (!resolved_rules) {
            std::cerr << "[" << cfg.name << "] rule resolution failed: " << resolved_rules.error() << "\n";
            return 1;
        }

        for (const auto& rule : *resolved_rules) {
            const std::filesystem::path resolved_target = resolve_path(config_dir, rule.file_path);
            std::expected<void, std::string> linked;
            if (rule.is_directory) {
                linked = rule.host.empty()
                    ? server->Directory_Link(rule.route, resolved_target)
                    : server->Directory_Link(rule.host, rule.route, resolved_target);
            } else {
                linked = rule.host.empty()
                    ? server->File_Link(rule.route, resolved_target)
                    : server->File_Link(rule.host, rule.route, resolved_target);
            }
            if (!linked) {
                std::cerr << "[" << cfg.name << "] route link failed for '" << rule.host
                          << rule.route << "': " << linked.error() << "\n";
                return 1;
            }
        }

        if (cfg.protocol == "https") {
            auto tls = server->enable_tls(TLSConfiguration{
                .port = cfg.port,
                .certificate_chain_file = resolve_path(config_dir, cfg.tls_cert).string(),
                .private_key_file = resolve_path(config_dir, cfg.tls_key).string(),
                .require_client_certificate = cfg.require_client_certificate,
                .client_ca_file = cfg.client_ca_file.empty()
                    ? std::string{}
                    : resolve_path(config_dir, cfg.client_ca_file).string(),
                .enable_post_quantum = cfg.post_quantum
            });
            if (!tls) {
                std::cerr << "[" << cfg.name << "] enable_tls failed: " << tls.error() << "\n";
                return 1;
            }
        }

        if (cfg.post_quantum && !cfg.pq_module.empty()) {
            auto pq = server->enable_post_quantum(
                resolve_path(config_dir, cfg.pq_module),
                cfg.pq_route,
                [](const std::vector<std::uint8_t>& body) {
                    return body;
                });
            if (!pq) {
                std::cerr << "[" << cfg.name << "] enable_post_quantum failed: " << pq.error() << "\n";
                return 1;
            }
        }

        instances.push_back(RunningInstance{
            .config = std::move(cfg),
            .server = std::move(server)
        });
    }

    for (auto& instance : instances) {
        if (auto started = instance.server->start(); !started) {
            std::cerr << "[" << instance.config.name << "] start failed: " << started.error() << "\n";
            for (auto& other : instances) {
                other.server->stop();
            }
            return 1;
        }
    }

    g_shutdown_requested = 0;
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::atomic<bool> shutdown_watcher_done{false};
    std::jthread shutdown_watcher([&instances, &shutdown_watcher_done]() {
        while (!shutdown_watcher_done.load(std::memory_order_acquire)) {
            if (g_shutdown_requested != 0) {
                for (auto& instance : instances) {
                    instance.server->stop();
                }
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    });

    const ProjectVersionInfo version_info{};
    std::cout << "Heartstrings HTTP Server " << version_info.version << " "
              << version_info.minor_version << " (" << version_info.channel << ")\n";

    for (const auto& instance : instances) {
        std::cout << "[" << instance.config.name << "] listening ("
                  << instance.config.protocol
                  << ", post_quantum=" << (instance.config.post_quantum ? "on" : "off")
                  << ") on port " << instance.config.port;
        if (!instance.config.domain.empty()) {
            std::cout << " for domain " << instance.config.domain;
        }
        std::cout << " with " << instance.config.rules.size() << " rule(s)\n";
    }
    std::cout << "Press Ctrl+C to stop.\n";

    std::atomic<int> exit_code{0};
    std::mutex error_mutex;

    if (instances.size() == 1) {
        if (auto res = instances[0].server->run(); !res) {
            std::cerr << "[" << instances[0].config.name << "] server error: " << res.error() << "\n";
            exit_code = 1;
        }
    } else {
        std::vector<std::thread> workers;
        workers.reserve(instances.size());
        for (auto& instance : instances) {
            workers.emplace_back([&instance, &exit_code, &error_mutex]() {
                if (auto res = instance.server->run(); !res) {
                    std::lock_guard lock(error_mutex);
                    std::cerr << "[" << instance.config.name << "] server error: " << res.error() << "\n";
                    exit_code = 1;
                }
            });
        }
        for (auto& worker : workers) {
            if (worker.joinable()) {
                worker.join();
            }
        }
    }

    shutdown_watcher_done.store(true, std::memory_order_release);
    return exit_code.load();
}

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
    if (!path || !descriptor_out || !size_out || !content_type_out || content_type_capacity == 0) {
        return 5;
    }
    *descriptor_out = -1;
    *size_out = 0;
    content_type_out[0] = '\0';

    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd == -1) {
        return (errno == ENOENT || errno == ENOTDIR) ? 1 : 3;
    }

    struct stat st {};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return 4;
    }
    if (!S_ISREG(st.st_mode) || st.st_size < 0) {
        ::close(fd);
        return 2;
    }

    const std::string mime = Heartstrings::mime_type_for_path(std::filesystem::path(path));
    if (mime.size() + 1 > static_cast<std::size_t>(content_type_capacity)) {
        ::close(fd);
        return 5;
    }
    std::snprintf(content_type_out, static_cast<std::size_t>(content_type_capacity), "%s", mime.c_str());

    *size_out = static_cast<std::uint64_t>(st.st_size);
    if (is_get_request != 0) {
        *descriptor_out = fd;
    } else {
        ::close(fd);
    }
    return 0;
}
#endif

namespace {

std::atomic<bool> g_shutdown_requested{false};
static_assert(std::atomic<bool>::is_always_lock_free);

void handle_signal(int) {
    g_shutdown_requested.store(true, std::memory_order_relaxed);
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

    const std::filesystem::path exe_dir = executable_directory(argv[0]);
    if (config_path.empty()) {
        config_path = exe_dir / "heartstrings.conf";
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
        if (cfg.bind_address) {
            if (auto res = server->set_bind_address(*cfg.bind_address); !res) {
                std::cerr << "[" << cfg.name << "] set_bind_address failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.shutdown_timeout_ms) {
            if (auto res = server->set_shutdown_timeout(
                    std::chrono::milliseconds(*cfg.shutdown_timeout_ms));
                !res) {
                std::cerr << "[" << cfg.name << "] set_shutdown_timeout failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.rate_limit) {
            if (auto res = server->set_rate_limit(*cfg.rate_limit); !res) {
                std::cerr << "[" << cfg.name << "] set_rate_limit failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.rate_limit_window_s) {
            if (auto res = server->set_rate_limit_window(
                    std::chrono::seconds(*cfg.rate_limit_window_s));
                !res) {
                std::cerr << "[" << cfg.name << "] set_rate_limit_window failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.rate_limit_max_tracked_ips) {
            if (auto res = server->set_rate_limit_max_tracked_ips(*cfg.rate_limit_max_tracked_ips); !res) {
                std::cerr << "[" << cfg.name << "] set_rate_limit_max_tracked_ips failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (!cfg.trusted_proxies.empty()) {
            if (auto res = server->set_trusted_proxies(cfg.trusted_proxies); !res) {
                std::cerr << "[" << cfg.name << "] set_trusted_proxies failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.access_log_mode != "off") {
            const auto log_mode = (cfg.access_log_mode == "in_memory")
                ? Heartstrings::AccessLogMode::InMemory
                : Heartstrings::AccessLogMode::OnDisk;
            const auto log_fmt = (cfg.log_format == "json")
                ? Heartstrings::AccessLogFormat::Json
                : Heartstrings::AccessLogFormat::Text;
            const std::size_t mem_bytes = cfg.access_log_memory_bytes.value_or(
                Heartstrings::InMemoryLogRing::default_capacity_bytes);
            const std::filesystem::path log_file = (log_mode == Heartstrings::AccessLogMode::OnDisk)
                ? resolve_path(config_dir, cfg.access_log_file.empty()
                    ? std::filesystem::path("access.log")
                    : cfg.access_log_file)
                : std::filesystem::path{};
            if (auto res = server->set_access_log(log_mode, log_fmt, mem_bytes, log_file); !res) {
                std::cerr << "[" << cfg.name << "] set_access_log failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.pattern_detection_mode != "off") {
            const auto pattern_mode = (cfg.pattern_detection_mode == "enforce")
                ? Heartstrings::PatternDetectionMode::Enforce
                : Heartstrings::PatternDetectionMode::Shadow;
            const std::filesystem::path weights_path = resolve_path(config_dir, cfg.pattern_weights_file);
            const std::size_t max_tracked = cfg.pattern_max_tracked_ips.value_or(
                Heartstrings::ConnectionPatternGuard::default_max_tracked_ips);
            const std::size_t min_events = cfg.pattern_min_events_before_enforce.value_or(
                Heartstrings::ConnectionPatternGuard::default_min_events_before_enforce);
            if (auto res = server->configure_pattern_detection(
                    pattern_mode, weights_path, cfg.pattern_threshold, max_tracked, min_events);
                !res) {
                std::cerr << "[" << cfg.name << "] configure_pattern_detection failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.security_headers) {
            if (auto res = server->set_security_headers(*cfg.security_headers); !res) {
                std::cerr << "[" << cfg.name << "] set_security_headers failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.hsts) {
            if (auto res = server->set_hsts(*cfg.hsts, cfg.hsts_max_age.value_or(31536000)); !res) {
                std::cerr << "[" << cfg.name << "] set_hsts failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.cache_control) {
            if (auto res = server->set_cache_control(*cfg.cache_control); !res) {
                std::cerr << "[" << cfg.name << "] set_cache_control failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.health_route) {
            if (auto res = server->set_health_route(*cfg.health_route); !res) {
                std::cerr << "[" << cfg.name << "] set_health_route failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.metrics_route) {
            if (auto res = server->set_metrics_route(*cfg.metrics_route); !res) {
                std::cerr << "[" << cfg.name << "] set_metrics_route failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (cfg.redirect_https_port) {
            if (auto res = server->set_redirect_https_port(*cfg.redirect_https_port); !res) {
                std::cerr << "[" << cfg.name << "] set_redirect_https_port failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (!cfg.error_page_404.empty()) {
            if (auto res = server->set_error_page(404, resolve_path(config_dir, cfg.error_page_404)); !res) {
                std::cerr << "[" << cfg.name << "] set_error_page(404) failed: " << res.error() << "\n";
                return 1;
            }
        }
        if (!cfg.error_page_500.empty()) {
            if (auto res = server->set_error_page(500, resolve_path(config_dir, cfg.error_page_500)); !res) {
                std::cerr << "[" << cfg.name << "] set_error_page(500) failed: " << res.error() << "\n";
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

        if (cfg.db_crud) {
            if (cfg.db_backend == "foundationdb" || cfg.db_backend == "both") {
                std::filesystem::path fdb_lib = cfg.fdb_library.empty()
                    ? std::filesystem::path{}
                    : resolve_path(config_dir, cfg.fdb_library);
                if (fdb_lib.empty()) {
#if defined(__APPLE__)
                    constexpr const char* bundled_name = "libfdb_c.dylib";
#else
                    constexpr const char* bundled_name = "libfdb_c.so";
#endif
                    const auto bundled_candidate = exe_dir / "foundationdb" / "lib" / bundled_name;
                    if (std::filesystem::exists(bundled_candidate)) {
                        fdb_lib = bundled_candidate;
                    }
                }
                std::filesystem::path fdb_cluster = cfg.fdb_cluster_file.empty()
                    ? std::filesystem::path{}
                    : resolve_path(config_dir, cfg.fdb_cluster_file);

                auto fdb_res = server->enable_foundationdb_crud(Heartstrings::FoundationDBConfig{
                    .route = cfg.db_route,
                    .cluster_file = std::move(fdb_cluster),
                    .library_path = std::move(fdb_lib),
                    .api_version = cfg.fdb_api_version,
                    .key_prefix = cfg.fdb_key_prefix,
                    .timeout_ms = cfg.fdb_timeout_ms.value_or(5000),
                    .auth_token = cfg.db_auth_token
                });
                if (!fdb_res) {
                    std::cerr << "[" << cfg.name << "] enable_foundationdb_crud failed: "
                              << fdb_res.error() << "\n";
                    return 1;
                }
            }

            if (cfg.db_backend == "script" || cfg.db_backend == "both") {
                Heartstrings::ScriptCrudConfig script_cfg;
                script_cfg.timeout_ms = cfg.script_crud_timeout_ms.value_or(5000);
                script_cfg.max_output_bytes = cfg.script_crud_max_output_bytes.value_or(1024 * 1024);
                script_cfg.auth_token = cfg.db_auth_token;
                script_cfg.routes.reserve(cfg.script_routes.size());
                for (const auto& entry : cfg.script_routes) {
                    script_cfg.routes.push_back(Heartstrings::ScriptCrudRoute{
                        .method = entry.method,
                        .route = entry.route,
                        .script_path = resolve_path(config_dir, entry.script_path)
                    });
                }
                auto script_res = server->enable_script_crud(std::move(script_cfg));
                if (!script_res) {
                    std::cerr << "[" << cfg.name << "] enable_script_crud failed: "
                              << script_res.error() << "\n";
                    return 1;
                }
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

    g_shutdown_requested.store(false, std::memory_order_relaxed);
    struct sigaction sa{};
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)::sigaction(SIGINT, &sa, nullptr);
    (void)::sigaction(SIGTERM, &sa, nullptr);

    std::atomic<bool> shutdown_watcher_done{false};
    std::jthread shutdown_watcher([&instances, &shutdown_watcher_done]() {
        while (!shutdown_watcher_done.load(std::memory_order_acquire)) {
            if (g_shutdown_requested.load(std::memory_order_relaxed)) {
                for (auto& instance : instances) {
                    instance.server->stop();
                }
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
    });
    struct WatcherStopGuard {
        std::atomic<bool>& done;
        decltype(instances)& servers;
        ~WatcherStopGuard() {
            done.store(true, std::memory_order_release);
            for (auto& instance : servers) {
                instance.server->stop();
            }
        }
    } watcher_guard{shutdown_watcher_done, instances};

    const ProjectVersionInfo version_info{};
    std::cout << "Heartstrings HTTP Server " << version_info.version
              << " (" << version_info.channel << ")\n";

    for (const auto& instance : instances) {
        std::cout << "[" << instance.config.name << "] listening ("
                  << instance.config.protocol
                  << ", post_quantum=" << (instance.config.post_quantum ? "on" : "off");
        if (instance.config.db_crud) {
            std::cout << ", db_crud=" << instance.config.db_backend;
        }
        std::cout << ") on port " << instance.config.port;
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
        std::vector<std::jthread> workers;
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
    }

    return exit_code.load();
}

#include "../NetworkingCore/PortableServer.hpp"

#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <sys/stat.h>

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
        const std::string_view sv(path);
        const char* mime = sv.ends_with(".html") ? "text/html; charset=utf-8" : "application/octet-stream";
        std::snprintf(content_type_out, static_cast<std::size_t>(content_type_capacity), "%s", mime);
    }
    return 0;
}
#endif

namespace {

socket_native* g_server = nullptr;

void handle_signal(int) {
    if (g_server != nullptr) {
        g_server->stop();
    }
}

void print_usage(const char* argv0) {
    std::cerr << "Usage: " << argv0 << " [options]\n"
              << "Options:\n"
              << "  --mode=http|https|pqc-ohttp   Server mode (default: https)\n"
              << "  --port=<port>                 Port to listen on (default: 35894)\n"
              << "  --file=<path>                 File to serve at / (default: /tmp/heartstrings_demo.html)\n"
              << "  --cert=<path>                 TLS certificate chain PEM (required for https/pqc-ohttp)\n"
              << "  --key=<path>                  TLS private key PEM (required for https/pqc-ohttp)\n"
              << "  --pq-module=<path>            Path to libheartstrings_post_quantum.dylib/.so (for pqc-ohttp)\n";
}

std::filesystem::path ensure_default_demo_file() {
    const std::filesystem::path path = "/tmp/heartstrings_demo.html";
    std::ofstream out(path, std::ios::trunc);
    out << "<!doctype html>\n"
        << "<html><head><meta charset=\"utf-8\"><title>Heartstrings PQC Demo</title></head>\n"
        << "<body>\n"
        << "  <h1>Heartstrings HTTP/HTTPS Server</h1>\n"
        << "  <p>Served on port 35894. Over HTTPS with OpenSSL 3.5+, TLS 1.3 prefers X25519MLKEM768.</p>\n"
        << "</body></html>\n";
    return path;
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string mode = "https";
    int port = 35894;
    std::filesystem::path file_path;
    std::string cert_file;
    std::string key_file;
    std::filesystem::path pq_module;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else if (arg.starts_with("--mode=")) {
            mode = std::string(arg.substr(7));
        } else if (arg.starts_with("--port=")) {
            port = std::stoi(std::string(arg.substr(7)));
        } else if (arg.starts_with("--file=")) {
            file_path = std::string(arg.substr(7));
        } else if (arg.starts_with("--cert=")) {
            cert_file = std::string(arg.substr(7));
        } else if (arg.starts_with("--key=")) {
            key_file = std::string(arg.substr(6));
        } else if (arg.starts_with("--pq-module=")) {
            pq_module = std::string(arg.substr(12));
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            print_usage(argv[0]);
            return 1;
        }
    }

    if (file_path.empty()) {
        file_path = ensure_default_demo_file();
    }

    // In https / pqc-ohttp modes, bind the HTTP listener to an ephemeral port (0)
    // and bind HTTPS directly to the requested port (default 35894).
    const int http_port = (mode == "http") ? port : 0;
    socket_native server(http_port);
    g_server = &server;
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    if (auto linked = server.File_Link("/", file_path); !linked) {
        std::cerr << "File_Link failed: " << linked.error() << "\n";
        return 1;
    }

    if (mode == "https" || mode == "pqc-ohttp") {
        if (cert_file.empty() || key_file.empty()) {
            std::cerr << "--cert and --key are required for mode=" << mode << "\n";
            return 1;
        }
        auto tls = server.enable_tls(TLSConfiguration{
            .port = port,
            .certificate_chain_file = cert_file,
            .private_key_file = key_file,
        });
        if (!tls) {
            std::cerr << "enable_tls failed: " << tls.error() << "\n";
            return 1;
        }
    } else if (mode != "http") {
        std::cerr << "Invalid --mode=" << mode << " (expected http, https, or pqc-ohttp)\n";
        return 1;
    }

    if (mode == "pqc-ohttp") {
        if (pq_module.empty()) {
            std::cerr << "--pq-module is required for mode=pqc-ohttp\n";
            return 1;
        }
        auto pq = server.enable_post_quantum(
            pq_module, "/secure",
            [](const std::vector<std::uint8_t>& body) {
                return body;
            });
        if (!pq) {
            std::cerr << "enable_post_quantum failed: " << pq.error() << "\n";
            return 1;
        }
    }

    std::cout << "Starting Heartstrings demo server (mode=" << mode << ") on port " << port
              << " serving " << file_path << "\n"
              << "Press Ctrl+C to stop.\n";

    if (auto started = server.start(); !started) {
        std::cerr << "Server start error: " << started.error() << "\n";
        return 1;
    }

    if (auto res = server.run(); !res) {
        std::cerr << "Server error: " << res.error() << "\n";
        return 1;
    }
    return 0;
}

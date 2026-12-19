#include "Heartstrings.hpp"

#if defined(__APPLE__)
#include "non_blocking_native.h"
#else
#include "PortableServer.hpp"
#endif

#include <utility>

namespace Heartstrings {

class Server::Implementation {
public:
    Implementation(int port, std::chrono::milliseconds request_read_timeout)
        : server(port, request_read_timeout) {}

    socket_native server;
};

Server::Server(int port)
    : Server(port, std::chrono::seconds(30)) {}

Server::Server(int port, std::chrono::milliseconds request_read_timeout)
    : implementation_(std::make_unique<Implementation>(port, request_read_timeout)) {}

Server::~Server() = default;
Server::Server(Server&&) noexcept = default;
Server& Server::operator=(Server&&) noexcept = default;

std::expected<void, std::string> Server::enable_tls(TLSConfiguration configuration) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    ::TLSConfiguration internal_configuration{
        .port = configuration.port,
        .certificate_chain_file = std::move(configuration.certificate_chain_file),
        .private_key_file = std::move(configuration.private_key_file),
        .require_client_certificate = configuration.require_client_certificate,
        .client_ca_file = std::move(configuration.client_ca_file),
        .enable_post_quantum = configuration.enable_post_quantum
    };
    return implementation_->server.enable_tls(std::move(internal_configuration));
}

std::expected<void, std::string> Server::enable_post_quantum(
    std::filesystem::path module, std::string route, EncryptedHandler handler) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.enable_post_quantum(std::move(module), std::move(route), std::move(handler));
}

std::expected<std::vector<std::uint8_t>, std::string> Server::post_quantum_configuration() const {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.post_quantum_configuration();
}

std::expected<void, std::string> Server::enable_foundationdb_crud(FoundationDBConfig config) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.enable_foundationdb_crud(std::move(config));
}

std::expected<void, std::string> Server::enable_script_crud(ScriptCrudConfig config) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.enable_script_crud(std::move(config));
}

std::expected<void, std::string> Server::set_maximum_connections(std::size_t maximum_connections) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.set_maximum_connections(maximum_connections);
}

std::expected<void, std::string> Server::set_memory_budget(std::size_t bytes) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.set_memory_budget(bytes);
}

std::expected<void, std::string> Server::File_Link(
    std::string route,
    std::filesystem::path file) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.File_Link(std::move(route), std::move(file));
}

std::expected<void, std::string> Server::File_Link(
    std::string host,
    std::string route,
    std::filesystem::path file) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.File_Link(std::move(host), std::move(route), std::move(file));
}

std::expected<void, std::string> Server::Directory_Link(
    std::string route_prefix,
    std::filesystem::path directory) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.Directory_Link(std::move(route_prefix), std::move(directory));
}

std::expected<void, std::string> Server::Directory_Link(
    std::string host,
    std::string route_prefix,
    std::filesystem::path directory) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.Directory_Link(
        std::move(host), std::move(route_prefix), std::move(directory));
}

std::expected<int, std::string> Server::execute_script(
    const std::filesystem::path& script,
    ScriptShell shell) {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.execute_script(script, shell);
}

std::expected<void, std::string> Server::start() {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.start();
}

std::expected<void, std::string> Server::run() {
    if (!implementation_) return std::unexpected<std::string>("Server instance has been moved from");
    return implementation_->server.run();
}

void Server::stop() noexcept {
    if (implementation_) implementation_->server.stop();
}

int Server::port() const noexcept {
    return implementation_ ? implementation_->server.port() : 0;
}

int Server::https_port() const noexcept {
    return implementation_ ? implementation_->server.https_port() : 0;
}

} // namespace Heartstrings

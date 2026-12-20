#pragma once

#include <cctype>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace Heartstrings {

struct RoutingRule {
    std::string key;
    std::filesystem::path file_path;
};

struct ScriptRouteRule {
    std::string method; // GET, POST, PUT, DELETE, PATCH, or *
    std::string route;  // Normalized absolute path starting with '/'
    std::filesystem::path script_path;
};

struct ResolvedRule {
    std::string host; // Empty means match any host (path-only rule without domain).
    std::string route;
    std::filesystem::path file_path;
    bool is_directory = false;
};

struct ServerConfig {
    std::string name;
    int port = 0;
    std::string domain;
    std::string protocol;      // "http" or "https"
    bool post_quantum = false; // enables PQC TLS (X25519MLKEM768) and/or OHTTP when pq_module is set
    std::string mode;          // derived summary: "http", "https", or "pqc-ohttp"
    std::string tls_cert;
    std::string tls_key;
    std::string client_ca_file;
    bool require_client_certificate = false;
    std::filesystem::path pq_module;
    std::string pq_route = "/secure";
    std::optional<std::size_t> max_connections;
    std::optional<std::size_t> memory_budget;
    std::optional<std::string> bind_address;
    std::optional<std::size_t> request_timeout_ms;
    std::optional<std::size_t> tls_handshake_timeout_ms;
    std::optional<std::size_t> shutdown_timeout_ms;
    std::optional<std::size_t> rate_limit;
    std::optional<std::size_t> rate_limit_window_s;
    std::optional<std::size_t> rate_limit_max_tracked_ips;
    std::vector<std::string> trusted_proxies;
    std::string access_log_mode = "off"; // "off", "in_memory", or "on_disk"
    std::optional<std::size_t> access_log_memory_bytes;
    std::filesystem::path access_log_file;
    std::string log_format = "text"; // "text" or "json"
    std::string pattern_detection_mode = "off"; // "off", "shadow", or "enforce"
    std::filesystem::path pattern_weights_file;
    std::optional<float> pattern_threshold;
    std::optional<std::size_t> pattern_max_tracked_ips;
    std::optional<std::size_t> pattern_min_events_before_enforce;
    std::optional<bool> security_headers;
    std::optional<bool> hsts;
    std::optional<std::uint64_t> hsts_max_age;
    std::optional<std::string> cache_control;
    std::optional<std::string> health_route;
    std::optional<std::string> metrics_route;
    std::optional<int> redirect_https_port;
    std::filesystem::path error_page_404;
    std::filesystem::path error_page_500;
    bool db_crud = false;
    std::string db_backend = "foundationdb"; // "foundationdb" (default), "script", or "both"
    std::string db_route = "/api/db";
    std::filesystem::path fdb_cluster_file;
    std::filesystem::path fdb_library;
    int fdb_api_version = 730;
    std::string fdb_key_prefix;
    std::optional<std::size_t> fdb_timeout_ms;
    std::optional<std::size_t> script_crud_timeout_ms;
    std::optional<std::size_t> script_crud_max_output_bytes;
    std::string db_auth_token;
    std::vector<ScriptRouteRule> script_routes;
    std::vector<RoutingRule> rules;

    std::expected<std::vector<ResolvedRule>, std::string> resolve_rules() const {
        std::vector<ResolvedRule> resolved;
        resolved.reserve(rules.size());

        for (const auto& rule : rules) {
            if (rule.key.empty()) {
                return std::unexpected<std::string>(
                    "Config '" + name + "' contains an empty rule key");
            }
            if (rule.file_path.empty()) {
                return std::unexpected<std::string>(
                    "Config '" + name + "' rule '" + rule.key + "' file path cannot be empty");
            }

            std::string host;
            std::string route;

            if (rule.key.front() == '/') {
                host = domain;
                route = rule.key;
            } else if (rule.key == "@") {
                if (domain.empty()) {
                    return std::unexpected<std::string>(
                        "Config '" + name + "' uses '@' rule without a domain");
                }
                host = domain;
                route = "/";
            } else if (rule.key.starts_with("@/")) {
                if (domain.empty()) {
                    return std::unexpected<std::string>(
                        "Config '" + name + "' uses '" + rule.key + "' rule without a domain");
                }
                host = domain;
                route = rule.key.substr(1);
            } else {
                if (domain.empty()) {
                    return std::unexpected<std::string>(
                        "Config '" + name + "' uses subdomain rule '" + rule.key + "' without a domain");
                }
                const std::size_t slash = rule.key.find('/');
                std::string subdomain = (slash == std::string::npos)
                    ? rule.key
                    : rule.key.substr(0, slash);
                route = (slash == std::string::npos)
                    ? "/"
                    : rule.key.substr(slash);

                if (subdomain.empty() || subdomain.front() == '.' || subdomain.back() == '.') {
                    return std::unexpected<std::string>(
                        "Config '" + name + "' has invalid subdomain in rule '" + rule.key + "'");
                }
                for (char& ch : subdomain) {
                    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                }
                host = subdomain + "." + domain;
            }

            bool is_directory = false;
            if (route.ends_with("/*")) {
                is_directory = true;
                route.erase(route.size() - 2);
                if (route.empty()) route = "/";
            }

            std::string raw_path = rule.file_path.string();
            if (raw_path.size() > 1 && raw_path.back() == '/') {
                is_directory = true;
                while (raw_path.size() > 1 && raw_path.back() == '/') {
                    raw_path.pop_back();
                }
            }
            std::filesystem::path normalized_path(raw_path);

            if (!is_directory && normalized_path.filename().empty()) {
                return std::unexpected<std::string>(
                    "Config '" + name + "' rule '" + rule.key + "' file path must include a filename");
            }

            if (route.empty() || route.front() != '/' ||
                route.find('?') != std::string::npos || route.find('#') != std::string::npos ||
                route.find('*') != std::string::npos) {
                return std::unexpected<std::string>(
                    "Config '" + name + "' rule '" + rule.key +
                    "' must resolve to an absolute URL path without query, fragment, or mid-path wildcard");
            }

            while (route.size() > 1 && route.back() == '/') {
                route.pop_back();
            }

            resolved.push_back(ResolvedRule{
                .host = std::move(host),
                .route = std::move(route),
                .file_path = std::move(normalized_path),
                .is_directory = is_directory
            });
        }

        return resolved;
    }
};

class ConfigParser {
private:
    std::string_view input_;
    std::size_t pos_ = 0;
    std::size_t line_ = 1;
    std::size_t col_ = 1;

    explicit ConfigParser(std::string_view input) : input_(input) {}

    bool eof() const noexcept { return pos_ >= input_.size(); }

    char peek(std::size_t offset = 0) const noexcept {
        return (pos_ + offset < input_.size()) ? input_[pos_ + offset] : '\0';
    }

    char advance() noexcept {
        if (eof()) return '\0';
        const char ch = input_[pos_++];
        if (ch == '\n') {
            ++line_;
            col_ = 1;
        } else {
            ++col_;
        }
        return ch;
    }

    std::string error_at(std::size_t line, std::size_t col, std::string_view message) const {
        return "Config parse error at line " + std::to_string(line) +
               ", column " + std::to_string(col) + ": " + std::string(message);
    }

    std::string error_here(std::string_view message) const {
        return error_at(line_, col_, message);
    }

    void skip_whitespace_and_comments() noexcept {
        while (!eof()) {
            const char ch = peek();
            if (std::isspace(static_cast<unsigned char>(ch))) {
                advance();
            } else if (ch == '#') {
                while (!eof() && peek() != '\n') {
                    advance();
                }
            } else {
                break;
            }
        }
    }

    bool consume_literal(std::string_view literal) noexcept {
        if (input_.substr(pos_, literal.size()) != literal) {
            return false;
        }
        for (std::size_t i = 0; i < literal.size(); ++i) {
            advance();
        }
        return true;
    }

    static bool is_ident_char(char ch) noexcept {
        const unsigned char uch = static_cast<unsigned char>(ch);
        return std::isalnum(uch) != 0 || ch == '_' || ch == '-';
    }

    std::expected<std::string, std::string> parse_quoted_string() {
        const std::size_t start_line = line_;
        const std::size_t start_col = col_;
        if (peek() != '"') {
            return std::unexpected<std::string>(error_here("Expected '\"'"));
        }
        advance(); // opening quote

        std::string result;
        while (!eof()) {
            const char ch = advance();
            if (ch == '"') {
                return result;
            }
            if (ch == '\\') {
                if (eof()) {
                    return std::unexpected<std::string>(
                        error_at(start_line, start_col, "Unterminated escape sequence in string"));
                }
                const char escaped = advance();
                switch (escaped) {
                    case '"': result.push_back('"'); break;
                    case '\\': result.push_back('\\'); break;
                    case 'n': result.push_back('\n'); break;
                    case 'r': result.push_back('\r'); break;
                    case 't': result.push_back('\t'); break;
                    default:
                        return std::unexpected<std::string>(
                            error_here(std::string("Unsupported escape sequence '\\") + escaped + "'"));
                }
            } else if (ch == '\0') {
                return std::unexpected<std::string>(
                    error_at(start_line, start_col, "Embedded NUL byte is not allowed in string literal"));
            } else if (ch == '\n' || ch == '\r') {
                return std::unexpected<std::string>(
                    error_at(start_line, start_col, "Unterminated string literal"));
            } else {
                result.push_back(ch);
            }
        }

        return std::unexpected<std::string>(
            error_at(start_line, start_col, "Unterminated string literal"));
    }

    std::expected<std::string, std::string> parse_identifier() {
        const std::size_t start = pos_;
        while (!eof() && is_ident_char(peek())) {
            advance();
        }
        if (pos_ == start) {
            return std::unexpected<std::string>(error_here("Expected identifier"));
        }
        return std::string(input_.substr(start, pos_ - start));
    }

    std::expected<std::string, std::string> parse_value() {
        skip_whitespace_and_comments();
        if (eof()) {
            return std::unexpected<std::string>(error_here("Expected value"));
        }
        if (peek() == '"') {
            return parse_quoted_string();
        }
        const std::size_t start = pos_;
        while (!eof()) {
            const char ch = peek();
            if (ch == '\0') {
                return std::unexpected<std::string>(error_here("Null byte is not allowed in configuration value"));
            }
            if (std::isspace(static_cast<unsigned char>(ch)) ||
                ch == '#' || ch == '(' || ch == ')' || ch == ',') {
                break;
            }
            if (ch == ':' && peek(1) == ':') {
                break;
            }
            advance();
        }
        if (pos_ == start) {
            return std::unexpected<std::string>(error_here("Expected value"));
        }
        return std::string(input_.substr(start, pos_ - start));
    }

    static std::string to_lower_copy(std::string_view value) {
        std::string out(value);
        for (char& ch : out) {
            ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        }
        return out;
    }

    static std::expected<std::size_t, std::string> parse_positive_size(std::string_view raw) {
        if (raw.empty()) {
            return std::unexpected<std::string>("Expected positive integer");
        }
        std::size_t value = 0;
        const char* begin = raw.data();
        const char* end = raw.data() + raw.size();
        const auto [ptr, ec] = std::from_chars(begin, end, value);
        if (ec != std::errc{} || ptr != end || value == 0) {
            return std::unexpected<std::string>("Invalid positive integer '" + std::string(raw) + "'");
        }
        return value;
    }

    static std::expected<bool, std::string> parse_bool(std::string_view raw) {
        const std::string lower = to_lower_copy(raw);
        if (lower == "true" || lower == "on" || lower == "1" || lower == "yes") return true;
        if (lower == "false" || lower == "off" || lower == "0" || lower == "no") return false;
        return std::unexpected<std::string>("Invalid boolean value '" + std::string(raw) + "'");
    }

    std::expected<std::vector<RoutingRule>, std::string> parse_rules_block() {
        skip_whitespace_and_comments();
        if (!consume_literal("(")) {
            return std::unexpected<std::string>(error_here("Expected '(' after 'rules'"));
        }

        std::vector<RoutingRule> rules;
        while (true) {
            skip_whitespace_and_comments();
            if (eof()) {
                return std::unexpected<std::string>(error_here("Unterminated rules(...) block"));
            }
            if (peek() == ')') {
                advance();
                break;
            }

            const std::size_t key_line = line_;
            const std::size_t key_col = col_;
            auto key = (peek() == '"') ? parse_quoted_string() : parse_value();
            if (!key) return std::unexpected<std::string>(key.error());
            if (key->empty()) {
                return std::unexpected<std::string>(
                    error_at(key_line, key_col, "Rule key cannot be empty"));
            }

            skip_whitespace_and_comments();
            if (!consume_literal("=>")) {
                return std::unexpected<std::string>(
                    error_here("Expected '=>' between rule key and file path"));
            }

            skip_whitespace_and_comments();
            const std::size_t path_line = line_;
            const std::size_t path_col = col_;
            auto file_path = (peek() == '"') ? parse_quoted_string() : parse_value();
            if (!file_path) return std::unexpected<std::string>(file_path.error());
            if (file_path->empty()) {
                return std::unexpected<std::string>(
                    error_at(path_line, path_col, "Rule file path cannot be empty"));
            }

            rules.push_back(RoutingRule{
                .key = std::move(*key),
                .file_path = std::filesystem::path(std::move(*file_path))
            });

            skip_whitespace_and_comments();
            if (peek() == ',') {
                advance();
                continue;
            }
            if (peek() == ')') {
                advance();
                break;
            }
            return std::unexpected<std::string>(
                error_here("Expected ',' or ')' after rule entry"));
        }

        return rules;
    }

    std::expected<std::vector<ScriptRouteRule>, std::string> parse_script_routes_block() {
        skip_whitespace_and_comments();
        if (!consume_literal("(")) {
            return std::unexpected<std::string>(error_here("Expected '(' after 'script_routes'"));
        }

        std::vector<ScriptRouteRule> routes;
        while (true) {
            skip_whitespace_and_comments();
            if (eof()) {
                return std::unexpected<std::string>(error_here("Unterminated script_routes(...) block"));
            }
            if (peek() == ')') {
                advance();
                break;
            }

            const std::size_t key_line = line_;
            const std::size_t key_col = col_;
            auto spec = (peek() == '"') ? parse_quoted_string() : parse_value();
            if (!spec) return std::unexpected<std::string>(spec.error());
            if (spec->empty()) {
                return std::unexpected<std::string>(
                    error_at(key_line, key_col, "Script route key cannot be empty"));
            }

            std::string method = "POST";
            std::string route = *spec;
            if (route.front() != '/') {
                const std::size_t space = route.find_first_of(" \t");
                if (space == std::string::npos) {
                    return std::unexpected<std::string>(
                        error_at(key_line, key_col,
                            "Script route '" + *spec + "' must be '<METHOD> /path' or '/path'"));
                }
                method = route.substr(0, space);
                for (char& ch : method) {
                    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
                }
                const std::size_t path_start = route.find_first_not_of(" \t", space);
                if (path_start == std::string::npos) {
                    return std::unexpected<std::string>(
                        error_at(key_line, key_col, "Script route is missing URL path"));
                }
                route = route.substr(path_start);
            }

            if (method != "GET" && method != "POST" && method != "PUT" &&
                method != "DELETE" && method != "PATCH" && method != "*") {
                return std::unexpected<std::string>(
                    error_at(key_line, key_col,
                        "Unsupported HTTP method '" + method + "' in script_routes"));
            }
            if (route.empty() || route.front() != '/' ||
                route.find('?') != std::string::npos || route.find('#') != std::string::npos) {
                return std::unexpected<std::string>(
                    error_at(key_line, key_col,
                        "Script route path '" + route + "' must be an absolute URL path without query or fragment"));
            }
            while (route.size() > 1 && route.back() == '/') {
                route.pop_back();
            }

            skip_whitespace_and_comments();
            if (!consume_literal("=>")) {
                return std::unexpected<std::string>(
                    error_here("Expected '=>' between script route and script path"));
            }

            skip_whitespace_and_comments();
            const std::size_t path_line = line_;
            const std::size_t path_col = col_;
            auto script_path = (peek() == '"') ? parse_quoted_string() : parse_value();
            if (!script_path) return std::unexpected<std::string>(script_path.error());
            if (script_path->empty()) {
                return std::unexpected<std::string>(
                    error_at(path_line, path_col, "Script path cannot be empty"));
            }

            routes.push_back(ScriptRouteRule{
                .method = std::move(method),
                .route = std::move(route),
                .script_path = std::filesystem::path(std::move(*script_path))
            });

            skip_whitespace_and_comments();
            if (peek() == ',') {
                advance();
                continue;
            }
            if (peek() == ')') {
                advance();
                break;
            }
            return std::unexpected<std::string>(
                error_here("Expected ',' or ')' after script_routes entry"));
        }

        return routes;
    }

    std::expected<ServerConfig, std::string> parse_config_block() {
        skip_whitespace_and_comments();
        const std::size_t kw_line = line_;
        const std::size_t kw_col = col_;
        auto keyword = parse_identifier();
        if (!keyword || *keyword != "config") {
            return std::unexpected<std::string>(
                error_at(kw_line, kw_col, "Expected 'config' block header"));
        }

        skip_whitespace_and_comments();
        const std::size_t name_line = line_;
        const std::size_t name_col = col_;
        auto name = (peek() == '"') ? parse_quoted_string() : parse_identifier();
        if (!name || name->empty()) {
            return std::unexpected<std::string>(
                error_at(name_line, name_col, "Expected config name after 'config'"));
        }

        ServerConfig config;
        config.name = std::move(*name);
        std::unordered_set<std::string> seen_directives;
        bool saw_econfig = false;
        bool explicit_post_quantum = false;

        while (true) {
            skip_whitespace_and_comments();
            if (eof()) {
                return std::unexpected<std::string>(
                    error_here("Unexpected end of file before ':: econfig' in config '" + config.name + "'"));
            }
            if (!consume_literal("::")) {
                return std::unexpected<std::string>(
                    error_here("Expected '::' directive separator in config '" + config.name + "'"));
            }

            skip_whitespace_and_comments();
            const std::size_t dir_line = line_;
            const std::size_t dir_col = col_;
            auto directive = parse_identifier();
            if (!directive) {
                return std::unexpected<std::string>(
                    error_at(dir_line, dir_col, "Expected directive name after '::'"));
            }

            if (*directive == "econfig") {
                saw_econfig = true;
                break;
            }

            if (*directive == "rules") {
                auto parsed_rules = parse_rules_block();
                if (!parsed_rules) return std::unexpected<std::string>(parsed_rules.error());
                config.rules.insert(
                    config.rules.end(),
                    std::make_move_iterator(parsed_rules->begin()),
                    std::make_move_iterator(parsed_rules->end()));
                continue;
            }

            if (*directive == "script_routes") {
                auto parsed_scripts = parse_script_routes_block();
                if (!parsed_scripts) return std::unexpected<std::string>(parsed_scripts.error());
                config.script_routes.insert(
                    config.script_routes.end(),
                    std::make_move_iterator(parsed_scripts->begin()),
                    std::make_move_iterator(parsed_scripts->end()));
                continue;
            }

            std::string canonical_directive = *directive;
            if (canonical_directive == "pqc") canonical_directive = "post_quantum";
            else if (canonical_directive == "bind") canonical_directive = "bind_address";

            if (!seen_directives.insert(canonical_directive).second) {
                return std::unexpected<std::string>(
                    error_at(dir_line, dir_col, "Duplicate directive '" + *directive + "' in config '" + config.name + "'"));
            }

            skip_whitespace_and_comments();
            if (!consume_literal("=")) {
                return std::unexpected<std::string>(
                    error_here("Expected '=' after directive '" + *directive + "'"));
            }

            const std::size_t val_line = line_;
            const std::size_t val_col = col_;
            auto value = parse_value();
            if (!value) return std::unexpected<std::string>(value.error());

            if (*directive == "port") {
                auto parsed = parse_positive_size(*value);
                if (!parsed || *parsed > 65535) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "Port must be an integer between 1 and 65535"));
                }
                config.port = static_cast<int>(*parsed);
            } else if (*directive == "domain") {
                std::string normalized = to_lower_copy(*value);
                while (!normalized.empty() && normalized.back() == '.') {
                    normalized.pop_back();
                }
                if (normalized.empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "Domain cannot be empty"));
                }
                bool invalid_domain = false;
                if (normalized.front() == '[') {
                    if (normalized.back() != ']' || normalized.size() < 3) {
                        invalid_domain = true;
                    } else {
                        for (std::size_t i = 1; i + 1 < normalized.size(); ++i) {
                            const char c = normalized[i];
                            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':' || c == '.')) {
                                invalid_domain = true;
                                break;
                            }
                        }
                    }
                } else {
                    for (const char c : normalized) {
                        const auto byte = static_cast<unsigned char>(c);
                        if (byte <= 0x20 || byte >= 0x7f ||
                            c == '/' || c == ':' || c == '?' || c == '#' || c == '@') {
                            invalid_domain = true;
                            break;
                        }
                    }
                }
                if (invalid_domain) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "Invalid domain '" + *value + "'"));
                }
                config.domain = std::move(normalized);
            } else if (*directive == "protocol") {
                std::string normalized = to_lower_copy(*value);
                if (normalized != "http" && normalized != "https") {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "Invalid protocol '" + *value + "' (expected http or https)"));
                }
                config.protocol = std::move(normalized);
            } else if (*directive == "post_quantum" || *directive == "pqc") {
                auto flag = parse_bool(*value);
                if (!flag) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, flag.error()));
                }
                config.post_quantum = *flag;
                explicit_post_quantum = true;
            } else if (*directive == "mode") {
                std::string normalized = to_lower_copy(*value);
                if (normalized != "http" && normalized != "https" && normalized != "pqc-ohttp") {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "Invalid mode '" + *value + "' (expected http, https, or pqc-ohttp)"));
                }
                config.mode = std::move(normalized);
            } else if (*directive == "tls_cert") {
                config.tls_cert = std::move(*value);
            } else if (*directive == "tls_key") {
                config.tls_key = std::move(*value);
            } else if (*directive == "client_ca") {
                config.client_ca_file = std::move(*value);
            } else if (*directive == "require_client_cert") {
                auto flag = parse_bool(*value);
                if (!flag) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, flag.error()));
                }
                config.require_client_certificate = *flag;
            } else if (*directive == "pq_module") {
                config.pq_module = std::filesystem::path(std::move(*value));
            } else if (*directive == "pq_route") {
                if (value->empty() || value->front() != '/' ||
                    value->find('?') != std::string::npos || value->find('#') != std::string::npos) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "pq_route must be an absolute path starting with '/' without '?' or '#'"));
                }
                std::string route = std::move(*value);
                while (route.size() > 1 && route.back() == '/') {
                    route.pop_back();
                }
                config.pq_route = std::move(route);
            } else if (*directive == "max_connections") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.max_connections = *parsed;
            } else if (*directive == "memory_budget") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.memory_budget = *parsed;
            } else if (*directive == "request_timeout_ms") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.request_timeout_ms = *parsed;
            } else if (*directive == "tls_handshake_timeout_ms") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.tls_handshake_timeout_ms = *parsed;
            } else if (*directive == "bind" || *directive == "bind_address") {
                if (value->empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "Bind address cannot be empty"));
                }
                config.bind_address = std::move(*value);
            } else if (*directive == "shutdown_timeout_ms") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.shutdown_timeout_ms = *parsed;
            } else if (*directive == "rate_limit") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.rate_limit = *parsed;
            } else if (*directive == "rate_limit_window_s") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.rate_limit_window_s = *parsed;
            } else if (*directive == "rate_limit_max_tracked_ips") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.rate_limit_max_tracked_ips = *parsed;
            } else if (*directive == "trusted_proxies") {
                std::size_t begin = 0;
                while (begin <= value->size()) {
                    const std::size_t comma = value->find(',', begin);
                    const std::string_view part = (comma == std::string::npos)
                        ? std::string_view(*value).substr(begin)
                        : std::string_view(*value).substr(begin, comma - begin);
                    const std::size_t start = part.find_first_not_of(" \t");
                    if (start != std::string_view::npos) {
                        const std::size_t end = part.find_last_not_of(" \t");
                        config.trusted_proxies.emplace_back(part.substr(start, end - start + 1));
                    }
                    if (comma == std::string::npos) break;
                    begin = comma + 1;
                }
            } else if (*directive == "access_log") {
                const std::string lower = to_lower_copy(*value);
                if (lower == "off") {
                    config.access_log_mode = "off";
                } else if (lower == "in memory" || lower == "in_memory" || lower == "memory") {
                    config.access_log_mode = "in_memory";
                } else if (lower == "on disk" || lower == "on_disk" || lower == "disk") {
                    config.access_log_mode = "on_disk";
                } else {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col,
                            "Invalid access_log '" + *value + "' (expected \"In memory\", \"On disk\", or \"Off\")"));
                }
            } else if (*directive == "access_log_file") {
                if (value->empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "access_log_file cannot be empty"));
                }
                config.access_log_file = std::filesystem::path(std::move(*value));
            } else if (*directive == "access_log_memory_bytes") {
                auto parsed = parse_positive_size(*value);
                if (!parsed || *parsed < 20) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "access_log_memory_bytes must be an integer >= 20"));
                }
                config.access_log_memory_bytes = *parsed;
            } else if (*directive == "log_format") {
                const std::string lower = to_lower_copy(*value);
                if (lower != "text" && lower != "json") {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "Invalid log_format '" + *value + "' (expected text or json)"));
                }
                config.log_format = lower;
            } else if (*directive == "pattern_detection") {
                const std::string lower = to_lower_copy(*value);
                if (lower != "off" && lower != "shadow" && lower != "enforce") {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col,
                            "Invalid pattern_detection '" + *value + "' (expected off, shadow, or enforce)"));
                }
                config.pattern_detection_mode = lower;
            } else if (*directive == "pattern_weights_file") {
                if (value->empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "pattern_weights_file cannot be empty"));
                }
                config.pattern_weights_file = std::filesystem::path(std::move(*value));
            } else if (*directive == "pattern_threshold") {
                float threshold = 0.0f;
                const char* begin = value->data();
                const char* end = value->data() + value->size();
                const auto [ptr, ec] = std::from_chars(begin, end, threshold);
                if (ec != std::errc{} || ptr != end || !std::isfinite(threshold) ||
                    !(0.0f < threshold && threshold < 1.0f)) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col,
                            "pattern_threshold must be a finite floating-point number strictly between 0.0 and 1.0"));
                }
                config.pattern_threshold = threshold;
            } else if (*directive == "pattern_max_tracked_ips") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.pattern_max_tracked_ips = *parsed;
            } else if (*directive == "pattern_min_events_before_enforce") {
                auto parsed = parse_positive_size(*value);
                if (!parsed || *parsed > 16) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col,
                            "pattern_min_events_before_enforce must be an integer between 1 and 16"));
                }
                config.pattern_min_events_before_enforce = *parsed;
            } else if (*directive == "security_headers") {
                auto flag = parse_bool(*value);
                if (!flag) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, flag.error()));
                }
                config.security_headers = *flag;
            } else if (*directive == "hsts") {
                auto flag = parse_bool(*value);
                if (!flag) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, flag.error()));
                }
                config.hsts = *flag;
            } else if (*directive == "hsts_max_age") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.hsts_max_age = static_cast<std::uint64_t>(*parsed);
            } else if (*directive == "cache_control") {
                for (const unsigned char ch : *value) {
                    if (ch == '\r' || ch == '\n' || ch == '\0' ||
                        (ch < 0x20 && ch != '\t') || ch == 0x7f) {
                        return std::unexpected<std::string>(
                            error_at(val_line, val_col,
                                     "cache_control must not contain CR, LF, NUL, or control characters"));
                    }
                }
                config.cache_control = std::move(*value);
            } else if (*directive == "health_route") {
                if (value->empty() || value->front() != '/' ||
                    value->find('?') != std::string::npos || value->find('#') != std::string::npos) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "health_route must be an absolute path starting with '/' without '?' or '#'"));
                }
                std::string route = std::move(*value);
                while (route.size() > 1 && route.back() == '/') {
                    route.pop_back();
                }
                config.health_route = std::move(route);
            } else if (*directive == "metrics_route") {
                if (value->empty() || value->front() != '/' ||
                    value->find('?') != std::string::npos || value->find('#') != std::string::npos) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "metrics_route must be an absolute path starting with '/' without '?' or '#'"));
                }
                std::string route = std::move(*value);
                while (route.size() > 1 && route.back() == '/') {
                    route.pop_back();
                }
                config.metrics_route = std::move(route);
            } else if (*directive == "redirect_https_port") {
                auto parsed = parse_positive_size(*value);
                if (!parsed || *parsed > 65535) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "redirect_https_port must be between 1 and 65535"));
                }
                config.redirect_https_port = static_cast<int>(*parsed);
            } else if (*directive == "error_page_404") {
                if (value->empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "error_page_404 cannot be empty"));
                }
                config.error_page_404 = std::filesystem::path(std::move(*value));
            } else if (*directive == "error_page_500") {
                if (value->empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "error_page_500 cannot be empty"));
                }
                config.error_page_500 = std::filesystem::path(std::move(*value));
            } else if (*directive == "db_crud") {
                auto flag = parse_bool(*value);
                if (!flag) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, flag.error()));
                }
                config.db_crud = *flag;
            } else if (*directive == "db_backend") {
                std::string lower = to_lower_copy(*value);
                if (lower == "fdb") lower = "foundationdb";
                if (lower != "foundationdb" && lower != "script" && lower != "both") {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col,
                            "Invalid db_backend '" + *value + "' (expected foundationdb, script, or both)"));
                }
                config.db_backend = std::move(lower);
            } else if (*directive == "db_route") {
                if (value->empty() || value->front() != '/' ||
                    value->find('?') != std::string::npos || value->find('#') != std::string::npos) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "db_route must be an absolute path starting with '/'"));
                }
                std::string route = std::move(*value);
                while (route.size() > 1 && route.back() == '/') {
                    route.pop_back();
                }
                config.db_route = std::move(route);
            } else if (*directive == "fdb_cluster_file") {
                if (value->empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "fdb_cluster_file cannot be empty"));
                }
                config.fdb_cluster_file = std::filesystem::path(std::move(*value));
            } else if (*directive == "fdb_library") {
                if (value->empty()) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "fdb_library cannot be empty"));
                }
                config.fdb_library = std::filesystem::path(std::move(*value));
            } else if (*directive == "fdb_api_version") {
                auto parsed = parse_positive_size(*value);
                if (!parsed || *parsed > 10000) {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "fdb_api_version must be a positive integer"));
                }
                config.fdb_api_version = static_cast<int>(*parsed);
            } else if (*directive == "fdb_key_prefix") {
                config.fdb_key_prefix = std::move(*value);
            } else if (*directive == "fdb_timeout_ms") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.fdb_timeout_ms = *parsed;
            } else if (*directive == "script_crud_timeout_ms") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.script_crud_timeout_ms = *parsed;
            } else if (*directive == "script_crud_max_output_bytes") {
                auto parsed = parse_positive_size(*value);
                if (!parsed) {
                    return std::unexpected<std::string>(error_at(val_line, val_col, parsed.error()));
                }
                config.script_crud_max_output_bytes = *parsed;
            } else if (*directive == "db_auth_token") {
                config.db_auth_token = std::move(*value);
            } else {
                return std::unexpected<std::string>(
                    error_at(dir_line, dir_col, "Unknown directive '" + *directive + "'"));
            }
        }

        if (!saw_econfig) {
            return std::unexpected<std::string>(
                error_here("Config '" + config.name + "' is missing ':: econfig'"));
        }

        if (config.port <= 0) {
            return std::unexpected<std::string>(
                "Config '" + config.name + "' is missing required 'port' directive");
        }

        // Resolve protocol (http vs https)
        if (config.protocol.empty()) {
            if (config.mode == "http") {
                config.protocol = "http";
            } else if (config.mode == "https" || config.mode == "pqc-ohttp") {
                config.protocol = "https";
            } else if (!config.tls_cert.empty() || !config.tls_key.empty()) {
                config.protocol = "https";
            } else {
                config.protocol = "http";
            }
        } else if (!config.mode.empty()) {
            const std::string mode_protocol = (config.mode == "http") ? "http" : "https";
            if (config.protocol != mode_protocol) {
                return std::unexpected<std::string>(
                    "Config '" + config.name + "' has conflicting protocol='" + config.protocol +
                    "' and mode='" + config.mode + "'");
            }
        }

        // Resolve post_quantum flag
        if (!explicit_post_quantum) {
            config.post_quantum = (config.mode == "pqc-ohttp" || !config.pq_module.empty());
        } else {
            if (!config.post_quantum && config.mode == "pqc-ohttp") {
                return std::unexpected<std::string>(
                    "Config '" + config.name + "' has conflicting post_quantum=off and mode=pqc-ohttp");
            }
            if (!config.post_quantum && !config.pq_module.empty()) {
                return std::unexpected<std::string>(
                    "Config '" + config.name + "' specifies 'pq_module' while post_quantum=off");
            }
        }

        if (config.protocol == "https" &&
            (config.tls_cert.empty() || config.tls_key.empty())) {
            return std::unexpected<std::string>(
                "Config '" + config.name + "' with protocol=https requires both 'tls_cert' and 'tls_key'");
        }

        if (config.protocol == "http" && config.post_quantum && config.pq_module.empty()) {
            return std::unexpected<std::string>(
                "Config '" + config.name + "' has post_quantum=on with protocol=http, which requires 'pq_module' (or use protocol=https)");
        }

        if (config.mode == "pqc-ohttp" && config.pq_module.empty()) {
            return std::unexpected<std::string>(
                "Config '" + config.name + "' with mode 'pqc-ohttp' requires 'pq_module'");
        }

        if (config.mode.empty()) {
            if (config.post_quantum && !config.pq_module.empty()) {
                config.mode = "pqc-ohttp";
            } else {
                config.mode = config.protocol;
            }
        }

        if (config.pattern_detection_mode != "off" && config.pattern_weights_file.empty()) {
            return std::unexpected<std::string>(
                "Config '" + config.name + "' with pattern_detection='" + config.pattern_detection_mode +
                "' requires 'pattern_weights_file'");
        }

        if (config.db_crud) {
            if (config.fdb_key_prefix.empty()) {
                config.fdb_key_prefix = config.name + "/";
            }
            if ((config.db_backend == "script" || config.db_backend == "both") &&
                config.script_routes.empty()) {
                return std::unexpected<std::string>(
                    "Config '" + config.name + "' with db_backend='" + config.db_backend +
                    "' requires at least one entry in script_routes(...)");
            }
        }

        if (config.rules.empty() && !config.redirect_https_port.has_value() && !config.db_crud) {
            return std::unexpected<std::string>(
                "Config '" + config.name + "' must define at least one rule in rules(...)");
        }

        if (auto resolved = config.resolve_rules(); !resolved) {
            return std::unexpected<std::string>(resolved.error());
        }

        return config;
    }

    std::expected<std::vector<ServerConfig>, std::string> parse_all() {
        std::vector<ServerConfig> configs;
        std::unordered_set<std::string> seen_names;

        while (true) {
            skip_whitespace_and_comments();
            if (eof()) break;

            auto block = parse_config_block();
            if (!block) return std::unexpected<std::string>(block.error());
            if (!seen_names.insert(block->name).second) {
                return std::unexpected<std::string>(
                    "Duplicate config name '" + block->name + "'");
            }
            configs.push_back(std::move(*block));
        }

        if (configs.empty()) {
            return std::unexpected<std::string>("Config file contains no 'config ... :: econfig' blocks");
        }

        return configs;
    }

public:
    static std::expected<std::vector<ServerConfig>, std::string> parse(std::string_view input) {
        ConfigParser parser(input);
        return parser.parse_all();
    }

    static std::expected<std::vector<ServerConfig>, std::string> parse_file(
        const std::filesystem::path& path) {
        std::ifstream file(path);
        if (!file.is_open()) {
            return std::unexpected<std::string>(
                "Could not open config file: " + path.string());
        }
        std::ostringstream buffer;
        buffer << file.rdbuf();
        if (file.bad()) {
            return std::unexpected<std::string>(
                "Failed to read config file: " + path.string());
        }
        return parse(buffer.str());
    }
};

} // namespace Heartstrings

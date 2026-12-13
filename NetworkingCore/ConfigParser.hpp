#pragma once

#include <cctype>
#include <charconv>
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
    std::optional<std::size_t> request_timeout_ms;
    std::optional<std::size_t> tls_handshake_timeout_ms;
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

            if (!seen_directives.insert(*directive).second) {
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
                if (value->empty() || value->front() != '/') {
                    return std::unexpected<std::string>(
                        error_at(val_line, val_col, "pq_route must start with '/'"));
                }
                config.pq_route = std::move(*value);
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

        if (config.rules.empty()) {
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

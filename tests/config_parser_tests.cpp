#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

#include "../NetworkingCore/ApplicationHandler.hpp"
#include "../NetworkingCore/ConfigParser.hpp"

#ifdef __APPLE__
#include <fcntl.h>
#include <sys/stat.h>
#include <cstdio>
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
        std::snprintf(content_type_out, static_cast<std::size_t>(content_type_capacity), "text/plain; charset=utf-8");
    }
    return 0;
}
#endif

namespace {

struct TempFiles {
    std::vector<std::filesystem::path> paths;

    ~TempFiles() {
        for (const auto& path : paths) {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    }

    std::filesystem::path create(std::string_view suffix, std::string_view contents) {
        const auto unique_part = std::chrono::steady_clock::now().time_since_epoch().count();
        const auto path = std::filesystem::temp_directory_path() /
            ("heartstrings-config-" + std::to_string(getpid()) + "-" +
             std::to_string(unique_part) + std::string(suffix));
        paths.push_back(path);
        std::ofstream file(path, std::ios::binary);
        file.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        if (!file) return {};
        return path;
    }
};

} // namespace

TEST(ConfigParser, parsesMultilineOptionAConfigWithComments) {
    const std::string input = R"(
# Primary web server
config main
:: port=8080
:: domain=Example.COM.
:: max_connections=256
:: memory_budget=1048576
:: rules(
    "blog" => "/var/www/blog/index.html", # blog subdomain
    "docs/guide" => "/var/www/docs/guide.html",
    "@"    => "/var/www/root/index.html",
)
:: econfig
)";

    auto parsed = Heartstrings::ConfigParser::parse(input);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 1U);

    const auto& cfg = (*parsed)[0];
    EXPECT_EQ(cfg.name, "main");
    EXPECT_EQ(cfg.port, 8080);
    EXPECT_EQ(cfg.domain, "example.com");
    EXPECT_EQ(cfg.mode, "http");
    ASSERT_TRUE(cfg.max_connections.has_value());
    EXPECT_EQ(*cfg.max_connections, 256U);
    ASSERT_TRUE(cfg.memory_budget.has_value());
    EXPECT_EQ(*cfg.memory_budget, 1048576U);
    ASSERT_EQ(cfg.rules.size(), 3U);

    auto resolved = cfg.resolve_rules();
    ASSERT_TRUE(resolved.has_value()) << resolved.error();
    ASSERT_EQ(resolved->size(), 3U);

    EXPECT_EQ((*resolved)[0].host, "blog.example.com");
    EXPECT_EQ((*resolved)[0].route, "/");
    EXPECT_EQ((*resolved)[0].file_path, "/var/www/blog/index.html");

    EXPECT_EQ((*resolved)[1].host, "docs.example.com");
    EXPECT_EQ((*resolved)[1].route, "/guide");
    EXPECT_EQ((*resolved)[1].file_path, "/var/www/docs/guide.html");

    EXPECT_EQ((*resolved)[2].host, "example.com");
    EXPECT_EQ((*resolved)[2].route, "/");
    EXPECT_EQ((*resolved)[2].file_path, "/var/www/root/index.html");
}

TEST(ConfigParser, parsesSingleLineAndMultipleBlocks) {
    const std::string input =
        "config http_site :: port=8080 :: domain=localhost :: rules( \"@\" => \"/tmp/index.html\" ) :: econfig\n"
        "config https_site :: port=8443 :: domain=localhost :: tls_cert=\"/tmp/cert.pem\" :: tls_key=\"/tmp/key.pem\" :: rules( \"/\" => \"/tmp/secure.html\" ) :: econfig\n";

    auto parsed = Heartstrings::ConfigParser::parse(input);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 2U);

    EXPECT_EQ((*parsed)[0].name, "http_site");
    EXPECT_EQ((*parsed)[0].mode, "http");
    EXPECT_EQ((*parsed)[1].name, "https_site");
    EXPECT_EQ((*parsed)[1].mode, "https");
    EXPECT_EQ((*parsed)[1].tls_cert, "/tmp/cert.pem");
    EXPECT_EQ((*parsed)[1].tls_key, "/tmp/key.pem");
}

TEST(ConfigParser, infersPqcOhttpMode) {
    const std::string input = R"(
config pq
:: port=35894
:: tls_cert="/certs/cert.pem"
:: tls_key="/certs/key.pem"
:: pq_module="/libs/libheartstrings_post_quantum.dylib"
:: pq_route="/ohttp"
:: rules(
    "/" => "/var/www/index.html"
)
:: econfig
)";

    auto parsed = Heartstrings::ConfigParser::parse(input);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 1U);
    EXPECT_EQ((*parsed)[0].mode, "pqc-ohttp");
    EXPECT_EQ((*parsed)[0].protocol, "https");
    EXPECT_TRUE((*parsed)[0].post_quantum);
    EXPECT_EQ((*parsed)[0].pq_route, "/ohttp");
}

TEST(ConfigParser, parsesExplicitProtocolAndPostQuantumCombinations) {
    const std::string input = R"(
config plain_http
:: protocol=http
:: post_quantum=off
:: port=8080
:: rules( "/" => "/var/www/index.html" )
:: econfig

config classical_https
:: protocol=https
:: post_quantum=off
:: port=8443
:: tls_cert="/certs/cert.pem"
:: tls_key="/certs/key.pem"
:: rules( "/" => "/var/www/index.html" )
:: econfig

config pq_https
:: protocol=https
:: post_quantum=on
:: port=9443
:: tls_cert="/certs/cert.pem"
:: tls_key="/certs/key.pem"
:: rules( "/" => "/var/www/index.html" )
:: econfig
)";

    auto parsed = Heartstrings::ConfigParser::parse(input);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 3U);

    EXPECT_EQ((*parsed)[0].protocol, "http");
    EXPECT_FALSE((*parsed)[0].post_quantum);

    EXPECT_EQ((*parsed)[1].protocol, "https");
    EXPECT_FALSE((*parsed)[1].post_quantum);

    EXPECT_EQ((*parsed)[2].protocol, "https");
    EXPECT_TRUE((*parsed)[2].post_quantum);

    // Invalid protocol/post_quantum combinations must fail
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(
        "config bad_proto :: protocol=ftp :: port=8080 :: rules( \"/\" => \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(
        "config bad_http_pq :: protocol=http :: post_quantum=on :: port=8080 :: rules( \"/\" => \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(
        "config bad_pq_conflict :: protocol=https :: post_quantum=off :: port=8443 :: tls_cert=\"/c.pem\" :: tls_key=\"/k.pem\" :: pq_module=\"/m.dylib\" :: rules( \"/\" => \"/a.html\" ) :: econfig").has_value());
}

TEST(ConfigParser, rejectsMalformedConfigs) {
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: port=8080 :: rules( \"/\" => \"/a.html\" )").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: port=70000 :: rules( \"/\" => \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: domain=example.com :: rules( \"@\" => \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: port=8080 :: unknown=1 :: rules( \"/\" => \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: port=8080 :: tls_cert=\"/c.pem\" :: rules( \"/\" => \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: port=8080 :: rules() :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: port=8080 :: rules( \"blog\" => \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse("config main :: port=8080 :: rules( \"/\" : \"/a.html\" ) :: econfig").has_value());
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(
        "config dup :: port=8080 :: rules( \"/\" => \"/a.html\" ) :: econfig\n"
        "config dup :: port=8081 :: rules( \"/\" => \"/b.html\" ) :: econfig").has_value());
}

TEST(ConfigParser, hostAwareRoutingAcceptsOnlyConfiguredRules) {
    TempFiles files;
    const auto blog_file = files.create("-blog.txt", "hello blog");
    const auto root_file = files.create("-root.txt", "hello root");
    ASSERT_FALSE(blog_file.empty());
    ASSERT_FALSE(root_file.empty());

    const std::string config_text =
        "config site\n"
        ":: port=8080\n"
        ":: domain=example.com\n"
        ":: rules(\n"
        "    \"blog\" => \"" + blog_file.string() + "\",\n"
        "    \"@\"    => \"" + root_file.string() + "\"\n"
        ")\n"
        ":: econfig\n";

    auto parsed = Heartstrings::ConfigParser::parse(config_text);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    auto resolved = (*parsed)[0].resolve_rules();
    ASSERT_TRUE(resolved.has_value()) << resolved.error();

    ApplicationHandler handler;
    for (const auto& rule : *resolved) {
        ASSERT_TRUE(handler.File_Link(rule.host, rule.route, rule.file_path).has_value());
    }

    // Matching subdomain with port in Host header
    HTTPRequest blog_req{
        .method = "GET",
        .target = "/",
        .version = "HTTP/1.1",
        .headers = {{"host", "Blog.Example.com:8080"}}
    };
    auto blog_resp = handler.handle(blog_req);
    ASSERT_EQ(blog_resp.response.statusCode, 200);
    ASSERT_TRUE(blog_resp.file.has_value());
    EXPECT_EQ(blog_resp.file->expected_name(), blog_file.filename().string());

    // Matching root domain
    HTTPRequest root_req{
        .method = "GET",
        .target = "/",
        .version = "HTTP/1.1",
        .headers = {{"host", "example.com"}}
    };
    auto root_resp = handler.handle(root_req);
    ASSERT_EQ(root_resp.response.statusCode, 200);
    ASSERT_TRUE(root_resp.file.has_value());
    EXPECT_EQ(root_resp.file->expected_name(), root_file.filename().string());

    // Unconfigured subdomain must be rejected with 404
    HTTPRequest unknown_host_req{
        .method = "GET",
        .target = "/",
        .version = "HTTP/1.1",
        .headers = {{"host", "admin.example.com"}}
    };
    auto unknown_resp = handler.handle(unknown_host_req);
    EXPECT_EQ(unknown_resp.response.statusCode, 404);
    EXPECT_FALSE(unknown_resp.file.has_value());
}

TEST(ConfigParser, parsesUrlPathAndDirectoryPrefixRules) {
    const std::string input = R"(
config paths
:: protocol=http
:: port=8080
:: domain=example.com
:: rules(
    "/about"        => "/var/www/about.html",
    "/static/*"     => "/var/www/static",
    "blog/assets/*" => "/var/www/blog_assets/"
)
:: econfig
)";

    auto parsed = Heartstrings::ConfigParser::parse(input);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    auto resolved = (*parsed)[0].resolve_rules();
    ASSERT_TRUE(resolved.has_value()) << resolved.error();
    ASSERT_EQ(resolved->size(), 3U);

    EXPECT_EQ((*resolved)[0].host, "example.com");
    EXPECT_EQ((*resolved)[0].route, "/about");
    EXPECT_FALSE((*resolved)[0].is_directory);

    EXPECT_EQ((*resolved)[1].host, "example.com");
    EXPECT_EQ((*resolved)[1].route, "/static");
    EXPECT_EQ((*resolved)[1].file_path, "/var/www/static");
    EXPECT_TRUE((*resolved)[1].is_directory);

    EXPECT_EQ((*resolved)[2].host, "blog.example.com");
    EXPECT_EQ((*resolved)[2].route, "/assets");
    EXPECT_EQ((*resolved)[2].file_path, "/var/www/blog_assets");
    EXPECT_TRUE((*resolved)[2].is_directory);
}

TEST(ConfigParser, parsesOptionalTimeoutDirectivesAndDefaultsToUnset) {
    const std::string with_timeouts = R"(
config timed
:: protocol=https
:: port=8443
:: domain=localhost
:: tls_cert="cert.pem"
:: tls_key="key.pem"
:: request_timeout_ms=5000
:: tls_handshake_timeout_ms=2500
:: rules(
    "@" => "index.html"
)
:: econfig
)";

    auto parsed = Heartstrings::ConfigParser::parse(with_timeouts);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 1U);
    ASSERT_TRUE((*parsed)[0].request_timeout_ms.has_value());
    EXPECT_EQ(*(*parsed)[0].request_timeout_ms, 5000U);
    ASSERT_TRUE((*parsed)[0].tls_handshake_timeout_ms.has_value());
    EXPECT_EQ(*(*parsed)[0].tls_handshake_timeout_ms, 2500U);

    const std::string without_timeouts = R"(
config defaults
:: protocol=http
:: port=8080
:: rules(
    "/" => "index.html"
)
:: econfig
)";

    auto parsed_defaults = Heartstrings::ConfigParser::parse(without_timeouts);
    ASSERT_TRUE(parsed_defaults.has_value()) << parsed_defaults.error();
    ASSERT_EQ(parsed_defaults->size(), 1U);
    EXPECT_FALSE((*parsed_defaults)[0].request_timeout_ms.has_value());
    EXPECT_FALSE((*parsed_defaults)[0].tls_handshake_timeout_ms.has_value());

    const std::string zero_timeout = R"(
config invalid_timeout
:: protocol=http
:: port=8080
:: tls_handshake_timeout_ms=0
:: rules(
    "/" => "index.html"
)
:: econfig
)";
    auto rejected = Heartstrings::ConfigParser::parse(zero_timeout);
    EXPECT_FALSE(rejected.has_value());
}

TEST(ConfigParser, parsesOptionalTier2DirectivesAndDefaultsToUnset) {
    const std::string configured = R"(
config prod
:: protocol=http
:: port=8080
:: bind="127.0.0.1"
:: memory_budget=134217728
:: shutdown_timeout_ms=8000
:: rate_limit=300
:: rate_limit_window_s=60
:: rate_limit_max_tracked_ips=10000
:: trusted_proxies="127.0.0.1, ::1, 10.0.0.1"
:: rules(
    "/" => "index.html"
)
:: econfig
)";

    auto parsed = Heartstrings::ConfigParser::parse(configured);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 1U);
    const auto& cfg = (*parsed)[0];
    ASSERT_TRUE(cfg.bind_address.has_value());
    EXPECT_EQ(*cfg.bind_address, "127.0.0.1");
    ASSERT_TRUE(cfg.memory_budget.has_value());
    EXPECT_EQ(*cfg.memory_budget, 134217728U);
    ASSERT_TRUE(cfg.shutdown_timeout_ms.has_value());
    EXPECT_EQ(*cfg.shutdown_timeout_ms, 8000U);
    ASSERT_TRUE(cfg.rate_limit.has_value());
    EXPECT_EQ(*cfg.rate_limit, 300U);
    ASSERT_TRUE(cfg.rate_limit_window_s.has_value());
    EXPECT_EQ(*cfg.rate_limit_window_s, 60U);
    ASSERT_TRUE(cfg.rate_limit_max_tracked_ips.has_value());
    EXPECT_EQ(*cfg.rate_limit_max_tracked_ips, 10000U);
    ASSERT_EQ(cfg.trusted_proxies.size(), 3U);
    EXPECT_EQ(cfg.trusted_proxies[0], "127.0.0.1");
    EXPECT_EQ(cfg.trusted_proxies[1], "::1");
    EXPECT_EQ(cfg.trusted_proxies[2], "10.0.0.1");

    const std::string defaults = R"(
config minimal
:: port=8080
:: rules(
    "/" => "index.html"
)
:: econfig
)";
    auto parsed_defaults = Heartstrings::ConfigParser::parse(defaults);
    ASSERT_TRUE(parsed_defaults.has_value()) << parsed_defaults.error();
    const auto& def = (*parsed_defaults)[0];
    EXPECT_FALSE(def.bind_address.has_value());
    EXPECT_FALSE(def.shutdown_timeout_ms.has_value());
    EXPECT_FALSE(def.rate_limit.has_value());
    EXPECT_FALSE(def.rate_limit_window_s.has_value());
    EXPECT_FALSE(def.rate_limit_max_tracked_ips.has_value());
    EXPECT_TRUE(def.trusted_proxies.empty());
}

TEST(ConfigParser, parsesOptionalTier3DirectivesIncludingAccessLogModes) {
    const std::string mem_cfg = R"(
config mem_logged
:: protocol=https
:: port=8443
:: tls_cert="cert.pem"
:: tls_key="key.pem"
:: access_log="In memory"
:: access_log_memory_bytes=4096
:: log_format=json
:: security_headers=on
:: hsts=on
:: hsts_max_age=86400
:: cache_control="public, max-age=3600"
:: health_route="/healthz"
:: metrics_route="/metrics"
:: error_page_404="www/404.html"
:: error_page_500="www/500.html"
:: rules(
    "/" => "index.html"
)
:: econfig
config disk_logged
:: protocol=http
:: port=80
:: access_log="On disk"
:: access_log_file="logs/http.log"
:: redirect_https_port=443
:: econfig
config off_logged
:: protocol=http
:: port=8081
:: access_log="Off"
:: rules(
    "/" => "index.html"
)
:: econfig
)";

    auto parsed = Heartstrings::ConfigParser::parse(mem_cfg);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 3U);

    const auto& c0 = (*parsed)[0];
    EXPECT_EQ(c0.access_log_mode, "in_memory");
    ASSERT_TRUE(c0.access_log_memory_bytes.has_value());
    EXPECT_EQ(*c0.access_log_memory_bytes, 4096U);
    EXPECT_EQ(c0.log_format, "json");
    EXPECT_EQ(c0.security_headers, true);
    EXPECT_EQ(c0.hsts, true);
    EXPECT_EQ(c0.hsts_max_age, 86400U);
    EXPECT_EQ(c0.cache_control, "public, max-age=3600");
    EXPECT_EQ(c0.health_route, "/healthz");
    EXPECT_EQ(c0.metrics_route, "/metrics");
    EXPECT_EQ(c0.error_page_404, "www/404.html");
    EXPECT_EQ(c0.error_page_500, "www/500.html");

    const auto& c1 = (*parsed)[1];
    EXPECT_EQ(c1.access_log_mode, "on_disk");
    EXPECT_EQ(c1.access_log_file, "logs/http.log");
    EXPECT_EQ(c1.redirect_https_port, 443);

    const auto& c2 = (*parsed)[2];
    EXPECT_EQ(c2.access_log_mode, "off");

    const std::string bad_log = R"(
config bad
:: port=8080
:: access_log="invalid_mode"
:: rules( "/" => "index.html" )
:: econfig
)";
    EXPECT_FALSE(Heartstrings::ConfigParser::parse(bad_log).has_value());
}

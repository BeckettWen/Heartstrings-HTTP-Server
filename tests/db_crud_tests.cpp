#include <gtest/gtest.h>

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include "NetworkingCore/ApplicationHandler.hpp"
#include "NetworkingCore/ConfigParser.hpp"

#ifdef __APPLE__
extern "C" std::int32_t heartstrings_swift_prepare_file_response(
    const char* path,
    std::int32_t is_get_request,
    std::int32_t* descriptor_out,
    std::uint64_t* size_out,
    char* content_type_out,
    std::uint32_t content_type_capacity) {
    (void)path;
    (void)is_get_request;
    (void)descriptor_out;
    (void)size_out;
    (void)content_type_out;
    (void)content_type_capacity;
    return 1;
}
#endif

namespace {

std::filesystem::path make_temp_dir(const std::string& tag) {
    auto dir = std::filesystem::temp_directory_path() /
        ("heartstrings_db_crud_" + tag + "_" + std::to_string(::getpid()));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir);
    return dir;
}

std::filesystem::path write_script(
    const std::filesystem::path& path,
    const std::string& content) {
    std::ofstream out(path);
    out << content;
    out.close();
    std::filesystem::permissions(
        path,
        std::filesystem::perms::owner_all |
            std::filesystem::perms::group_read | std::filesystem::perms::group_exec,
        std::filesystem::perm_options::replace);
    return path;
}

HTTPRequest make_request(
    std::string method,
    std::string target,
    std::string body = {},
    std::string auth_header = {}) {
    HTTPRequest req;
    req.method = std::move(method);
    req.target = std::move(target);
    req.version = "HTTP/1.1";
    req.headers["host"] = "localhost";
    if (!body.empty()) {
        req.headers["content-type"] = "application/json";
    }
    if (!auth_header.empty()) {
        req.headers["authorization"] = std::move(auth_header);
    }
    req.body.assign(body.begin(), body.end());
    return req;
}

} // namespace

TEST(DbCrudConfigTest, DefaultsToFoundationDBWhenEnabled) {
    const std::string conf = R"(
        config api
        :: protocol=http
        :: port=8080
        :: db_crud=on
        :: econfig
    )";

    auto parsed = Heartstrings::ConfigParser::parse(conf);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    ASSERT_EQ(parsed->size(), 1u);
    const auto& cfg = (*parsed)[0];
    EXPECT_TRUE(cfg.db_crud);
    EXPECT_EQ(cfg.db_backend, "foundationdb");
    EXPECT_EQ(cfg.db_route, "/api/db");
    EXPECT_EQ(cfg.fdb_api_version, 730);
    EXPECT_EQ(cfg.fdb_key_prefix, "api/");
}

TEST(DbCrudConfigTest, ParsesBothBackendWithScriptRoutes) {
    const std::string conf = R"(
        config hybrid
        :: protocol=http
        :: port=8081
        :: db_crud=on
        :: db_backend=both
        :: db_route="/api/kv"
        :: fdb_cluster_file="foundationdb/local_data/fdb.cluster"
        :: fdb_key_prefix="tenant1/"
        :: fdb_timeout_ms=3000
        :: script_crud_timeout_ms=2500
        :: script_crud_max_output_bytes=65536
        :: db_auth_token="secret-token"
        :: script_routes(
            "POST /api/custom/create" => "scripts/create.py",
            "GET /api/custom/list"    => "scripts/list.sh",
            "/api/custom/default"     => "scripts/default.sh",
        )
        :: econfig
    )";

    auto parsed = Heartstrings::ConfigParser::parse(conf);
    ASSERT_TRUE(parsed.has_value()) << parsed.error();
    const auto& cfg = (*parsed)[0];
    EXPECT_TRUE(cfg.db_crud);
    EXPECT_EQ(cfg.db_backend, "both");
    EXPECT_EQ(cfg.db_route, "/api/kv");
    EXPECT_EQ(cfg.fdb_key_prefix, "tenant1/");
    ASSERT_TRUE(cfg.fdb_timeout_ms.has_value());
    EXPECT_EQ(*cfg.fdb_timeout_ms, 3000u);
    ASSERT_TRUE(cfg.script_crud_timeout_ms.has_value());
    EXPECT_EQ(*cfg.script_crud_timeout_ms, 2500u);
    ASSERT_TRUE(cfg.script_crud_max_output_bytes.has_value());
    EXPECT_EQ(*cfg.script_crud_max_output_bytes, 65536u);
    EXPECT_EQ(cfg.db_auth_token, "secret-token");
    ASSERT_EQ(cfg.script_routes.size(), 3u);
    EXPECT_EQ(cfg.script_routes[0].method, "POST");
    EXPECT_EQ(cfg.script_routes[0].route, "/api/custom/create");
    EXPECT_EQ(cfg.script_routes[1].method, "GET");
    EXPECT_EQ(cfg.script_routes[2].method, "POST");
}

TEST(DbCrudConfigTest, RejectsScriptBackendWithoutRoutes) {
    const std::string conf = R"(
        config bad
        :: protocol=http
        :: port=8082
        :: db_crud=on
        :: db_backend=script
        :: econfig
    )";

    auto parsed = Heartstrings::ConfigParser::parse(conf);
    EXPECT_FALSE(parsed.has_value());
}

TEST(ScriptCrudGatewayTest, ExecutesAllowlistedScriptWithStdinAndAuth) {
    const auto dir = make_temp_dir("script_basic");
    const auto echo_script = write_script(dir / "crud_echo.sh",
        "#!/bin/bash\n"
        "BODY=$(cat)\n"
        "printf '{\"method\":\"%s\",\"query\":\"%s\",\"echo\":%s}' "
        "\"$HEARTSTRINGS_METHOD\" \"$HEARTSTRINGS_QUERY\" \"${BODY:-null}\"\n");

    ApplicationHandler handler;
    auto enabled = handler.enable_script_crud(Heartstrings::ScriptCrudConfig{
        .routes = {{
            .method = "POST",
            .route = "/api/script/item",
            .script_path = echo_script
        }},
        .timeout_ms = 3000,
        .max_output_bytes = 65536,
        .auth_token = "top-secret"
    });
    ASSERT_TRUE(enabled.has_value()) << enabled.error();

    // Missing auth -> 401
    auto unauth = handler.handle(make_request("POST", "/api/script/item", "{\"a\":1}"));
    EXPECT_EQ(unauth.response.statusCode, 401);

    // Wrong method -> 405
    auto wrong_method = handler.handle(make_request("DELETE", "/api/script/item", "", "Bearer top-secret"));
    EXPECT_EQ(wrong_method.response.statusCode, 405);

    // Authorized POST -> 200 with stdin echoed
    auto ok = handler.handle(make_request(
        "POST", "/api/script/item?op=create", "{\"name\":\"heartstrings\"}", "Bearer top-secret"));
    EXPECT_EQ(ok.response.statusCode, 200);
    EXPECT_EQ(ok.response.body, "{\"method\":\"POST\",\"query\":\"op=create\",\"echo\":{\"name\":\"heartstrings\"}}");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(ScriptCrudGatewayTest, EnforcesTimeoutAndOutputCap) {
    const auto dir = make_temp_dir("script_limits");
    const auto slow_script = write_script(dir / "slow.sh",
        "#!/bin/bash\n"
        "sleep 5\n"
        "echo '{}'\n");
    const auto huge_script = write_script(dir / "huge.sh",
        "#!/bin/bash\n"
        "head -c 4096 /dev/zero | tr '\\0' 'A'\n");

    ApplicationHandler timeout_handler;
    auto timeout_enabled = timeout_handler.enable_script_crud(Heartstrings::ScriptCrudConfig{
        .routes = {
            {.method = "POST", .route = "/api/slow", .script_path = slow_script}
        },
        .timeout_ms = 250,
        .max_output_bytes = 512
    });
    ASSERT_TRUE(timeout_enabled.has_value()) << timeout_enabled.error();

    auto timed_out = timeout_handler.handle(make_request("POST", "/api/slow"));
    EXPECT_EQ(timed_out.response.statusCode, 504);

    ApplicationHandler cap_handler;
    auto cap_enabled = cap_handler.enable_script_crud(Heartstrings::ScriptCrudConfig{
        .routes = {
            {.method = "POST", .route = "/api/huge", .script_path = huge_script}
        },
        .timeout_ms = 5000,
        .max_output_bytes = 512
    });
    ASSERT_TRUE(cap_enabled.has_value()) << cap_enabled.error();

    auto too_big = cap_handler.handle(make_request("POST", "/api/huge"));
    EXPECT_EQ(too_big.response.statusCode, 502);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(FoundationDBCrudTest, LiveBundledFoundationDBCrudAndHybridMode) {
    const std::filesystem::path source_dir(HEARTSTRINGS_SOURCE_DIR);
#if defined(__APPLE__)
    const auto lib_path = source_dir / "FoundationDB" / "lib" / "libfdb_c.dylib";
#else
    const auto lib_path = source_dir / "FoundationDB" / "lib" / "libfdb_c.so";
#endif
    const auto fdbserver_path = source_dir / "FoundationDB" / "bin" / "fdbserver";
    const auto fdbcli_path = source_dir / "FoundationDB" / "bin" / "fdbcli";

    if (!std::filesystem::exists(lib_path) ||
        !std::filesystem::exists(fdbserver_path) ||
        !std::filesystem::exists(fdbcli_path)) {
        GTEST_SKIP() << "Bundled FoundationDB runtime not present at " << (source_dir / "FoundationDB");
    }

    const auto dir = make_temp_dir("fdb_live");
    const auto data_dir = dir / "data";
    const auto log_dir = dir / "logs";
    std::filesystem::create_directories(data_dir);
    std::filesystem::create_directories(log_dir);

    const int fdb_port = 45000 + (static_cast<int>(::getpid()) % 10000);
    const auto cluster_file = dir / "fdb.cluster";
    {
        std::ofstream cf(cluster_file);
        cf << "heartstrings:test@127.0.0.1:" << fdb_port << "\n";
    }

    const pid_t fdb_pid = ::fork();
    ASSERT_GE(fdb_pid, 0);
    if (fdb_pid == 0) {
        const std::string addr = "127.0.0.1:" + std::to_string(fdb_port);
        std::string bin = fdbserver_path.string();
        std::string d_str = data_dir.string();
        std::string l_str = log_dir.string();
        std::string c_str = cluster_file.string();
        char* args[] = {
            bin.data(),
            const_cast<char*>("-p"), const_cast<char*>(addr.c_str()),
            const_cast<char*>("-l"), const_cast<char*>(addr.c_str()),
            const_cast<char*>("-d"), d_str.data(),
            const_cast<char*>("-L"), l_str.data(),
            const_cast<char*>("-C"), c_str.data(),
            nullptr
        };
        ::execv(bin.c_str(), args);
        ::_exit(127);
    }

    struct ServerGuard {
        pid_t pid;
        std::filesystem::path dir;
        ~ServerGuard() {
            if (pid > 0) {
                ::kill(pid, SIGTERM);
                int st = 0;
                (void)::waitpid(pid, &st, 0);
            }
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } guard{fdb_pid, dir};

    // Wait briefly for fdbserver to start and configure a single-node in-memory DB
    bool configured = false;
    for (int attempt = 0; attempt < 15; ++attempt) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        const std::string cmd = "\"" + fdbcli_path.string() + "\" -C \"" +
            cluster_file.string() + "\" --timeout 5 --exec \"configure new single memory\" >/dev/null 2>&1";
        if (std::system(cmd.c_str()) == 0) {
            configured = true;
            break;
        }
    }
    ASSERT_TRUE(configured) << "Bundled fdbserver failed to initialize";

    // Configure BOTH FoundationDB AND a preset script on the same ApplicationHandler
    const auto custom_script = write_script(dir / "custom.sh",
        "#!/bin/bash\n"
        "printf '{\"source\":\"script\"}'\n");

    ApplicationHandler handler;
    auto fdb_ok = handler.enable_foundationdb_crud(Heartstrings::FoundationDBConfig{
        .route = "/api/db",
        .cluster_file = cluster_file,
        .library_path = lib_path,
        .api_version = 730,
        .key_prefix = "test/",
        .timeout_ms = 5000,
        .auth_token = "fdb-token"
    });
    ASSERT_TRUE(fdb_ok.has_value()) << fdb_ok.error();

    auto script_ok = handler.enable_script_crud(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET", .route = "/api/custom", .script_path = custom_script}},
        .timeout_ms = 3000,
        .max_output_bytes = 65536,
        .auth_token = "fdb-token"
    });
    ASSERT_TRUE(script_ok.has_value()) << script_ok.error();

    const std::string auth = "Bearer fdb-token";

    // Auth check
    EXPECT_EQ(handler.handle(make_request("GET", "/api/db/users/1")).response.statusCode, 401);

    // CREATE
    auto created = handler.handle(make_request("POST", "/api/db/users/1", "{\"name\":\"Alice\"}", auth));
    EXPECT_EQ(created.response.statusCode, 201) << created.response.body;

    // Duplicate CREATE -> 409 Conflict
    auto dup = handler.handle(make_request("POST", "/api/db/users/1", "{\"name\":\"Alice2\"}", auth));
    EXPECT_EQ(dup.response.statusCode, 409);

    // READ
    auto read = handler.handle(make_request("GET", "/api/db/users/1", "", auth));
    EXPECT_EQ(read.response.statusCode, 200);
    EXPECT_EQ(read.response.body, "{\"name\":\"Alice\"}");

    // UPDATE
    auto updated = handler.handle(make_request("PUT", "/api/db/users/1", "{\"name\":\"Alicia\"}", auth));
    EXPECT_EQ(updated.response.statusCode, 200);
    auto read2 = handler.handle(make_request("GET", "/api/db/users/1", "", auth));
    EXPECT_EQ(read2.response.body, "{\"name\":\"Alicia\"}");

    // UPDATE missing without upsert -> 404; with upsert=true -> 200
    EXPECT_EQ(handler.handle(make_request("PUT", "/api/db/users/2", "{\"name\":\"Bob\"}", auth)).response.statusCode, 404);
    EXPECT_EQ(handler.handle(make_request("PUT", "/api/db/users/2?upsert=true", "{\"name\":\"Bob\"}", auth)).response.statusCode, 200);

    // RANGE READ
    auto range = handler.handle(make_request("GET", "/api/db?prefix=users/&limit=10", "", auth));
    EXPECT_EQ(range.response.statusCode, 200);
    EXPECT_NE(range.response.body.find("users/1"), std::string::npos);
    EXPECT_NE(range.response.body.find("users/2"), std::string::npos);

    // DELETE
    auto del = handler.handle(make_request("DELETE", "/api/db/users/1", "", auth));
    EXPECT_EQ(del.response.statusCode, 200);
    EXPECT_EQ(handler.handle(make_request("GET", "/api/db/users/1", "", auth)).response.statusCode, 404);

    // HYBRID: Script route works on the same server alongside FoundationDB
    auto script_res = handler.handle(make_request("GET", "/api/custom", "", auth));
    EXPECT_EQ(script_res.response.statusCode, 200);
    EXPECT_EQ(script_res.response.body, "{\"source\":\"script\"}");
}

TEST(AuthTokenResolution, EnvTokenFailsClosedWhenUnsetOrEmptyAndAllowsExplicitNoAuth) {
    const auto dir = make_temp_dir("env_token");
    const auto script = write_script(dir / "ping.sh",
        "#!/bin/bash\n"
        "printf '{\"ok\":true}'\n");

    ::unsetenv("HEARTSTRINGS_TEST_MISSING_TOKEN");

    // 1. Unset env: variable fails gateway creation for both ScriptCrud and FoundationDB
    auto script_missing = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET", .route = "/api/ping", .script_path = script}},
        .auth_token = "env:HEARTSTRINGS_TEST_MISSING_TOKEN"
    });
    EXPECT_FALSE(script_missing.has_value());

    auto script_empty_name = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET", .route = "/api/ping", .script_path = script}},
        .auth_token = "env:"
    });
    EXPECT_FALSE(script_empty_name.has_value());

    auto fdb_missing = Heartstrings::FoundationDBGateway::create(Heartstrings::FoundationDBConfig{
        .route = "/api/db",
        .auth_token = "env:HEARTSTRINGS_TEST_MISSING_TOKEN"
    });
    EXPECT_FALSE(fdb_missing.has_value());

    // 2. Empty env: variable also fails gateway creation
    ::setenv("HEARTSTRINGS_TEST_EMPTY_TOKEN", "", 1);
    auto script_empty_val = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET", .route = "/api/ping", .script_path = script}},
        .auth_token = "env:HEARTSTRINGS_TEST_EMPTY_TOKEN"
    });
    EXPECT_FALSE(script_empty_val.has_value());
    ::unsetenv("HEARTSTRINGS_TEST_EMPTY_TOKEN");

    // 3. Valid env: variable succeeds and enforces Bearer auth
    ::setenv("HEARTSTRINGS_TEST_VALID_TOKEN", "env-secret-123", 1);
    auto script_valid = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET", .route = "/api/ping", .script_path = script}},
        .auth_token = "env:HEARTSTRINGS_TEST_VALID_TOKEN"
    });
    ASSERT_TRUE(script_valid.has_value()) << script_valid.error();
    EXPECT_EQ((*script_valid)->handle(make_request("GET", "/api/ping")).statusCode, 401);
    EXPECT_EQ((*script_valid)->handle(make_request("GET", "/api/ping", "", "Bearer env-secret-123")).statusCode, 200);
    ::unsetenv("HEARTSTRINGS_TEST_VALID_TOKEN");

    // 4. Explicit empty auth_token ("") still allows unauthenticated access (Option B)
    auto script_no_auth = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET", .route = "/api/ping", .script_path = script}},
        .auth_token = ""
    });
    ASSERT_TRUE(script_no_auth.has_value()) << script_no_auth.error();
    EXPECT_EQ((*script_no_auth)->handle(make_request("GET", "/api/ping")).statusCode, 200);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(ScriptCrudGatewayTest, DoesNotLeakParentEnvironmentSecrets) {
    const auto dir = std::filesystem::temp_directory_path() / "heartstrings_script_env_test";
    std::filesystem::create_directories(dir);
    const auto script = dir / "check_env.sh";
    {
        std::ofstream out(script);
        out << "#!/bin/sh\n"
            << "printf '{\"method\":\"%s\",\"secret\":\"%s\"}' "
            << "\"$HEARTSTRINGS_METHOD\" \"${HEARTSTRINGS_TEST_SECRET_LEAK:-}\"\n";
    }
    ::chmod(script.c_str(), 0755);

    ::setenv("HEARTSTRINGS_TEST_SECRET_LEAK", "super-secret-do-not-leak", 1);

    auto gateway = Heartstrings::ScriptCrudGateway::create(Heartstrings::ScriptCrudConfig{
        .routes = {{.method = "GET", .route = "/api/env", .script_path = script}},
        .auth_token = ""
    });
    ASSERT_TRUE(gateway.has_value()) << gateway.error();

    const httpresponse resp = (*gateway)->handle(make_request("GET", "/api/env"));
    ::unsetenv("HEARTSTRINGS_TEST_SECRET_LEAK");

    EXPECT_EQ(resp.statusCode, 200);
    EXPECT_EQ(resp.body, "{\"method\":\"GET\",\"secret\":\"\"}");

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

#pragma once

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <expected>
#include <filesystem>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "../Http_Handling/HttpParser.hpp"
#include "../Http_Handling/HttpSerializer.h"

namespace Heartstrings {

struct FoundationDBConfig {
    std::string route = "/api/db";
    std::filesystem::path cluster_file;
    std::filesystem::path library_path;
    int api_version = 730;
    std::string key_prefix = "default/";
    std::size_t timeout_ms = 5000;
    std::string auth_token;
};

namespace detail {

inline std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (const unsigned char c : input) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char hex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(hex[(c >> 4) & 0x0f]);
                    out.push_back(hex[c & 0x0f]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

inline std::expected<std::string, std::string> resolve_auth_token(const std::string& raw) {
    if (raw.starts_with("env:")) {
        const std::string var_name = raw.substr(4);
        if (var_name.empty()) {
            return std::unexpected<std::string>(
                "Auth token 'env:' reference is missing an environment variable name");
        }
        const char* env_val = std::getenv(var_name.c_str());
        if (env_val == nullptr || *env_val == '\0') {
            return std::unexpected<std::string>(
                "Auth token environment variable '" + var_name + "' is unset or empty");
        }
        return std::string(env_val);
    }
    return raw;
}

inline bool constant_time_equals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

inline bool authorize_crud_request(const HTTPRequest& request, const std::string& expected_token) {
    if (expected_token.empty()) return true;
    const auto it = request.headers.find("authorization");
    if (it == request.headers.end()) return false;
    std::string_view header = it->second;
    while (!header.empty() && (header.front() == ' ' || header.front() == '\t')) {
        header.remove_prefix(1);
    }
    constexpr std::string_view bearer = "Bearer ";
    if (header.size() < bearer.size()) return false;
    for (std::size_t i = 0; i < 6; ++i) {
        if (std::tolower(static_cast<unsigned char>(header[i])) !=
            std::tolower(static_cast<unsigned char>(bearer[i]))) {
            return false;
        }
    }
    if (header[6] != ' ') return false;
    std::string_view token = header.substr(7);
    while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
        token.remove_suffix(1);
    }
    return constant_time_equals(token, expected_token);
}

inline std::optional<std::string> percent_decode(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '%') {
            if (i + 2 >= input.size()) return std::nullopt;
            const int hi = hex_val(input[i + 1]);
            const int lo = hex_val(input[i + 2]);
            if (hi < 0 || lo < 0) return std::nullopt;
            const char decoded = static_cast<char>((hi << 4) | lo);
            if (decoded == '\0') return std::nullopt;
            out.push_back(decoded);
            i += 2;
        } else if (input[i] == '\0') {
            return std::nullopt;
        } else {
            out.push_back(input[i]);
        }
    }
    return out;
}

inline std::expected<std::string, std::string> query_param(
    std::string_view query, std::string_view key) {
    std::size_t pos = 0;
    while (pos < query.size()) {
        const std::size_t amp = query.find('&', pos);
        const std::string_view pair = (amp == std::string_view::npos)
            ? query.substr(pos)
            : query.substr(pos, amp - pos);
        const std::size_t eq = pair.find('=');
        const std::string_view k = (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
        if (k == key) {
            if (eq == std::string_view::npos) return std::string{};
            auto decoded = percent_decode(pair.substr(eq + 1));
            if (!decoded) {
                return std::unexpected<std::string>(
                    "Malformed percent-encoding in query parameter '" + std::string(key) + "'");
            }
            return std::move(*decoded);
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return std::string{};
}

inline httpresponse json_response(int status, std::string reason, std::string body) {
    return httpresponse{
        .statusCode = status,
        .statusReason = std::move(reason),
        .headers = {
            {"Content-Type", "application/json; charset=utf-8"},
            {"Cache-Control", "no-store"}
        },
        .body = std::move(body)
    };
}

inline httpresponse json_error(int status, std::string reason, std::string_view message) {
    return json_response(status, std::move(reason),
        "{\"error\":\"" + json_escape(message) + "\"}");
}

} // namespace detail

// Process-wide dynamic loader & network thread manager for Apple FoundationDB (libfdb_c).
// FoundationDB requires fdb_select_api_version / fdb_setup_network / fdb_run_network
// to be initialized at most once per process.
class FoundationDBRuntime {
public:
    struct FDBFuture;
    struct FDBDatabase;
    struct FDBTransaction;

    using fdb_error_t = int;
    using fdb_bool_t = int;

#pragma pack(push, 4)
    struct FDBKeyValue {
        const std::uint8_t* key;
        int key_length;
        const std::uint8_t* value;
        int value_length;
    };
#pragma pack(pop)

    static constexpr int FDB_TR_OPTION_TIMEOUT = 500;
    static constexpr int FDB_STREAMING_MODE_WANT_ALL = -2;

    using FnSelectApiVersion = fdb_error_t (*)(int, int);
    using FnGetError = const char* (*)(fdb_error_t);
    using FnSetupNetwork = fdb_error_t (*)();
    using FnRunNetwork = fdb_error_t (*)();
    using FnStopNetwork = fdb_error_t (*)();
    using FnCreateDatabase = fdb_error_t (*)(const char*, FDBDatabase**);
    using FnDatabaseDestroy = void (*)(FDBDatabase*);
    using FnDatabaseCreateTransaction = fdb_error_t (*)(FDBDatabase*, FDBTransaction**);
    using FnTransactionDestroy = void (*)(FDBTransaction*);
    using FnTransactionSetOption = fdb_error_t (*)(FDBTransaction*, int, const std::uint8_t*, int);
    using FnTransactionGet = FDBFuture* (*)(FDBTransaction*, const std::uint8_t*, int, fdb_bool_t);
    using FnTransactionGetRange = FDBFuture* (*)(
        FDBTransaction*,
        const std::uint8_t*, int, fdb_bool_t, int,
        const std::uint8_t*, int, fdb_bool_t, int,
        int, int, int, int, fdb_bool_t, fdb_bool_t);
    using FnTransactionSet = void (*)(FDBTransaction*, const std::uint8_t*, int, const std::uint8_t*, int);
    using FnTransactionClear = void (*)(FDBTransaction*, const std::uint8_t*, int);
    using FnTransactionCommit = FDBFuture* (*)(FDBTransaction*);
    using FnTransactionOnError = FDBFuture* (*)(FDBTransaction*, fdb_error_t);
    using FnFutureBlockUntilReady = fdb_error_t (*)(FDBFuture*);
    using FnFutureGetError = fdb_error_t (*)(FDBFuture*);
    using FnFutureGetValue = fdb_error_t (*)(FDBFuture*, fdb_bool_t*, const std::uint8_t**, int*);
    using FnFutureGetKeyValueArray = fdb_error_t (*)(FDBFuture*, const FDBKeyValue**, int*, fdb_bool_t*);
    using FnFutureDestroy = void (*)(FDBFuture*);

    FnSelectApiVersion select_api_version_impl = nullptr;
    FnGetError get_error = nullptr;
    FnSetupNetwork setup_network = nullptr;
    FnRunNetwork run_network = nullptr;
    FnStopNetwork stop_network = nullptr;
    FnCreateDatabase create_database = nullptr;
    FnDatabaseDestroy database_destroy = nullptr;
    FnDatabaseCreateTransaction database_create_transaction = nullptr;
    FnTransactionDestroy transaction_destroy = nullptr;
    FnTransactionSetOption transaction_set_option = nullptr;
    FnTransactionGet transaction_get = nullptr;
    FnTransactionGetRange transaction_get_range = nullptr;
    FnTransactionSet transaction_set = nullptr;
    FnTransactionClear transaction_clear = nullptr;
    FnTransactionCommit transaction_commit = nullptr;
    FnTransactionOnError transaction_on_error = nullptr;
    FnFutureBlockUntilReady future_block_until_ready = nullptr;
    FnFutureGetError future_get_error = nullptr;
    FnFutureGetValue future_get_value = nullptr;
    FnFutureGetKeyValueArray future_get_keyvalue_array = nullptr;
    FnFutureDestroy future_destroy = nullptr;

    static std::shared_ptr<FoundationDBRuntime> instance() {
        static std::shared_ptr<FoundationDBRuntime> runtime(new FoundationDBRuntime());
        return runtime;
    }

    std::expected<void, std::string> ensure_initialized(
        const std::filesystem::path& explicit_library,
        int api_version) {
        std::lock_guard lock(mutex_);
        if (initialized_) return {};
        if (!network_setup_error_.empty()) {
            return std::unexpected<std::string>(network_setup_error_);
        }

        if (!library_) {
            std::vector<std::filesystem::path> candidates;
            if (!explicit_library.empty()) {
                candidates.push_back(explicit_library);
            } else {
                // 1. Bundled FoundationDB library shipped alongside Heartstrings
#if defined(__APPLE__)
                constexpr const char* lib_name = "libfdb_c.dylib";
#else
                constexpr const char* lib_name = "libfdb_c.so";
#endif
                std::error_code ec;
                const auto cwd = std::filesystem::current_path(ec);
                if (!ec) {
                    candidates.push_back(cwd / "foundationdb" / "lib" / lib_name);
                    candidates.push_back(cwd / "FoundationDB" / "lib" / lib_name);
                }
                candidates.push_back(std::filesystem::path("/usr/local/lib") / lib_name);
                candidates.push_back(std::filesystem::path("/opt/homebrew/lib") / lib_name);
                candidates.push_back(std::filesystem::path(lib_name));
            }

            std::string last_error;
            for (const auto& candidate : candidates) {
                void* handle = dlopen(candidate.c_str(), RTLD_NOW | RTLD_LOCAL);
                if (handle) {
                    library_ = handle;
                    loaded_library_path_ = candidate;
                    break;
                }
                const char* err = dlerror();
                last_error = err ? err : "unknown dlopen error";
            }

            if (!library_) {
                return std::unexpected<std::string>(
                    "Could not load Apple FoundationDB client library (libfdb_c): " + last_error);
            }

            auto load_sym = [&](auto& fn, const char* name) -> bool {
                fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(dlsym(library_, name));
                return fn != nullptr;
            };

            const bool symbols_ok =
                load_sym(select_api_version_impl, "fdb_select_api_version_impl") &&
                load_sym(get_error, "fdb_get_error") &&
                load_sym(setup_network, "fdb_setup_network") &&
                load_sym(run_network, "fdb_run_network") &&
                load_sym(stop_network, "fdb_stop_network") &&
                load_sym(create_database, "fdb_create_database") &&
                load_sym(database_destroy, "fdb_database_destroy") &&
                load_sym(database_create_transaction, "fdb_database_create_transaction") &&
                load_sym(transaction_destroy, "fdb_transaction_destroy") &&
                load_sym(transaction_set_option, "fdb_transaction_set_option") &&
                load_sym(transaction_get, "fdb_transaction_get") &&
                load_sym(transaction_get_range, "fdb_transaction_get_range") &&
                load_sym(transaction_set, "fdb_transaction_set") &&
                load_sym(transaction_clear, "fdb_transaction_clear") &&
                load_sym(transaction_commit, "fdb_transaction_commit") &&
                load_sym(transaction_on_error, "fdb_transaction_on_error") &&
                load_sym(future_block_until_ready, "fdb_future_block_until_ready") &&
                load_sym(future_get_error, "fdb_future_get_error") &&
                load_sym(future_get_value, "fdb_future_get_value") &&
                load_sym(future_get_keyvalue_array, "fdb_future_get_keyvalue_array") &&
                load_sym(future_destroy, "fdb_future_destroy");

            if (!symbols_ok) {
                clear_symbols();
                dlclose(library_);
                library_ = nullptr;
                return std::unexpected<std::string>(
                    "FoundationDB library '" + loaded_library_path_.string() +
                    "' is missing required C API symbols");
            }
        }

        if (!api_version_selected_) {
            if (const fdb_error_t err = select_api_version_impl(api_version, api_version); err != 0) {
                const std::string msg = format_error(get_error, err);
                clear_symbols();
                dlclose(library_);
                library_ = nullptr;
                return std::unexpected<std::string>(
                    std::string("fdb_select_api_version(") + std::to_string(api_version) + ") failed: " +
                    msg);
            }
            api_version_selected_ = true;
        }

        if (const fdb_error_t err = setup_network(); err != 0) {
            network_setup_error_ =
                std::string("fdb_setup_network failed: ") + format_error(get_error, err);
            return std::unexpected<std::string>(network_setup_error_);
        }

        try {
            network_thread_ = std::thread([this]() {
                (void)run_network();
            });
        } catch (const std::exception& e) {
            network_setup_error_ =
                std::string("Failed to start FoundationDB network thread: ") + e.what();
            return std::unexpected<std::string>(network_setup_error_);
        }
        initialized_ = true;
        return {};
    }

    std::string error_string(fdb_error_t code) const {
        FnGetError fn = nullptr;
        {
            std::lock_guard lock(mutex_);
            fn = get_error;
        }
        return format_error(fn, code);
    }

    ~FoundationDBRuntime() {
        if (initialized_) {
            if (stop_network) (void)stop_network();
            if (network_thread_.joinable()) network_thread_.join();
        }
        if (library_) {
            clear_symbols();
            dlclose(library_);
            library_ = nullptr;
        }
    }

private:
    FoundationDBRuntime() = default;
    FoundationDBRuntime(const FoundationDBRuntime&) = delete;
    FoundationDBRuntime& operator=(const FoundationDBRuntime&) = delete;

    static std::string format_error(FnGetError fn, fdb_error_t code) {
        if (fn) {
            const char* msg = fn(code);
            if (msg) return std::string(msg);
        }
        return "FoundationDB error " + std::to_string(code);
    }

    void clear_symbols() noexcept {
        select_api_version_impl = nullptr;
        get_error = nullptr;
        setup_network = nullptr;
        run_network = nullptr;
        stop_network = nullptr;
        create_database = nullptr;
        database_destroy = nullptr;
        database_create_transaction = nullptr;
        transaction_destroy = nullptr;
        transaction_set_option = nullptr;
        transaction_get = nullptr;
        transaction_get_range = nullptr;
        transaction_set = nullptr;
        transaction_clear = nullptr;
        transaction_commit = nullptr;
        transaction_on_error = nullptr;
        future_block_until_ready = nullptr;
        future_get_error = nullptr;
        future_get_value = nullptr;
        future_get_keyvalue_array = nullptr;
        future_destroy = nullptr;
    }

    mutable std::mutex mutex_;
    bool initialized_ = false;
    bool api_version_selected_ = false;
    std::string network_setup_error_;
    void* library_ = nullptr;
    std::filesystem::path loaded_library_path_;
    std::thread network_thread_;
};

class FoundationDBGateway {
public:
    static std::expected<std::shared_ptr<FoundationDBGateway>, std::string> create(
        FoundationDBConfig config) {
        if (config.route.empty() || config.route.front() != '/' ||
            config.route.find_first_of("?#") != std::string::npos) {
            return std::unexpected<std::string>("Invalid FoundationDB route: " + config.route);
        }
        while (config.route.size() > 1 && config.route.back() == '/') {
            config.route.pop_back();
        }
        if (config.timeout_ms == 0 ||
            config.timeout_ms > static_cast<std::size_t>(std::numeric_limits<std::int64_t>::max())) {
            return std::unexpected<std::string>(
                "FoundationDB timeout_ms must be between 1 and INT64_MAX");
        }

        auto resolved_token = detail::resolve_auth_token(config.auth_token);
        if (!resolved_token) {
            return std::unexpected<std::string>(resolved_token.error());
        }

        auto runtime = FoundationDBRuntime::instance();
        if (auto init = runtime->ensure_initialized(config.library_path, config.api_version); !init) {
            return std::unexpected<std::string>(init.error());
        }

        FoundationDBRuntime::FDBDatabase* db = nullptr;
        const char* cluster_path = config.cluster_file.empty()
            ? nullptr
            : config.cluster_file.c_str();
        if (const auto err = runtime->create_database(cluster_path, &db); err != 0 || !db) {
            return std::unexpected<std::string>(
                "fdb_create_database failed: " + runtime->error_string(err));
        }

        auto gateway = std::shared_ptr<FoundationDBGateway>(new FoundationDBGateway());
        gateway->runtime_ = std::move(runtime);
        gateway->db_ = db;
        gateway->route_ = std::move(config.route);
        gateway->key_prefix_ = std::move(config.key_prefix);
        gateway->timeout_ms_ = static_cast<std::int64_t>(config.timeout_ms);
        gateway->auth_token_ = std::move(*resolved_token);
        return gateway;
    }

    ~FoundationDBGateway() {
        if (db_ && runtime_) {
            runtime_->database_destroy(db_);
            db_ = nullptr;
        }
    }

    FoundationDBGateway(const FoundationDBGateway&) = delete;
    FoundationDBGateway& operator=(const FoundationDBGateway&) = delete;

    const std::string& route() const noexcept { return route_; }

    bool matches_path(std::string_view path) const noexcept {
        if (route_ == "/") return !path.empty() && path.front() == '/';
        if (path == route_) return true;
        if (path.size() > route_.size() && path.starts_with(route_) &&
            path[route_.size()] == '/') {
            return true;
        }
        return false;
    }

    httpresponse handle(const HTTPRequest& request) const {
        if (!detail::authorize_crud_request(request, auth_token_)) {
            auto resp = detail::json_error(401, "Unauthorized", "Missing or invalid Bearer token");
            resp.headers["WWW-Authenticate"] = "Bearer";
            return resp;
        }

        const std::size_t qpos = request.target.find('?');
        const std::string_view raw_path = (qpos == std::string::npos)
            ? std::string_view(request.target)
            : std::string_view(request.target).substr(0, qpos);
        const std::string_view query = (qpos == std::string::npos)
            ? std::string_view{}
            : std::string_view(request.target).substr(qpos + 1);

        std::string_view sub_path;
        if (raw_path.size() > route_.size()) {
            sub_path = raw_path.substr(route_.size());
            if (!sub_path.empty() && sub_path.front() == '/') {
                sub_path.remove_prefix(1);
            }
        }

        if (request.method == "GET") {
            if (sub_path.empty()) {
                return handle_range_read(query);
            }
            auto decoded = detail::percent_decode(sub_path);
            if (!decoded || decoded->empty()) {
                return detail::json_error(400, "Bad Request", "Invalid key encoding");
            }
            return handle_read(*decoded);
        }

        if (request.method == "POST") {
            auto decoded = detail::percent_decode(sub_path);
            if (!decoded || decoded->empty()) {
                return detail::json_error(400, "Bad Request", "Key is required in URL path for POST create");
            }
            return handle_create(*decoded, request.body);
        }

        if (request.method == "PUT") {
            auto decoded = detail::percent_decode(sub_path);
            if (!decoded || decoded->empty()) {
                return detail::json_error(400, "Bad Request", "Key is required in URL path for PUT update");
            }
            auto upsert_res = detail::query_param(query, "upsert");
            if (!upsert_res) {
                return detail::json_error(400, "Bad Request", upsert_res.error());
            }
            const bool upsert = (*upsert_res == "true" || *upsert_res == "1");
            return handle_update(*decoded, request.body, upsert);
        }

        if (request.method == "DELETE") {
            auto decoded = detail::percent_decode(sub_path);
            if (!decoded || decoded->empty()) {
                return detail::json_error(400, "Bad Request", "Key is required in URL path for DELETE");
            }
            return handle_delete(*decoded);
        }

        auto resp = detail::json_error(405, "Method Not Allowed", "Method Not Allowed");
        resp.headers["Allow"] = "GET, POST, PUT, DELETE";
        return resp;
    }

private:
    FoundationDBGateway() = default;

    std::shared_ptr<FoundationDBRuntime> runtime_;
    FoundationDBRuntime::FDBDatabase* db_ = nullptr;
    std::string route_;
    std::string key_prefix_;
    std::int64_t timeout_ms_ = 5000;
    std::string auth_token_;

    static std::optional<std::string> strinc(std::string prefix) {
        if (prefix.empty()) {
            return std::string(1, '\xFF');
        }
        while (!prefix.empty() && static_cast<unsigned char>(prefix.back()) == 0xFF) {
            prefix.pop_back();
        }
        if (prefix.empty()) {
            return std::nullopt;
        }
        prefix.back() = static_cast<char>(static_cast<unsigned char>(prefix.back()) + 1);
        return prefix;
    }

    template <typename Fn>
    std::expected<void, std::string> run_transaction(Fn&& fn) const {
        auto& rt = *runtime_;
        FoundationDBRuntime::FDBTransaction* tr = nullptr;
        if (const auto err = rt.database_create_transaction(db_, &tr); err != 0 || !tr) {
            return std::unexpected<std::string>(
                "Could not create FoundationDB transaction: " + rt.error_string(err));
        }

        struct TrGuard {
            FoundationDBRuntime& rt;
            FoundationDBRuntime::FDBTransaction* tr;
            ~TrGuard() { if (tr) rt.transaction_destroy(tr); }
        } guard{rt, tr};

        while (true) {
            if (timeout_ms_ > 0) {
                const auto opt_err = rt.transaction_set_option(
                    tr,
                    FoundationDBRuntime::FDB_TR_OPTION_TIMEOUT,
                    reinterpret_cast<const std::uint8_t*>(&timeout_ms_),
                    static_cast<int>(sizeof(timeout_ms_)));
                if (opt_err != 0) {
                    return std::unexpected<std::string>(
                        "Could not set FoundationDB transaction timeout: " + rt.error_string(opt_err));
                }
            }

            const FoundationDBRuntime::fdb_error_t err = fn(rt, tr);
            if (err == 0) return {};

            auto* on_err = rt.transaction_on_error(tr, err);
            const auto wait_err = rt.future_block_until_ready(on_err);
            const auto retry_err = (wait_err == 0) ? rt.future_get_error(on_err) : wait_err;
            rt.future_destroy(on_err);
            if (retry_err != 0) {
                return std::unexpected<std::string>(rt.error_string(retry_err));
            }
        }
    }

    httpresponse handle_read(const std::string& key) const {
        const std::string full_key = key_prefix_ + key;
        bool present = false;
        std::string value;

        auto res = run_transaction([&](FoundationDBRuntime& rt,
                                       FoundationDBRuntime::FDBTransaction* tr) {
            auto* f = rt.transaction_get(
                tr,
                reinterpret_cast<const std::uint8_t*>(full_key.data()),
                static_cast<int>(full_key.size()),
                0);
            auto err = rt.future_block_until_ready(f);
            if (err == 0) {
                FoundationDBRuntime::fdb_bool_t out_present = 0;
                const std::uint8_t* out_val = nullptr;
                int out_len = 0;
                err = rt.future_get_value(f, &out_present, &out_val, &out_len);
                if (err == 0) {
                    present = (out_present != 0);
                    if (present && out_val && out_len > 0) {
                        value.assign(reinterpret_cast<const char*>(out_val),
                                     static_cast<std::size_t>(out_len));
                    } else {
                        value.clear();
                    }
                }
            }
            rt.future_destroy(f);
            return err;
        });

        if (!res) {
            return detail::json_error(500, "Internal Server Error", res.error());
        }
        if (!present) {
            return detail::json_error(404, "Not Found", "Key not found");
        }

        std::string content_type = "text/plain; charset=utf-8";
        if (!value.empty() && (value.front() == '{' || value.front() == '[')) {
            content_type = "application/json; charset=utf-8";
        }
        return httpresponse{
            .statusCode = 200,
            .statusReason = "OK",
            .headers = {
                {"Content-Type", std::move(content_type)},
                {"Cache-Control", "no-store"}
            },
            .body = std::move(value)
        };
    }

    httpresponse handle_range_read(std::string_view query) const {
        auto user_prefix_res = detail::query_param(query, "prefix");
        if (!user_prefix_res) {
            return detail::json_error(400, "Bad Request", user_prefix_res.error());
        }
        auto limit_res = detail::query_param(query, "limit");
        if (!limit_res) {
            return detail::json_error(400, "Bad Request", limit_res.error());
        }
        const std::string& user_prefix = *user_prefix_res;
        const std::string& limit_str = *limit_res;
        int limit = 100;
        if (!limit_str.empty()) {
            int parsed = 0;
            const char* begin = limit_str.data();
            const char* end = limit_str.data() + limit_str.size();
            const auto [ptr, ec] = std::from_chars(begin, end, parsed);
            if (ec != std::errc{} || ptr != end || parsed < 1) {
                return detail::json_error(400, "Bad Request", "Invalid limit parameter");
            }
            limit = std::min(parsed, 1000);
        }

        const std::string begin_key = key_prefix_ + user_prefix;
        const auto end_key_opt = strinc(begin_key);
        if (!end_key_opt) {
            return detail::json_error(400, "Bad Request", "Invalid range prefix");
        }
        const std::string& end_key = *end_key_opt;

        std::vector<std::pair<std::string, std::string>> items;
        bool more = false;

        auto res = run_transaction([&](FoundationDBRuntime& rt,
                                       FoundationDBRuntime::FDBTransaction* tr) {
            items.clear();
            more = false;
            auto* f = rt.transaction_get_range(
                tr,
                reinterpret_cast<const std::uint8_t*>(begin_key.data()),
                static_cast<int>(begin_key.size()),
                0, 1, // first_greater_or_equal(begin_key)
                reinterpret_cast<const std::uint8_t*>(end_key.data()),
                static_cast<int>(end_key.size()),
                0, 1, // first_greater_or_equal(end_key)
                limit, 0,
                FoundationDBRuntime::FDB_STREAMING_MODE_WANT_ALL,
                1, 0, 0);
            auto err = rt.future_block_until_ready(f);
            if (err == 0) {
                const FoundationDBRuntime::FDBKeyValue* kvs = nullptr;
                int count = 0;
                FoundationDBRuntime::fdb_bool_t out_more = 0;
                err = rt.future_get_keyvalue_array(f, &kvs, &count, &out_more);
                if (err == 0 && kvs && count > 0) {
                    more = (out_more != 0);
                    items.reserve(static_cast<std::size_t>(count));
                    for (int i = 0; i < count; ++i) {
                        std::string k(reinterpret_cast<const char*>(kvs[i].key),
                                      static_cast<std::size_t>(kvs[i].key_length));
                        if (k.starts_with(key_prefix_)) {
                            k.erase(0, key_prefix_.size());
                        }
                        std::string v(reinterpret_cast<const char*>(kvs[i].value),
                                      static_cast<std::size_t>(kvs[i].value_length));
                        items.emplace_back(std::move(k), std::move(v));
                    }
                }
            }
            rt.future_destroy(f);
            return err;
        });

        if (!res) {
            return detail::json_error(500, "Internal Server Error", res.error());
        }

        std::string json = "{\"items\":[";
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i > 0) json.push_back(',');
            json += "{\"key\":\"";
            json += detail::json_escape(items[i].first);
            json += "\",\"value\":\"";
            json += detail::json_escape(items[i].second);
            json += "\"}";
        }
        json += "],\"more\":";
        json += (more ? "true" : "false");
        json += "}";
        return detail::json_response(200, "OK", std::move(json));
    }

    httpresponse handle_create(
        const std::string& key,
        const std::vector<std::uint8_t>& value) const {
        const std::string full_key = key_prefix_ + key;
        bool already_exists = false;

        auto res = run_transaction([&](FoundationDBRuntime& rt,
                                       FoundationDBRuntime::FDBTransaction* tr) {
            already_exists = false;
            auto* f = rt.transaction_get(
                tr,
                reinterpret_cast<const std::uint8_t*>(full_key.data()),
                static_cast<int>(full_key.size()),
                0);
            auto err = rt.future_block_until_ready(f);
            if (err == 0) {
                FoundationDBRuntime::fdb_bool_t out_present = 0;
                const std::uint8_t* out_val = nullptr;
                int out_len = 0;
                err = rt.future_get_value(f, &out_present, &out_val, &out_len);
                if (err == 0) already_exists = (out_present != 0);
            }
            rt.future_destroy(f);
            if (err != 0 || already_exists) return err;

            rt.transaction_set(
                tr,
                reinterpret_cast<const std::uint8_t*>(full_key.data()),
                static_cast<int>(full_key.size()),
                value.data(),
                static_cast<int>(value.size()));
            auto* cf = rt.transaction_commit(tr);
            err = rt.future_block_until_ready(cf);
            if (err == 0) err = rt.future_get_error(cf);
            rt.future_destroy(cf);
            return err;
        });

        if (!res) {
            return detail::json_error(500, "Internal Server Error", res.error());
        }
        if (already_exists) {
            return detail::json_error(409, "Conflict", "Key already exists");
        }
        return detail::json_response(201, "Created",
            "{\"status\":\"created\",\"key\":\"" + detail::json_escape(key) + "\"}");
    }

    httpresponse handle_update(
        const std::string& key,
        const std::vector<std::uint8_t>& value,
        bool upsert) const {
        const std::string full_key = key_prefix_ + key;
        bool missing = false;

        auto res = run_transaction([&](FoundationDBRuntime& rt,
                                       FoundationDBRuntime::FDBTransaction* tr) {
            missing = false;
            if (!upsert) {
                auto* f = rt.transaction_get(
                    tr,
                    reinterpret_cast<const std::uint8_t*>(full_key.data()),
                    static_cast<int>(full_key.size()),
                    0);
                auto err = rt.future_block_until_ready(f);
                if (err == 0) {
                    FoundationDBRuntime::fdb_bool_t out_present = 0;
                    const std::uint8_t* out_val = nullptr;
                    int out_len = 0;
                    err = rt.future_get_value(f, &out_present, &out_val, &out_len);
                    if (err == 0) missing = (out_present == 0);
                }
                rt.future_destroy(f);
                if (err != 0 || missing) return err;
            }

            rt.transaction_set(
                tr,
                reinterpret_cast<const std::uint8_t*>(full_key.data()),
                static_cast<int>(full_key.size()),
                value.data(),
                static_cast<int>(value.size()));
            auto* cf = rt.transaction_commit(tr);
            auto err = rt.future_block_until_ready(cf);
            if (err == 0) err = rt.future_get_error(cf);
            rt.future_destroy(cf);
            return err;
        });

        if (!res) {
            return detail::json_error(500, "Internal Server Error", res.error());
        }
        if (missing) {
            return detail::json_error(404, "Not Found", "Key not found");
        }
        return detail::json_response(200, "OK",
            "{\"status\":\"updated\",\"key\":\"" + detail::json_escape(key) + "\"}");
    }

    httpresponse handle_delete(const std::string& key) const {
        const std::string full_key = key_prefix_ + key;

        auto res = run_transaction([&](FoundationDBRuntime& rt,
                                       FoundationDBRuntime::FDBTransaction* tr) {
            rt.transaction_clear(
                tr,
                reinterpret_cast<const std::uint8_t*>(full_key.data()),
                static_cast<int>(full_key.size()));
            auto* cf = rt.transaction_commit(tr);
            auto err = rt.future_block_until_ready(cf);
            if (err == 0) err = rt.future_get_error(cf);
            rt.future_destroy(cf);
            return err;
        });

        if (!res) {
            return detail::json_error(500, "Internal Server Error", res.error());
        }
        return detail::json_response(200, "OK",
            "{\"status\":\"deleted\",\"key\":\"" + detail::json_escape(key) + "\"}");
    }
};

} // namespace Heartstrings

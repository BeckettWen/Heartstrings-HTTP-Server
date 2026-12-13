#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>
#include <sys/wait.h>

#include "../NetworkingCore/ApplicationHandler.hpp"
#include "../Subsystems/IPRateLimiter.hpp"

#ifdef __APPLE__
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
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
    *descriptor_out = is_get_request ? ::open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (is_get_request && *descriptor_out < 0) return 1;
    if (content_type_out && content_type_capacity > 0) {
        std::string ext = std::filesystem::path(path).extension().string();
        for (char& ch : ext) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
        const char* mime = (ext == ".txt") ? "text/plain; charset=utf-8"
            : (ext == ".html" || ext == ".htm") ? "text/html; charset=utf-8"
            : "application/octet-stream";
        std::snprintf(content_type_out, static_cast<std::size_t>(content_type_capacity), "%s", mime);
    }
    return 0;
}
#endif

namespace {

struct temporary_files {
    std::vector<std::filesystem::path> paths;

    ~temporary_files() {
        for (const auto& path : paths) {
            std::error_code ignored;
            std::filesystem::remove(path, ignored);
        }
    }

    std::filesystem::path create(std::string_view suffix, std::string_view contents) {
        const auto unique_part = std::chrono::steady_clock::now().time_since_epoch().count();
        const auto path = std::filesystem::temp_directory_path() /
            ("heartstrings-handler-" + std::to_string(getpid()) + "-" +
             std::to_string(unique_part) + std::string(suffix));
        paths.push_back(path);
        std::ofstream file(path, std::ios::binary);
        file.write(contents.data(), static_cast<std::streamsize>(contents.size()));
        if (!file) return {};
        return path;
    }
};

} // namespace

TEST(IPRateLimiter, limitsSuccessfulRequestsPerFixedWindow) {
    IPRateLimiter limiter;

    for (std::size_t index = 0; index < IPRateLimiter::requests_per_window; ++index) {
        EXPECT_TRUE(limiter.reserve("127.0.0.1"));
    }
    EXPECT_FALSE(limiter.reserve("127.0.0.1"));
    EXPECT_TRUE(limiter.reserve("127.0.0.2"));

    limiter.release_reservation("127.0.0.1");
    EXPECT_TRUE(limiter.reserve("127.0.0.1"));
}

TEST(IPRateLimiter, setRateLimitUpdatesThresholdAndRejectsZero) {
    IPRateLimiter limiter;
    EXPECT_EQ(limiter.rate_limit(), IPRateLimiter::requests_per_window);

    auto invalid = limiter.set_rate_limit(0);
    EXPECT_FALSE(invalid.has_value());
    EXPECT_EQ(limiter.rate_limit(), IPRateLimiter::requests_per_window);

    auto updated = limiter.set_rate_limit(3);
    ASSERT_TRUE(updated.has_value()) << updated.error();
    EXPECT_EQ(limiter.rate_limit(), 3U);

    EXPECT_TRUE(limiter.reserve("10.0.0.1"));
    EXPECT_TRUE(limiter.reserve("10.0.0.1"));
    EXPECT_TRUE(limiter.reserve("10.0.0.1"));
    EXPECT_FALSE(limiter.reserve("10.0.0.1"));
    EXPECT_TRUE(limiter.reserve("10.0.0.2"));
}

TEST(ApplicationHandler, replacementAndQueryLookupUseOnlyTheLinkedFile) {
    temporary_files files;
    const auto first = files.create(".html", "first");
    const auto replacement = files.create(".txt", "replacement");
    ASSERT_FALSE(first.empty());
    ASSERT_FALSE(replacement.empty());

    ApplicationHandler handler;
    ASSERT_TRUE(handler.File_Link("/asset", first));
    ASSERT_TRUE(handler.File_Link("/asset", replacement));

    HTTPRequest request{
        .method = "GET",
        .target = "/asset?version=2",
        .version = "HTTP/1.1"
    };
    auto result = handler.handle(request);
    ASSERT_EQ(result.response.statusCode, 200);
    ASSERT_TRUE(result.file.has_value());
    EXPECT_EQ(result.file->expected_name(), replacement.filename().string());
    EXPECT_EQ(result.response.headers.at("Content-Type"), "text/plain; charset=utf-8");
    EXPECT_EQ(result.response.contentLength, 11);

    std::string contents(11, '\0');
    ASSERT_EQ(pread(result.file->descriptor(), contents.data(), contents.size(), 0), 11);
    EXPECT_EQ(contents, "replacement");
}

TEST(ApplicationHandler, headAndMissingFileResponsesDoNotReturnAFileBody) {
    temporary_files files;
    const auto existing = files.create(".bin", "body");
    ASSERT_FALSE(existing.empty());
    const auto missing = std::filesystem::temp_directory_path() /
        ("heartstrings-handler-missing-" + std::to_string(getpid()) + "-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    ASSERT_FALSE(std::filesystem::exists(missing));

    ApplicationHandler handler;
    ASSERT_TRUE(handler.File_Link("/existing", existing));
    ASSERT_TRUE(handler.File_Link("/missing", missing));

    HTTPRequest head_request{
        .method = "HEAD",
        .target = "/existing",
        .version = "HTTP/1.1"
    };
    const auto head_result = handler.handle(head_request);
    EXPECT_EQ(head_result.response.statusCode, 200);
    EXPECT_EQ(head_result.response.contentLength, 4);
    EXPECT_FALSE(head_result.file.has_value());

    HTTPRequest missing_request{
        .method = "GET",
        .target = "/missing",
        .version = "HTTP/1.1"
    };
    const auto missing_result = handler.handle(missing_request);
    EXPECT_EQ(missing_result.response.statusCode, 404);
    EXPECT_FALSE(missing_result.file.has_value());
}

TEST(ApplicationHandler, executesOnlyExplicitlySelectedLocalScripts) {
    temporary_files files;
    const auto script = files.create(" with ' quote.sh", "exit 7\n");
    ASSERT_FALSE(script.empty());

    ApplicationHandler handler;
    const auto result = handler.execute_script(script, Heartstrings::ScriptShell::Bash);
    ASSERT_TRUE(result);
    ASSERT_TRUE(WIFEXITED(*result));
    EXPECT_EQ(WEXITSTATUS(*result), 7);
    EXPECT_FALSE(handler.execute_script(
        script, Heartstrings::ScriptShell::PowerShell).has_value());
}

TEST(ApplicationHandler, doesNotExecuteScriptsForInboundRequests) {
    temporary_files files;
    const auto script = files.create(".sh", "");
    ASSERT_FALSE(script.empty());
    const auto marker = std::filesystem::temp_directory_path() /
        ("heartstrings-handler-script-marker-" + std::to_string(getpid()) + "-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    files.paths.push_back(marker);
    {
        std::ofstream file(script, std::ios::binary);
        file << "touch '" << marker.string() << "'\n";
        ASSERT_TRUE(file);
    }

    ApplicationHandler handler;
    ASSERT_TRUE(handler.File_Link("/script", script));
    const HTTPRequest request{
        .method = "GET",
        .target = "/script",
        .version = "HTTP/1.1"
    };
    const auto response = handler.handle(request);
    EXPECT_EQ(response.response.statusCode, 200);
    EXPECT_TRUE(response.file.has_value());
    EXPECT_FALSE(std::filesystem::exists(marker));
}

TEST(ApplicationHandler, rejectsMissingScriptFiles) {
    const auto missing = std::filesystem::temp_directory_path() /
        ("heartstrings-handler-script-missing-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    ApplicationHandler handler;
    const auto result = handler.execute_script(missing, Heartstrings::ScriptShell::Bash);
    EXPECT_FALSE(result.has_value());
}

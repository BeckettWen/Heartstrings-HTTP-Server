#pragma once

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <expected>
#include <map>
#include <optional>
#include <poll.h>
#include <ranges>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>
#include <sys/socket.h>
#include <unistd.h>

#include "HttpParser.hpp"

inline constexpr char universalCode[] = "\r\n";

struct httpresponse {
    int statusCode = 200;
    std::string statusReason = "OK";
    std::unordered_map<std::string, std::string> headers;
    std::string body;
    bool suppressBody = false;
    std::string httpVersion = "HTTP/1.1";
    std::optional<std::uint64_t> contentLength;
};

inline std::unordered_map<HTTPParserError, int> statusCodeSet{
    {HTTPParserError::InvalidStartLine, 400},
    {HTTPParserError::InvalidHeaderSyntax, 400},
    {HTTPParserError::InvalidContentLength, 400},
    {HTTPParserError::UnexpectedEOF, 400},
    {HTTPParserError::IllegalWhitespace, 400},
    {HTTPParserError::InvalidLineEnding, 400},
    {HTTPParserError::InvalidMethod, 400},
    {HTTPParserError::InvalidTarget, 400},
    {HTTPParserError::UnsupportedHttpVersion, 505},
    {HTTPParserError::InvalidHeaderName, 400},
    {HTTPParserError::InvalidHeaderValue, 400},
    {HTTPParserError::MissingHost, 400},
    {HTTPParserError::ConflictingMessageFraming, 400},
    {HTTPParserError::UnsupportedTransferEncoding, 501},
    {HTTPParserError::InvalidChunkSyntax, 400},
    {HTTPParserError::RequestTooLarge, 413},
    {HTTPParserError::HeadersTooLarge, 431}
};

inline std::unordered_map<int, std::string> statusCodeToText{
    {200, "OK"},
    {206, "Partial Content"},
    {304, "Not Modified"},
    {308, "Permanent Redirect"},
    {400, "Bad Request"},
    {404, "Not Found"},
    {405, "Method Not Allowed"},
    {408, "Request Timeout"},
    {413, "Payload Too Large"},
    {416, "Range Not Satisfiable"},
    {429, "Too Many Requests"},
    {431, "Request Header Fields Too Large"},
    {500, "Internal Server Error"},
    {501, "Not Implemented"},
    {503, "Service Unavailable"},
    {505, "HTTP Version Not Supported"}
};

inline std::string format_http_date(std::time_t timestamp) {
    static constexpr const char* days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr const char* months[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    std::tm utc{};
#if defined(_WIN32)
    gmtime_s(&utc, &timestamp);
#else
    gmtime_r(&timestamp, &utc);
#endif
    char buf[40]{};
    std::snprintf(
        buf, sizeof(buf),
        "%s, %02d %s %04d %02d:%02d:%02d GMT",
        days[utc.tm_wday % 7],
        utc.tm_mday,
        months[utc.tm_mon % 12],
        utc.tm_year + 1900,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec);
    return buf;
}

class httpSerializer {
protected:
    std::vector<std::uint8_t> serializedHTTPRequest;

    static std::string lowercase(std::string value) {
        std::ranges::transform(value, value.begin(), [](unsigned char character) {
            return static_cast<char>(std::tolower(character));
        });
        return value;
    }

    static bool is_valid_token(std::string_view value) noexcept {
        if (value.empty()) return false;
        for (const char ch : value) {
            const auto byte = static_cast<unsigned char>(ch);
            const bool valid =
                (byte >= '0' && byte <= '9') ||
                (byte >= 'A' && byte <= 'Z') ||
                (byte >= 'a' && byte <= 'z') ||
                ch == '!' || ch == '#' || ch == '$' || ch == '%' || ch == '&' ||
                ch == '\'' || ch == '*' || ch == '+' || ch == '-' || ch == '.' ||
                ch == '^' || ch == '_' || ch == '`' || ch == '|' || ch == '~';
            if (!valid) return false;
        }
        return true;
    }

    static bool is_valid_http_version(std::string_view version) noexcept {
        if (version.size() < 5 || !version.starts_with("HTTP/")) return false;
        for (const char ch : version) {
            const auto byte = static_cast<unsigned char>(ch);
            if (byte <= 0x20 || byte >= 0x7f) return false;
        }
        return true;
    }

    static bool is_valid_field_or_reason(std::string_view value) noexcept {
        for (const char ch : value) {
            const auto byte = static_cast<unsigned char>(ch);
            if (byte == '\r' || byte == '\n' || byte == '\0') return false;
            if ((byte < 0x20 && byte != '\t') || byte == 0x7f) return false;
        }
        return true;
    }

public:
    std::vector<std::uint8_t> buffer;

    httpSerializer() = default;

    std::vector<std::uint8_t> ReturnSerializedResult() const {
        return serializedHTTPRequest;
    }

    const std::vector<std::uint8_t>& SerializedBytes() const noexcept {
        return serializedHTTPRequest;
    }

    std::vector<std::uint8_t> TakeSerializedResult() noexcept {
        return std::move(serializedHTTPRequest);
    }

    std::expected<void, std::string> Serialize(const httpresponse& response) {
        serializedHTTPRequest.clear();

        if (response.statusCode < 100 || response.statusCode > 999) {
            return std::unexpected<std::string>("Invalid HTTP status code");
        }

        std::string reason = response.statusReason;
        if (reason.empty()) {
            const auto known_status = statusCodeToText.find(response.statusCode);
            reason = known_status == statusCodeToText.end() ? "Unknown" : known_status->second;
        }
        if (!is_valid_field_or_reason(reason)) {
            return std::unexpected<std::string>("Invalid characters in HTTP status reason");
        }

        const std::string version = response.httpVersion.empty() ? "HTTP/1.1" : response.httpVersion;
        if (!is_valid_http_version(version)) {
            return std::unexpected<std::string>("Invalid HTTP version");
        }

        // Case-insensitive header map: normalized lowercase key -> {wire name, value}.
        std::map<std::string, std::pair<std::string, std::string>> ordered_headers;
        bool has_connection_header = false;
        bool has_date_header = false;
        bool has_transfer_encoding = false;
        std::size_t estimated_header_bytes = 64;

        for (const auto& [name, value] : response.headers) {
            if (!is_valid_token(name)) {
                return std::unexpected<std::string>("Invalid HTTP header name");
            }
            if (!is_valid_field_or_reason(value)) {
                return std::unexpected<std::string>("Invalid HTTP header value");
            }
            const std::string normalized_name = lowercase(name);
            if (normalized_name == "content-length") continue;
            if (normalized_name == "connection") has_connection_header = true;
            if (normalized_name == "date") has_date_header = true;
            if (normalized_name == "transfer-encoding") has_transfer_encoding = true;
            estimated_header_bytes += name.size() + value.size() + 4;
            ordered_headers[normalized_name] = {name, value};
        }

        const bool body_forbidden =
            (response.statusCode >= 100 && response.statusCode < 200) ||
            response.statusCode == 204 ||
            response.statusCode == 304;

        if (!body_forbidden && !has_transfer_encoding) {
            ordered_headers["content-length"] = {
                "Content-Length",
                std::to_string(response.contentLength.value_or(response.body.size()))
            };
            estimated_header_bytes += 32;
        }
        if (!has_connection_header) {
            ordered_headers["connection"] = {"Connection", "close"};
            estimated_header_bytes += 20;
        }
        if (!has_date_header) {
            ordered_headers["date"] = {
                "Date",
                format_http_date(
                    std::chrono::system_clock::to_time_t(std::chrono::system_clock::now()))
            };
            estimated_header_bytes += 40;
        }

        const bool include_body = !body_forbidden && !response.suppressBody;
        serializedHTTPRequest.reserve(
            estimated_header_bytes + (include_body ? response.body.size() : 0));

        const std::string status_line = version + " " + std::to_string(response.statusCode) +
            " " + reason + universalCode;
        serializedHTTPRequest.insert(
            serializedHTTPRequest.end(), status_line.begin(), status_line.end());

        for (const auto& [_, entry] : ordered_headers) {
            const auto& [name, value] = entry;
            serializedHTTPRequest.insert(serializedHTTPRequest.end(), name.begin(), name.end());
            serializedHTTPRequest.push_back(':');
            serializedHTTPRequest.push_back(' ');
            serializedHTTPRequest.insert(serializedHTTPRequest.end(), value.begin(), value.end());
            serializedHTTPRequest.insert(serializedHTTPRequest.end(), universalCode, universalCode + 2);
        }
        serializedHTTPRequest.insert(serializedHTTPRequest.end(), universalCode, universalCode + 2);
        if (include_body) {
            serializedHTTPRequest.insert(
                serializedHTTPRequest.end(), response.body.begin(), response.body.end());
        }
        return {};
    }

    // Compatibility convenience: parse a request and return a 200 response
    // that echoes its body, matching the initial server behavior.
    std::expected<void, std::string> Serialize(HTTPParser& parser) {
        auto parsed_request = parser.parse();
        if (!parsed_request) {
            const auto [status_code, reason] = findTextWithCode(parsed_request.error());
            return std::unexpected<std::string>(std::to_string(status_code) + " " + reason);
        }

        std::string body;
        body.reserve(parsed_request->body.size());
        for (const std::uint8_t byte : parsed_request->body) {
            body.push_back(static_cast<char>(byte));
        }

        httpresponse response{
            .statusCode = 200,
            .statusReason = "OK",
            .headers = {{"Connection", "close"}},
            .body = std::move(body),
            .httpVersion = parsed_request->version
        };
        return Serialize(response);
    }

    std::expected<void, std::string> writeToBuffer(int& systemSocket) {
        std::size_t bytes_written = 0;
        while (bytes_written < serializedHTTPRequest.size()) {
#ifdef MSG_NOSIGNAL
            const ssize_t result = ::send(
                systemSocket,
                serializedHTTPRequest.data() + bytes_written,
                serializedHTTPRequest.size() - bytes_written,
                MSG_NOSIGNAL);
#else
            const ssize_t result = ::write(
                systemSocket,
                serializedHTTPRequest.data() + bytes_written,
                serializedHTTPRequest.size() - bytes_written);
#endif
            if (result > 0) {
                bytes_written += static_cast<std::size_t>(result);
                continue;
            }
            if (result == -1 && errno == EINTR) continue;
            if (result == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                pollfd pfd{systemSocket, POLLOUT, 0};
                const int ready = ::poll(&pfd, 1, -1);
                if (ready < 0 && errno == EINTR) continue;
                if (ready > 0 && (pfd.revents & POLLOUT) != 0 &&
                    (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) == 0) {
                    continue;
                }
            }
            return std::unexpected<std::string>("write to the socket failed");
        }
        return {};
    }

    std::tuple<int, std::string> findTextWithCode(HTTPParserError error) const {
        const auto status = statusCodeSet.find(error);
        if (status == statusCodeSet.end()) return {400, "Bad Request"};

        const auto reason = statusCodeToText.find(status->second);
        if (reason == statusCodeToText.end()) return {status->second, "Unknown"};
        return {reason->first, reason->second};
    }
};

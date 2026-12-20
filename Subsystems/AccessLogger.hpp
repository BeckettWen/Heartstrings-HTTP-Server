#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace Heartstrings {

enum class AccessLogMode {
    Off,
    InMemory,
    OnDisk
};

enum class AccessLogFormat {
    Text,
    Json
};

struct AccessLogEntry {
    std::string client_ip;
    std::string method;
    std::string target;
    std::string http_version;
    int status_code = 0;
    std::uint64_t bytes_sent = 0;
    double latency_ms = 0.0;
    std::string user_agent;
};

// Single contiguous memory-chunk FIFO ring buffer.
// Each record is stored inline as [uint32_t length][payload bytes] with zero
// per-entry heap allocations. When a new record would overflow the chunk, the
// oldest complete record(s) are evicted from the head of the queue.
class InMemoryLogRing {
private:
    static constexpr std::size_t header_bytes_ = sizeof(std::uint32_t);

    std::vector<char> chunk_;
    std::size_t head_ = 0;
    std::size_t tail_ = 0;
    std::size_t used_ = 0;
    std::size_t entry_count_ = 0;

    void write_wrapped(const char* src, std::size_t len) noexcept {
        const std::size_t cap = chunk_.size();
        const std::size_t first = std::min(len, cap - tail_);
        std::memcpy(chunk_.data() + tail_, src, first);
        if (first < len) {
            std::memcpy(chunk_.data(), src + first, len - first);
        }
        tail_ = (tail_ + len) % cap;
        used_ += len;
    }

    void read_wrapped_at(std::size_t pos, char* dst, std::size_t len) const noexcept {
        const std::size_t cap = chunk_.size();
        const std::size_t first = std::min(len, cap - pos);
        std::memcpy(dst, chunk_.data() + pos, first);
        if (first < len) {
            std::memcpy(dst + first, chunk_.data(), len - first);
        }
    }

    void pop_oldest() noexcept {
        if (entry_count_ == 0 || used_ < header_bytes_) {
            head_ = tail_ = used_ = entry_count_ = 0;
            return;
        }
        std::uint32_t len = 0;
        read_wrapped_at(head_, reinterpret_cast<char*>(&len), header_bytes_);
        const std::size_t record_size = header_bytes_ + static_cast<std::size_t>(len);
        if (record_size > used_) {
            head_ = tail_ = used_ = entry_count_ = 0;
            return;
        }
        head_ = (head_ + record_size) % chunk_.size();
        used_ -= record_size;
        --entry_count_;
        if (entry_count_ == 0) {
            head_ = tail_ = used_ = 0;
        }
    }

public:
    static constexpr std::size_t default_capacity_bytes = 1024 * 1024; // 1 MiB

    explicit InMemoryLogRing(std::size_t capacity_bytes = default_capacity_bytes)
        : chunk_(std::max<std::size_t>(capacity_bytes, header_bytes_ + 1)) {}

    void push(std::string_view record) noexcept {
        const std::size_t cap = chunk_.size();
        if (cap <= header_bytes_) return;

        const std::size_t max_payload = cap - header_bytes_;
        if (record.size() > max_payload) {
            record = record.substr(0, max_payload);
        }
        const std::size_t needed = header_bytes_ + record.size();
        while (entry_count_ > 0 && used_ + needed > cap) {
            pop_oldest();
        }
        if (used_ + needed > cap) return;

        const auto len = static_cast<std::uint32_t>(record.size());
        write_wrapped(reinterpret_cast<const char*>(&len), header_bytes_);
        if (!record.empty()) {
            write_wrapped(record.data(), record.size());
        }
        ++entry_count_;
    }

    std::vector<std::string> snapshot() const {
        std::vector<std::string> out;
        out.reserve(entry_count_);
        std::size_t pos = head_;
        const std::size_t cap = chunk_.size();
        for (std::size_t i = 0; i < entry_count_; ++i) {
            std::uint32_t len = 0;
            read_wrapped_at(pos, reinterpret_cast<char*>(&len), header_bytes_);
            pos = (pos + header_bytes_) % cap;
            std::string entry(len, '\0');
            if (len > 0) {
                read_wrapped_at(pos, entry.data(), len);
                pos = (pos + len) % cap;
            }
            out.push_back(std::move(entry));
        }
        return out;
    }

    std::size_t capacity() const noexcept { return chunk_.size(); }
    std::size_t used_bytes() const noexcept { return used_; }
    std::size_t count() const noexcept { return entry_count_; }
};

class AccessLogger {
private:
    mutable std::mutex mutex_;
    std::atomic<AccessLogMode> mode_atomic_{AccessLogMode::Off};
    std::atomic<AccessLogFormat> format_atomic_{AccessLogFormat::Text};
    AccessLogMode mode_ = AccessLogMode::Off;
    AccessLogFormat format_ = AccessLogFormat::Text;
    std::unique_ptr<InMemoryLogRing> ring_;
    std::filesystem::path file_path_;
    std::ofstream file_stream_;

    static std::string utc_iso8601_now() {
        const auto now = std::chrono::system_clock::now();
        const std::time_t t = std::chrono::system_clock::to_time_t(now);
        std::tm utc{};
#if defined(_WIN32)
        gmtime_s(&utc, &t);
#else
        gmtime_r(&t, &utc);
#endif
        char buf[32]{};
        std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc);
        return buf;
    }

    static std::string json_escape(std::string_view input) {
        std::string out;
        out.reserve(input.size() + 8);
        for (const unsigned char ch : input) {
            switch (ch) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\b': out += "\\b"; break;
                case '\f': out += "\\f"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (ch < 0x20) {
                        char esc[8]{};
                        std::snprintf(esc, sizeof(esc), "\\u%04x", ch);
                        out += esc;
                    } else {
                        out.push_back(static_cast<char>(ch));
                    }
                    break;
            }
        }
        return out;
    }

    static std::string text_escape(std::string_view input) {
        std::string out;
        out.reserve(input.size() + 4);
        for (const unsigned char ch : input) {
            switch (ch) {
                case '"': out += "\\\""; break;
                case '\\': out += "\\\\"; break;
                case '\n': out += "\\n"; break;
                case '\r': out += "\\r"; break;
                case '\t': out += "\\t"; break;
                default:
                    if (ch < 0x20 || ch == 0x7f) {
                        char esc[8]{};
                        std::snprintf(esc, sizeof(esc), "\\x%02x", ch);
                        out += esc;
                    } else {
                        out.push_back(static_cast<char>(ch));
                    }
                    break;
            }
        }
        return out;
    }

    static std::string format_entry(const AccessLogEntry& entry, AccessLogFormat format) {
        const std::string ts = utc_iso8601_now();
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(2);
        if (format == AccessLogFormat::Json) {
            oss << "{\"time\":\"" << ts
                << "\",\"ip\":\"" << json_escape(entry.client_ip)
                << "\",\"method\":\"" << json_escape(entry.method)
                << "\",\"target\":\"" << json_escape(entry.target)
                << "\",\"version\":\"" << json_escape(entry.http_version)
                << "\",\"status\":" << entry.status_code
                << ",\"bytes\":" << entry.bytes_sent
                << ",\"latency_ms\":" << entry.latency_ms
                << ",\"user_agent\":\"" << json_escape(entry.user_agent)
                << "\"}";
        } else {
            oss << ts << " " << text_escape(entry.client_ip)
                << " \"" << text_escape(entry.method) << " " << text_escape(entry.target)
                << " " << text_escape(entry.http_version) << "\" "
                << entry.status_code << " " << entry.bytes_sent << " "
                << entry.latency_ms << "ms \"" << text_escape(entry.user_agent) << "\"";
        }
        return oss.str();
    }

public:
    ~AccessLogger() {
        flush();
    }

    std::expected<void, std::string> configure(
        AccessLogMode mode,
        AccessLogFormat format = AccessLogFormat::Text,
        std::size_t memory_bytes = InMemoryLogRing::default_capacity_bytes,
        std::filesystem::path file_path = {}) {
        // Validate and prepare new resources BEFORE mutating active state.
        std::unique_ptr<InMemoryLogRing> new_ring;
        std::ofstream new_stream;
        std::filesystem::path new_path;

        if (mode == AccessLogMode::InMemory) {
            if (memory_bytes < sizeof(std::uint32_t) + 16) {
                return std::unexpected<std::string>(
                    "access_log_memory_bytes must be at least 20 bytes");
            }
            new_ring = std::make_unique<InMemoryLogRing>(memory_bytes);
        } else if (mode == AccessLogMode::OnDisk) {
            if (file_path.empty()) {
                return std::unexpected<std::string>(
                    "On-disk access log requires a file path");
            }
            std::error_code ec;
            if (file_path.has_parent_path() && !file_path.parent_path().empty()) {
                std::filesystem::create_directories(file_path.parent_path(), ec);
            }
            new_stream.open(file_path, std::ios::out | std::ios::app);
            if (!new_stream.is_open()) {
                return std::unexpected<std::string>(
                    "Could not open access log file: " + file_path.string());
            }
            new_path = std::move(file_path);
        }

        std::lock_guard lock(mutex_);
        if (file_stream_.is_open()) {
            file_stream_.flush();
            file_stream_.close();
        }
        ring_ = std::move(new_ring);
        file_stream_ = std::move(new_stream);
        file_path_ = std::move(new_path);
        format_ = format;
        mode_ = mode;
        format_atomic_.store(format, std::memory_order_release);
        mode_atomic_.store(mode, std::memory_order_release);
        return {};
    }

    void record(const AccessLogEntry& entry) {
        const AccessLogMode fast_mode = mode_atomic_.load(std::memory_order_acquire);
        if (fast_mode == AccessLogMode::Off) return;

        const AccessLogFormat fast_format = format_atomic_.load(std::memory_order_acquire);
        const std::string line = format_entry(entry, fast_format);

        std::lock_guard lock(mutex_);
        if (mode_ == AccessLogMode::Off) return;
        const std::string& final_line =
            (format_ == fast_format) ? line : format_entry(entry, format_);
        if (mode_ == AccessLogMode::InMemory && ring_) {
            ring_->push(final_line);
        } else if (mode_ == AccessLogMode::OnDisk && file_stream_.is_open()) {
            file_stream_ << final_line << '\n';
        }
    }

    void flush() {
        std::lock_guard lock(mutex_);
        if (file_stream_.is_open()) {
            file_stream_.flush();
        }
    }

    AccessLogMode mode() const {
        return mode_atomic_.load(std::memory_order_acquire);
    }

    std::vector<std::string> snapshot_in_memory() const {
        std::lock_guard lock(mutex_);
        if (!ring_) return {};
        return ring_->snapshot();
    }

    std::size_t in_memory_capacity() const {
        std::lock_guard lock(mutex_);
        return ring_ ? ring_->capacity() : 0;
    }

    std::size_t in_memory_count() const {
        std::lock_guard lock(mutex_);
        return ring_ ? ring_->count() : 0;
    }
};

} // namespace Heartstrings

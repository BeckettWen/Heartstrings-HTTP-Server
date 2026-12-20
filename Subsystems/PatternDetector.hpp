#pragma once

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <string_view>

namespace pds {

inline constexpr std::size_t kSeqLen = 16;
inline constexpr std::size_t kInChannels = 16;
inline constexpr std::size_t kHiddenChannels = 16;
inline constexpr std::size_t kKernelSize = 3;

enum class HttpMethodCode : std::uint8_t {
    Get = 0,
    Head = 1,
    Post = 2,
    PutOrPatch = 3,
    Delete = 4,
    Options = 5,
    Other = 6,
};

enum class StatusClass : std::uint8_t {
    Status2xx = 0,
    Status3xx = 1,
    Status4xx = 2,
    Status5xx = 3,
    ParseErrorOrDropped = 4,
};

// Raw per-request / per-event telemetry from the HTTP server.
struct ConnectionEvent {
    float inter_arrival_ms = 0.0f;       // ms since previous event from this IP/connection
    float header_read_ms = 0.0f;         // ms spent reading HTTP headers
    float body_read_ms = 0.0f;           // ms spent reading HTTP body
    float bytes_received = 0.0f;         // total bytes received for this request
    float bytes_per_sec = 0.0f;          // receive throughput on the socket
    float uri_length = 0.0f;             // URI byte length
    float query_length = 0.0f;           // query string byte length
    float header_count = 0.0f;           // number of HTTP headers
    float uri_special_char_ratio = 0.0f; // fraction of URI bytes in special/non-ASCII set [0, 1]
    float method_code = 0.0f;            // static_cast<float>(HttpMethodCode)
    float has_user_agent = 1.0f;         // 1.0f if User-Agent present, else 0.0f
    float is_keepalive_reuse = 0.0f;     // 1.0f if reused keep-alive connection, else 0.0f
    float status_class = 0.0f;           // static_cast<float>(StatusClass)
    float is_parse_error = 0.0f;         // 1.0f if parser rejected the request, else 0.0f
    float ip_requests_in_window = 1.0f;  // current request count for this IP in rate-limit window
    float ip_error_ratio = 0.0f;         // recent 4xx/5xx/parse-error ratio for this IP [0, 1]

    [[nodiscard]] std::array<float, kInChannels> to_features() const noexcept {
        auto log_pos = [](float v) noexcept -> float {
            return std::log1p(v > 0.0f ? v : 0.0f);
        };
        return {
            log_pos(inter_arrival_ms),
            log_pos(header_read_ms),
            log_pos(body_read_ms),
            log_pos(bytes_received),
            log_pos(bytes_per_sec),
            log_pos(uri_length),
            log_pos(query_length),
            header_count,
            std::clamp(uri_special_char_ratio, 0.0f, 1.0f),
            method_code,
            has_user_agent,
            is_keepalive_reuse,
            status_class,
            is_parse_error,
            log_pos(ip_requests_in_window),
            std::clamp(ip_error_ratio, 0.0f, 1.0f),
        };
    }

    // Helper for computing uri_special_char_ratio from a raw URI string_view.
    [[nodiscard]] static float compute_uri_special_ratio(std::string_view uri) noexcept {
        if (uri.empty()) return 0.0f;
        std::size_t special = 0;
        for (unsigned char c : uri) {
            if (c < 0x20 || c >= 0x7F || c == '%' || c == '\'' || c == '"' ||
                c == '<' || c == '>' || c == ';' || c == '\\' || c == '`') {
                ++special;
            }
        }
        // Also penalize ".." traversal segments
        for (std::size_t i = 1; i < uri.size(); ++i) {
            if (uri[i - 1] == '.' && uri[i] == '.') ++special;
        }
        return std::clamp(static_cast<float>(special) / static_cast<float>(uri.size()), 0.0f, 1.0f);
    }

    [[nodiscard]] static float status_code_to_class(int status_code) noexcept {
        if (status_code >= 200 && status_code < 300) return static_cast<float>(StatusClass::Status2xx);
        if (status_code >= 300 && status_code < 400) return static_cast<float>(StatusClass::Status3xx);
        if (status_code >= 400 && status_code < 500) return static_cast<float>(StatusClass::Status4xx);
        if (status_code >= 500) return static_cast<float>(StatusClass::Status5xx);
        return static_cast<float>(StatusClass::ParseErrorOrDropped);
    }
};

// Fixed-size, zero-allocation sliding window of the most recent kSeqLen events
// for a single connection or client IP.
class EventWindow {
public:
    void push(const ConnectionEvent& event) noexcept {
        slots_[write_idx_] = event.to_features();
        write_idx_ = (write_idx_ + 1) % kSeqLen;
        if (count_ < kSeqLen) ++count_;
    }

    void clear() noexcept {
        write_idx_ = 0;
        count_ = 0;
    }

    [[nodiscard]] std::size_t size() const noexcept { return count_; }
    [[nodiscard]] bool empty() const noexcept { return count_ == 0; }
    [[nodiscard]] bool full() const noexcept { return count_ == kSeqLen; }

    // Access the i-th oldest event currently stored (0 <= i < size()).
    [[nodiscard]] const std::array<float, kInChannels>& at_chronological(std::size_t i) const noexcept {
        const std::size_t start = (count_ == kSeqLen) ? write_idx_ : 0;
        return slots_[(start + i) % kSeqLen];
    }

private:
    std::array<std::array<float, kInChannels>, kSeqLen> slots_{};
    std::size_t write_idx_ = 0;
    std::size_t count_ = 0;
};

// Zero-dependency, thread-safe (immutable after load) Event-Sequence 1D CNN classifier.
class PatternDetector {
public:
    static constexpr std::string_view kMagic = "PDSCNN01";
    static constexpr std::uint32_t kVersion = 1;

    // Load weights exported by scripts/export_weights.py (artifacts/pattern_cnn.bin).
    [[nodiscard]] static std::expected<PatternDetector, std::string> load_weights(
        const std::filesystem::path& path) {
        std::ifstream file(path, std::ios::binary);
        if (!file) {
            return std::unexpected("Failed to open weight file: " + path.string());
        }

        char magic[8]{};
        if (!file.read(magic, sizeof(magic)) || std::string_view(magic, 8) != kMagic) {
            return std::unexpected("Invalid weight file magic header in: " + path.string());
        }

        auto read_u32 = [&](std::uint32_t& out) -> bool {
            return static_cast<bool>(file.read(reinterpret_cast<char*>(&out), sizeof(out)));
        };
        auto read_f32 = [&](float& out) -> bool {
            return static_cast<bool>(file.read(reinterpret_cast<char*>(&out), sizeof(out)));
        };
        auto read_arr = [&]<std::size_t N>(std::array<float, N>& arr) -> bool {
            return static_cast<bool>(file.read(reinterpret_cast<char*>(arr.data()), sizeof(float) * N));
        };

        std::uint32_t version = 0, seq_len = 0, in_ch = 0, hid_ch = 0, k = 0;
        PatternDetector detector;
        if (!read_u32(version) || !read_u32(seq_len) || !read_u32(in_ch) ||
            !read_u32(hid_ch) || !read_u32(k) || !read_f32(detector.default_threshold_)) {
            return std::unexpected("Truncated header in weight file: " + path.string());
        }

        if (version != kVersion || seq_len != kSeqLen || in_ch != kInChannels ||
            hid_ch != kHiddenChannels || k != kKernelSize) {
            return std::unexpected("Incompatible model architecture in weight file: " + path.string());
        }

        if (!read_arr(detector.mean_) ||
            !read_arr(detector.inv_std_) ||
            !read_arr(detector.w1_) ||
            !read_arr(detector.b1_) ||
            !read_arr(detector.w2_) ||
            !read_arr(detector.b2_) ||
            !read_arr(detector.w3_) ||
            !read_f32(detector.b3_)) {
            return std::unexpected("Truncated weights in weight file: " + path.string());
        }

        auto all_finite = []<std::size_t N>(const std::array<float, N>& arr) noexcept -> bool {
            for (const float v : arr) {
                if (!std::isfinite(v)) return false;
            }
            return true;
        };
        if (!std::isfinite(detector.default_threshold_) ||
            !(0.0f < detector.default_threshold_ && detector.default_threshold_ < 1.0f) ||
            !std::isfinite(detector.b3_) ||
            !all_finite(detector.mean_) ||
            !all_finite(detector.inv_std_) ||
            !all_finite(detector.w1_) ||
            !all_finite(detector.b1_) ||
            !all_finite(detector.w2_) ||
            !all_finite(detector.b2_) ||
            !all_finite(detector.w3_)) {
            return std::unexpected("Non-finite weights or invalid threshold in weight file: " + path.string());
        }

        detector.loaded_ = true;
        return detector;
    }

    [[nodiscard]] bool is_loaded() const noexcept { return loaded_; }
    [[nodiscard]] float default_threshold() const noexcept { return default_threshold_; }

    // Score a sliding EventWindow. Missing leading slots (when size() < 16) are
    // edge-padded with the earliest observed event to avoid artificial step edges.
    [[nodiscard]] float score(const EventWindow& window) const noexcept {
        if (!loaded_ || window.empty()) return 0.0f;

        std::array<float, (kSeqLen + 2) * kInChannels> padded{};
        const std::size_t n = window.size();
        const std::size_t pad_left = kSeqLen - n;

        for (std::size_t t = 0; t < kSeqLen; ++t) {
            const std::size_t src_idx = (t < pad_left) ? 0 : (t - pad_left);
            const auto& feat = window.at_chronological(src_idx);
            float* dst = &padded[(t + 1) * kInChannels];
            for (std::size_t c = 0; c < kInChannels; ++c) {
                dst[c] = (feat[c] - mean_[c]) * inv_std_[c];
            }
        }
        return infer_from_padded(padded);
    }

    // Score a full, already-transformed [T=16][C=16] sequence (row-major).
    [[nodiscard]] float score_transformed_sequence(
        std::span<const float, kSeqLen * kInChannels> seq) const noexcept {
        if (!loaded_) return 0.0f;

        std::array<float, (kSeqLen + 2) * kInChannels> padded{};
        for (std::size_t t = 0; t < kSeqLen; ++t) {
            const float* src = &seq[t * kInChannels];
            float* dst = &padded[(t + 1) * kInChannels];
            for (std::size_t c = 0; c < kInChannels; ++c) {
                dst[c] = (src[c] - mean_[c]) * inv_std_[c];
            }
        }
        return infer_from_padded(padded);
    }

    [[nodiscard]] bool is_suspicious(const EventWindow& window) const noexcept {
        return score(window) >= default_threshold_;
    }

    [[nodiscard]] bool is_suspicious(const EventWindow& window, float threshold) const noexcept {
        return score(window) >= threshold;
    }

private:
    [[nodiscard]] float infer_from_padded(
        const std::array<float, (kSeqLen + 2) * kInChannels>& buf0) const noexcept {
        // Conv1D-1 (16 -> 16, K=3, pad=1) + ReLU
        std::array<float, (kSeqLen + 2) * kHiddenChannels> buf1{};
        constexpr std::size_t kConv1Stride = kKernelSize * kInChannels;
        for (std::size_t t = 0; t < kSeqLen; ++t) {
            const float* p = &buf0[t * kInChannels];
            float* dst = &buf1[(t + 1) * kHiddenChannels];
            for (std::size_t o = 0; o < kHiddenChannels; ++o) {
                float acc = b1_[o];
                const float* w = &w1_[o * kConv1Stride];
                for (std::size_t i = 0; i < kConv1Stride; ++i) {
                    acc += w[i] * p[i];
                }
                dst[o] = acc > 0.0f ? acc : 0.0f;
            }
        }

        // Conv1D-2 (16 -> 16, K=3, pad=1) + ReLU + GlobalMaxPool
        std::array<float, kHiddenChannels> pooled;
        pooled.fill(-1e30f);
        constexpr std::size_t kConv2Stride = kKernelSize * kHiddenChannels;
        for (std::size_t t = 0; t < kSeqLen; ++t) {
            const float* p = &buf1[t * kHiddenChannels];
            for (std::size_t o = 0; o < kHiddenChannels; ++o) {
                float acc = b2_[o];
                const float* w = &w2_[o * kConv2Stride];
                for (std::size_t i = 0; i < kConv2Stride; ++i) {
                    acc += w[i] * p[i];
                }
                const float v = acc > 0.0f ? acc : 0.0f;
                if (v > pooled[o]) pooled[o] = v;
            }
        }

        // Linear head (16 -> 1) + Sigmoid
        float logit = b3_;
        for (std::size_t i = 0; i < kHiddenChannels; ++i) {
            logit += w3_[i] * pooled[i];
        }
        return 1.0f / (1.0f + std::exp(-logit));
    }

    bool loaded_ = false;
    float default_threshold_ = 0.5f;
    std::array<float, kInChannels> mean_{};
    std::array<float, kInChannels> inv_std_{};
    std::array<float, kHiddenChannels * kKernelSize * kInChannels> w1_{};
    std::array<float, kHiddenChannels> b1_{};
    std::array<float, kHiddenChannels * kKernelSize * kHiddenChannels> w2_{};
    std::array<float, kHiddenChannels> b2_{};
    std::array<float, kHiddenChannels> w3_{};
    float b3_ = 0.0f;
};

} // namespace pds

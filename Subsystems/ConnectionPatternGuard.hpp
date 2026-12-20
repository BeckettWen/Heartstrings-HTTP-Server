#pragma once

#include "PatternDetector.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <expected>
#include <filesystem>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace Heartstrings {

enum class PatternDetectionMode {
    Off,
    Shadow,
    Enforce,
};

struct PatternEvalResult {
    float score = 0.0f;
    bool suspicious = false;
    bool should_drop = false;
    std::size_t event_count = 0;
};

class ConnectionPatternGuard {
public:
    static constexpr std::size_t default_max_tracked_ips = 65536;
    static constexpr std::size_t default_min_events_before_enforce = 4;

private:
    struct TrackedIPState {
        pds::EventWindow window;
        std::optional<std::chrono::steady_clock::time_point> last_event_at;
        std::chrono::steady_clock::time_point stats_window_started{};
        std::size_t recent_requests = 0;
        std::size_t recent_errors = 0;
        bool last_event_counted_as_error = false;
        std::list<std::string>::iterator lru_it;
    };

    static constexpr float default_first_event_inter_arrival_ms = 120.0f;
    static constexpr auto stats_window_duration = std::chrono::seconds(60);

    mutable std::mutex mutex_;
    std::atomic<PatternDetectionMode> mode_{PatternDetectionMode::Off};
    std::atomic<float> threshold_{0.5f};
    std::size_t max_tracked_ips_ = default_max_tracked_ips;
    std::size_t min_events_before_enforce_ = default_min_events_before_enforce;
    std::shared_ptr<const pds::PatternDetector> detector_;
    std::list<std::string> lru_order_; // front = most recently used, back = least recently used
    std::unordered_map<std::string, TrackedIPState> entries_;

public:
    std::expected<void, std::string> configure(
        PatternDetectionMode mode,
        const std::filesystem::path& weights_file,
        std::optional<float> threshold_override = std::nullopt,
        std::size_t max_tracked_ips = default_max_tracked_ips,
        std::size_t min_events_before_enforce = default_min_events_before_enforce) {
        if (mode == PatternDetectionMode::Off) {
            disable();
            return {};
        }

        if (max_tracked_ips == 0) {
            return std::unexpected<std::string>(
                "Max tracked IPs for pattern detection must be greater than zero");
        }
        if (min_events_before_enforce < 1 || min_events_before_enforce > pds::kSeqLen) {
            return std::unexpected<std::string>(
                "Min events before enforce must be between 1 and " +
                std::to_string(pds::kSeqLen));
        }
        if (threshold_override.has_value()) {
            const float thr = *threshold_override;
            if (!std::isfinite(thr) || thr <= 0.0f || thr >= 1.0f) {
                return std::unexpected<std::string>(
                    "Pattern detection threshold override must be finite and in (0, 1)");
            }
        }

        auto loaded = pds::PatternDetector::load_weights(weights_file);
        if (!loaded) {
            return std::unexpected<std::string>(loaded.error());
        }

        const float resolved_threshold =
            threshold_override.value_or(loaded->default_threshold());
        auto detector = std::make_shared<const pds::PatternDetector>(std::move(*loaded));

        std::lock_guard lock(mutex_);
        entries_.clear();
        lru_order_.clear();
        detector_ = std::move(detector);
        threshold_.store(resolved_threshold, std::memory_order_release);
        max_tracked_ips_ = max_tracked_ips;
        min_events_before_enforce_ = min_events_before_enforce;
        mode_.store(mode, std::memory_order_release);
        return {};
    }

    void disable() noexcept {
        std::lock_guard lock(mutex_);
        mode_.store(PatternDetectionMode::Off, std::memory_order_release);
        detector_.reset();
        entries_.clear();
        lru_order_.clear();
    }

    [[nodiscard]] PatternDetectionMode mode() const noexcept {
        return mode_.load(std::memory_order_acquire);
    }

    [[nodiscard]] float threshold() const noexcept {
        return threshold_.load(std::memory_order_acquire);
    }

    [[nodiscard]] std::size_t tracked_ip_count() const {
        std::lock_guard lock(mutex_);
        return entries_.size();
    }

    PatternEvalResult evaluate_and_record(
        const std::string& ip_address,
        pds::ConnectionEvent event) {
        if (mode() == PatternDetectionMode::Off) {
            return {};
        }

        std::shared_ptr<const pds::PatternDetector> detector_snapshot;
        pds::EventWindow window_copy;
        PatternDetectionMode current_mode = PatternDetectionMode::Off;
        float current_threshold = 0.5f;
        std::size_t min_events = default_min_events_before_enforce;
        std::size_t event_count = 0;

        const auto now = std::chrono::steady_clock::now();

        {
            std::lock_guard lock(mutex_);
            current_mode = mode_.load(std::memory_order_relaxed);
            if (current_mode == PatternDetectionMode::Off || !detector_) {
                return {};
            }

            auto found = entries_.find(ip_address);
            if (found == entries_.end()) {
                // Bounded LRU eviction prevents unbounded memory growth under IP-spray DoS.
                while (entries_.size() >= max_tracked_ips_ && !lru_order_.empty()) {
                    const std::string& victim = lru_order_.back();
                    entries_.erase(victim);
                    lru_order_.pop_back();
                }
                lru_order_.push_front(ip_address);
                auto [inserted_it, _] = entries_.emplace(
                    ip_address,
                    TrackedIPState{{}, std::nullopt, now, 0, 0, false, lru_order_.begin()});
                found = inserted_it;
            } else {
                lru_order_.splice(lru_order_.begin(), lru_order_, found->second.lru_it);
            }

            TrackedIPState& state = found->second;

            if (now - state.stats_window_started >= stats_window_duration) {
                state.stats_window_started = now;
                state.recent_requests = 0;
                state.recent_errors = 0;
                state.last_event_counted_as_error = false;
            }

            if (event.inter_arrival_ms <= 0.0f) {
                if (state.last_event_at.has_value()) {
                    const auto elapsed =
                        std::chrono::duration<float, std::milli>(now - *state.last_event_at);
                    event.inter_arrival_ms = std::max(0.0f, elapsed.count());
                } else {
                    event.inter_arrival_ms = default_first_event_inter_arrival_ms;
                }
            }
            state.last_event_at = now;

            const bool counted_as_error =
                (event.is_parse_error > 0.5f || event.status_class >= 2.0f);
            ++state.recent_requests;
            if (counted_as_error) {
                ++state.recent_errors;
            }
            state.last_event_counted_as_error = counted_as_error;

            if (event.ip_requests_in_window <= 0.0f) {
                event.ip_requests_in_window = static_cast<float>(state.recent_requests);
            }
            if (event.ip_error_ratio <= 0.0f && state.recent_requests > 0) {
                event.ip_error_ratio =
                    static_cast<float>(state.recent_errors) /
                    static_cast<float>(state.recent_requests);
            }

            state.window.push(event);
            window_copy = state.window;
            event_count = state.window.size();
            detector_snapshot = detector_;
            current_threshold = threshold_.load(std::memory_order_relaxed);
            min_events = min_events_before_enforce_;
        }

        // Run inference outside the lock since PatternDetector is immutable after load.
        const float score = detector_snapshot->score(window_copy);
        const bool suspicious = (score >= current_threshold);
        const bool should_drop =
            (current_mode == PatternDetectionMode::Enforce &&
             suspicious &&
             event_count >= min_events);

        return PatternEvalResult{
            .score = score,
            .suspicious = suspicious,
            .should_drop = should_drop,
            .event_count = event_count,
        };
    }

    void record_status(const std::string& ip_address, int status_code) {
        if (mode() == PatternDetectionMode::Off || status_code < 400) {
            return;
        }
        std::lock_guard lock(mutex_);
        auto found = entries_.find(ip_address);
        if (found == entries_.end()) {
            return;
        }
        TrackedIPState& state = found->second;
        if (!state.last_event_counted_as_error && state.recent_errors < state.recent_requests) {
            ++state.recent_errors;
            state.last_event_counted_as_error = true;
        }
    }
};

} // namespace Heartstrings

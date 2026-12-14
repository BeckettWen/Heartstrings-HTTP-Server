#pragma once

#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <unordered_map>
#include <expected>

class IPRateLimiter {
public:
    static constexpr std::size_t requests_per_window = 150;
    static constexpr std::chrono::seconds window_duration{15};
    static constexpr std::size_t default_max_tracked_ips = 65536;

private:
    mutable std::mutex mutex_;
    std::size_t max_requests_per_window_ = requests_per_window;
    std::chrono::seconds window_duration_ = window_duration;
    std::size_t max_tracked_ips_ = default_max_tracked_ips;
    std::unordered_map<std::string, std::size_t> request_counts_;
    std::chrono::steady_clock::time_point window_started_ =
        std::chrono::steady_clock::now();

    void expire_window_locked() {
        const auto now = std::chrono::steady_clock::now();
        if (now - window_started_ >= window_duration_) {
            request_counts_.clear();
            window_started_ = now;
        }
    }

public:
    // Reserve one successful-request slot. Call release_reservation() if the
    // completed response is not in the 2xx/3xx success range.
    bool reserve(const std::string& ip_address) {
        std::lock_guard lock(mutex_);
        expire_window_locked();
        auto found = request_counts_.find(ip_address);
        if (found == request_counts_.end()) {
            if (request_counts_.size() >= max_tracked_ips_) return false;
            request_counts_.emplace(ip_address, 1);
            return true;
        }
        if (found->second >= max_requests_per_window_) return false;
        ++found->second;
        return true;
    }

    void release_reservation(const std::string& ip_address) {
        std::lock_guard lock(mutex_);
        expire_window_locked();
        auto found = request_counts_.find(ip_address);
        if (found != request_counts_.end() && found->second > 0) {
            --found->second;
            if (found->second == 0) request_counts_.erase(found);
        }
    }

    static bool is_success_status(int status_code) {
        return status_code >= 200 && status_code < 400;
    }

    std::expected<void, std::string> set_rate_limit(std::size_t limit) {
        if (limit == 0) {
            return std::unexpected<std::string>("Rate limit must be greater than zero");
        }
        std::lock_guard lock(mutex_);
        max_requests_per_window_ = limit;
        return {};
    }

    std::size_t rate_limit() const {
        std::lock_guard lock(mutex_);
        return max_requests_per_window_;
    }

    std::expected<void, std::string> set_window_duration(std::chrono::seconds duration) {
        if (duration <= std::chrono::seconds::zero()) {
            return std::unexpected<std::string>("Rate limit window must be greater than zero");
        }
        std::lock_guard lock(mutex_);
        window_duration_ = duration;
        return {};
    }

    std::chrono::seconds window_duration_value() const {
        std::lock_guard lock(mutex_);
        return window_duration_;
    }

    std::expected<void, std::string> set_max_tracked_ips(std::size_t max_ips) {
        if (max_ips == 0) {
            return std::unexpected<std::string>("Max tracked IPs must be greater than zero");
        }
        std::lock_guard lock(mutex_);
        max_tracked_ips_ = max_ips;
        return {};
    }

    std::size_t max_tracked_ips() const {
        std::lock_guard lock(mutex_);
        return max_tracked_ips_;
    }
};

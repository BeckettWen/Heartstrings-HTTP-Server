#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

class IPRateLimiter {
public:
    static constexpr std::size_t requests_per_window = 150;
    static constexpr std::chrono::seconds window_duration{15};
    static constexpr std::size_t default_max_tracked_ips = 65536;

    struct Reservation {
        std::uint64_t epoch = 0;
    };

private:
    struct TrackedEntry {
        std::size_t count = 0;
        std::list<std::string>::iterator lru_it;
    };

    mutable std::mutex mutex_;
    std::size_t max_requests_per_window_ = requests_per_window;
    std::chrono::seconds window_duration_ = window_duration;
    std::size_t max_tracked_ips_ = default_max_tracked_ips;
    std::list<std::string> lru_order_; // front = most recently used, back = least recently used
    std::unordered_map<std::string, TrackedEntry> request_counts_;
    std::uint64_t window_epoch_ = 1;
    std::chrono::steady_clock::time_point window_started_ =
        std::chrono::steady_clock::now();

    void expire_window_locked() {
        const auto now = std::chrono::steady_clock::now();
        if (now - window_started_ >= window_duration_) {
            request_counts_.clear();
            lru_order_.clear();
            window_started_ = now;
            ++window_epoch_;
        }
    }

    void evict_excess_locked() {
        while (request_counts_.size() > max_tracked_ips_ && !lru_order_.empty()) {
            const std::string& victim = lru_order_.back();
            request_counts_.erase(victim);
            lru_order_.pop_back();
        }
    }

public:
    // Reserve one successful-request slot and return the window epoch token.
    // Call release_reservation(ip, reservation.epoch) if the completed response
    // is not in the 2xx/3xx success range.
    std::optional<Reservation> reserve_with_epoch(const std::string& ip_address) {
        std::lock_guard lock(mutex_);
        expire_window_locked();
        auto found = request_counts_.find(ip_address);
        if (found == request_counts_.end()) {
            // Bounded LRU eviction prevents global lockout under IP-spray DoS.
            while (request_counts_.size() >= max_tracked_ips_ && !lru_order_.empty()) {
                const std::string& victim = lru_order_.back();
                request_counts_.erase(victim);
                lru_order_.pop_back();
            }
            lru_order_.push_front(ip_address);
            request_counts_.emplace(ip_address, TrackedEntry{1, lru_order_.begin()});
            return Reservation{window_epoch_};
        }
        if (found->second.count >= max_requests_per_window_) return std::nullopt;
        ++found->second.count;
        lru_order_.splice(lru_order_.begin(), lru_order_, found->second.lru_it);
        return Reservation{window_epoch_};
    }

    // Reserve one successful-request slot. Call release_reservation() if the
    // completed response is not in the 2xx/3xx success range.
    bool reserve(const std::string& ip_address) {
        return reserve_with_epoch(ip_address).has_value();
    }

    void release_reservation(const std::string& ip_address, std::uint64_t epoch) {
        std::lock_guard lock(mutex_);
        expire_window_locked();
        if (epoch != window_epoch_) return;
        auto found = request_counts_.find(ip_address);
        if (found != request_counts_.end() && found->second.count > 0) {
            --found->second.count;
            if (found->second.count == 0) {
                lru_order_.erase(found->second.lru_it);
                request_counts_.erase(found);
            }
        }
    }

    void release_reservation(const std::string& ip_address) {
        std::lock_guard lock(mutex_);
        expire_window_locked();
        auto found = request_counts_.find(ip_address);
        if (found != request_counts_.end() && found->second.count > 0) {
            --found->second.count;
            if (found->second.count == 0) {
                lru_order_.erase(found->second.lru_it);
                request_counts_.erase(found);
            }
        }
    }

    std::size_t tracked_ip_count() const {
        std::lock_guard lock(mutex_);
        return request_counts_.size();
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
        evict_excess_locked();
        return {};
    }

    std::size_t max_tracked_ips() const {
        std::lock_guard lock(mutex_);
        return max_tracked_ips_;
    }
};

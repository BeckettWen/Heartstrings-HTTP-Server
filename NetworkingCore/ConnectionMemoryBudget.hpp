#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <utility>

// A lazy accounting budget for connection-owned and request/response payloads.
// The 80% baseline is split evenly; the remaining 20% is split by arrival age.
class ConnectionMemoryBudget {
private:
    struct allocation_record {
        std::size_t used = 0;
    };

    struct shared_state {
        explicit shared_state(std::size_t configured_limit) : limit(configured_limit) {}

        mutable std::mutex mutex;
        std::size_t limit;
        std::size_t total_used = 0;
        std::uint64_t next_id = 1;
        std::map<std::uint64_t, allocation_record> connections;

        std::size_t allowance_for_locked(
            std::map<std::uint64_t, allocation_record>::const_iterator found) const noexcept {
            if (found == connections.end() || connections.empty()) return 0;

            const std::size_t count = connections.size();
            const std::size_t baseline_pool = limit / 5 * 4 + (limit % 5) * 4 / 5;
            const std::size_t age_pool = limit - baseline_pool;
            const std::size_t baseline_each = baseline_pool / count;
            const std::size_t baseline_remainder = baseline_pool % count;

            const std::size_t rank = static_cast<std::size_t>(
                std::distance(connections.begin(), found));

            // Exact 128-bit integer arithmetic avoids both floating-point rounding
            // underflow (e.g. 64-bit long double on arm64) and O(N) per-rank loops.
            using u128 = unsigned __int128;
            const u128 total_weight =
                (static_cast<u128>(count) * (static_cast<u128>(count) + 1u)) / 2u;
            const u128 weight = static_cast<u128>(count - rank);
            const std::size_t age_share = static_cast<std::size_t>(
                (static_cast<u128>(age_pool) * weight) / total_weight);

            const std::size_t baseline_share =
                baseline_each + (rank < baseline_remainder ? 1u : 0u);
            return baseline_share + age_share;
        }

        std::size_t allowance_for_locked(std::uint64_t id) const noexcept {
            return allowance_for_locked(connections.find(id));
        }
    };

public:
    class Lease {
    private:
        std::shared_ptr<shared_state> state_;
        std::uint64_t id_ = 0;

        void unregister() noexcept {
            if (!state_ || id_ == 0) return;
            auto state = std::move(state_);
            const std::uint64_t id = std::exchange(id_, 0);
            {
                std::lock_guard lock(state->mutex);
                const auto found = state->connections.find(id);
                if (found != state->connections.end()) {
                    state->total_used -= found->second.used;
                    state->connections.erase(found);
                }
            }
        }

        Lease(std::shared_ptr<shared_state> state, std::uint64_t id)
            : state_(std::move(state)), id_(id) {}

        friend class ConnectionMemoryBudget;

    public:
        Lease() = default;
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;

        Lease(Lease&& other) noexcept
            : state_(std::move(other.state_)), id_(std::exchange(other.id_, 0)) {}

        Lease& operator=(Lease&& other) noexcept {
            if (this == &other) return *this;
            unregister();
            state_ = std::move(other.state_);
            id_ = std::exchange(other.id_, 0);
            return *this;
        }

        ~Lease() { unregister(); }

        bool try_reserve(std::size_t bytes) noexcept {
            if (bytes == 0) return true;
            if (!state_ || id_ == 0) return false;
            std::lock_guard lock(state_->mutex);
            const auto found = state_->connections.find(id_);
            if (found == state_->connections.end()) return false;
            if (bytes > state_->limit - state_->total_used) return false;
            const std::size_t allowance = state_->allowance_for_locked(found);
            if (found->second.used > allowance || bytes > allowance - found->second.used) return false;
            found->second.used += bytes;
            state_->total_used += bytes;
            return true;
        }

        void release(std::size_t bytes) noexcept {
            if (bytes == 0 || !state_ || id_ == 0) return;
            std::lock_guard lock(state_->mutex);
            const auto found = state_->connections.find(id_);
            if (found == state_->connections.end()) return;
            const std::size_t released = std::min(bytes, found->second.used);
            found->second.used -= released;
            state_->total_used -= released;
        }

        std::size_t allowance() const noexcept {
            if (!state_ || id_ == 0) return 0;
            std::lock_guard lock(state_->mutex);
            return state_->allowance_for_locked(id_);
        }

        std::size_t used() const noexcept {
            if (!state_ || id_ == 0) return 0;
            std::lock_guard lock(state_->mutex);
            const auto found = state_->connections.find(id_);
            return found == state_->connections.end() ? 0 : found->second.used;
        }
    };

private:
    std::shared_ptr<shared_state> state_;

public:
    explicit ConnectionMemoryBudget(std::size_t limit) : state_(std::make_shared<shared_state>(limit)) {}

    ConnectionMemoryBudget(const ConnectionMemoryBudget&) = delete;
    ConnectionMemoryBudget& operator=(const ConnectionMemoryBudget&) = delete;

    Lease register_connection() {
        std::lock_guard lock(state_->mutex);
        const std::uint64_t id = state_->next_id++;
        state_->connections.emplace(id, allocation_record{});
        return Lease(state_, id);
    }

    bool set_limit(std::size_t limit) noexcept {
        if (limit == 0) return false;
        std::lock_guard lock(state_->mutex);
        if (!state_->connections.empty()) return false;
        state_->limit = limit;
        return true;
    }

    std::size_t limit() const noexcept {
        std::lock_guard lock(state_->mutex);
        return state_->limit;
    }

    std::size_t used() const noexcept {
        std::lock_guard lock(state_->mutex);
        return state_->total_used;
    }
};

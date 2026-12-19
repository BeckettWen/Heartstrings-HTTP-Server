// This is the task scheduler for the Aegis subsystems.
#pragma once

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <expected>
#include <exception>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "VersionInfo.h"

namespace Aegis_ThreadPool {

    enum thread_StatusCode: std::size_t {
        Success = 0,
        Failure = 1,
        Cleanup_Failure = 2
    };

    // Fixed-size pool of persistent worker threads pulling from a FIFO queue.
    // At most maximum_concurrent_tasks_ tasks run concurrently.
    class thread_pool {
    public:
        using task_handle = std::shared_future<void>;

    private:
        struct task_record {
            std::function<void()> work;
            std::promise<void> completion;
        };

        mutable std::mutex mutex_;
        std::mutex shutdown_mutex_;
        std::condition_variable condition_;
        std::deque<std::shared_ptr<task_record>> pending_tasks_;
        const std::size_t maximum_concurrent_tasks_;
        std::size_t active_task_count_ = 0;
        bool shutdown_requested_ = false;
        std::vector<std::jthread> workers_;

        void worker_loop() {
            std::unique_lock lock(mutex_);
            while (true) {
                condition_.wait(lock, [this] {
                    return shutdown_requested_ || !pending_tasks_.empty();
                });

                if (pending_tasks_.empty()) {
                    if (shutdown_requested_) return;
                    continue;
                }

                auto task = std::move(pending_tasks_.front());
                pending_tasks_.pop_front();
                ++active_task_count_;
                lock.unlock();

                try {
                    task->work();
                    task->completion.set_value();
                } catch (...) {
                    task->completion.set_exception(std::current_exception());
                }

                lock.lock();
                --active_task_count_;
            }
        }

    public:
        explicit thread_pool(std::size_t maximum_concurrent_tasks = 3)
            : maximum_concurrent_tasks_(maximum_concurrent_tasks == 0 ? 1 : maximum_concurrent_tasks) {
            workers_.reserve(maximum_concurrent_tasks_);
            for (std::size_t i = 0; i < maximum_concurrent_tasks_; ++i) {
                workers_.emplace_back([this] { worker_loop(); });
            }
        }

        thread_pool(const thread_pool&) = delete;
        thread_pool& operator=(const thread_pool&) = delete;

        ~thread_pool() {
            (void)shut_down();
        }

        // Enqueue work and return a handle that can be used to wait for its result.
        template<typename Task, typename... Args>
        std::expected<task_handle, thread_StatusCode> Insert_Into_thread_pool(Task&& task, Args&&... args) {
            try {
                auto bound_task = std::bind_front(std::forward<Task>(task), std::forward<Args>(args)...);
                auto record = std::make_shared<task_record>();
                record->work = [bound_task = std::move(bound_task)]() mutable {
                    std::invoke(bound_task);
                };
                task_handle handle = record->completion.get_future().share();

                {
                    std::lock_guard lock(mutex_);
                    if (shutdown_requested_) {
                        return std::unexpected<thread_StatusCode>(Failure);
                    }
                    pending_tasks_.push_back(std::move(record));
                }
                condition_.notify_one();
                return handle;
            } catch (...) {
                return std::unexpected<thread_StatusCode>(Failure);
            }
        }

        bool isShutDown() const {
            std::lock_guard lock(mutex_);
            return shutdown_requested_;
        }

        // Includes both running and queued tasks.
        std::size_t getQueueSize() const {
            std::lock_guard lock(mutex_);
            return active_task_count_ + pending_tasks_.size();
        }

        std::size_t getActiveTaskCount() const {
            std::lock_guard lock(mutex_);
            return active_task_count_;
        }

        std::size_t getPendingTaskCount() const {
            std::lock_guard lock(mutex_);
            return pending_tasks_.size();
        }

        std::size_t getMaximumConcurrentTasks() const noexcept {
            return maximum_concurrent_tasks_;
        }

        std::expected<void, thread_StatusCode> shut_down() {
            std::vector<std::jthread> workers_to_join;
            {
                std::lock_guard shutdown_lock(shutdown_mutex_);
                {
                    std::lock_guard lock(mutex_);
                    shutdown_requested_ = true;
                }
                condition_.notify_all();

                const auto self_id = std::this_thread::get_id();
                bool called_from_worker = false;
                for (const auto& worker : workers_) {
                    if (worker.get_id() == self_id) {
                        called_from_worker = true;
                        break;
                    }
                }
                if (!called_from_worker) {
                    workers_to_join = std::move(workers_);
                }
            }

            // Join outside both mutexes so concurrent callers are never blocked on shutdown_mutex_.
            for (auto& worker : workers_to_join) {
                if (worker.joinable()) {
                    try {
                        worker.join();
                    } catch (...) {
                        return std::unexpected<thread_StatusCode>(Cleanup_Failure);
                    }
                }
            }
            return {};
        }

        std::expected<void, thread_StatusCode> execute_task(const task_handle& task) {
            try {
                task.get();
            } catch (...) {
                return std::unexpected<thread_StatusCode>(Failure);
            }
            return {};
        }
    };

}

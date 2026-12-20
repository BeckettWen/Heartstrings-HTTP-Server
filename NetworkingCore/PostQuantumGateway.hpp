#pragma once

#include <cstdint>
#include <cctype>
#include <cstring>
#include <dlfcn.h>
#include <expected>
#include <filesystem>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "PostQuantumTypes.hpp"

// The module is loaded only when explicitly enabled. Loading a shared library
// executes its code; the embedding application must trust the supplied path.
struct HeartstringsPqBuffer {
    std::uint8_t* data;
    std::size_t len;
    std::size_t capacity;
};
extern "C" {
using HeartstringsPqCallback =
    std::size_t (*)(void*, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t);
std::size_t heartstrings_pq_gateway_invoke_trampoline(
    void*, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) noexcept;
}

#ifdef HEARTSTRINGS_PQ_STATIC
extern "C" {
std::uint32_t heartstrings_pq_abi_version();
void* heartstrings_pq_new();
void heartstrings_pq_free(void*);
void heartstrings_pq_buffer_free(HeartstringsPqBuffer);
int heartstrings_pq_configuration(const void*, HeartstringsPqBuffer*);
int heartstrings_pq_handle(const void*, const std::uint8_t*, std::size_t,
                           const std::uint8_t*, std::size_t,
                           HeartstringsPqCallback, void*, HeartstringsPqBuffer*);
}
#endif

class PostQuantumGateway {
    using Buffer = HeartstringsPqBuffer;
    using Callback = HeartstringsPqCallback;
    using Version = std::uint32_t (*)();
    using New = void* (*)();
    using Free = void (*)(void*);
    using BufferFree = void (*)(Buffer);
    using Configuration = int (*)(const void*, Buffer*);
    using Handle = int (*)(const void*, const std::uint8_t*, std::size_t,
                           const std::uint8_t*, std::size_t, Callback, void*, Buffer*);

    void* library_ = nullptr;
    void* gateway_ = nullptr;
    Free free_ = nullptr;
    BufferFree buffer_free_ = nullptr;
    Configuration configuration_ = nullptr;
    Handle handle_ = nullptr;
    Heartstrings::EncryptedHandler handler_;
    std::string route_;
    std::vector<std::uint8_t> cached_configuration_;

    friend std::size_t heartstrings_pq_gateway_invoke_trampoline(
        void*, const std::uint8_t*, std::size_t, std::uint8_t*, std::size_t) noexcept;

    static std::size_t invoke(void* context, const std::uint8_t* input, std::size_t size,
                              std::uint8_t* output, std::size_t capacity) noexcept {
        try {
            auto* self = static_cast<PostQuantumGateway*>(context);
            std::vector<std::uint8_t> body;
            if (size > 0 && input != nullptr) {
                body.assign(input, input + size);
            }
            auto result = self->handler_(body);
            if (result.size() > capacity) return std::numeric_limits<std::size_t>::max();
            if (!result.empty()) std::memcpy(output, result.data(), result.size());
            return result.size();
        } catch (...) {
            return std::numeric_limits<std::size_t>::max();
        }
    }

    PostQuantumGateway() = default;

public:
    PostQuantumGateway(const PostQuantumGateway&) = delete;
    PostQuantumGateway& operator=(const PostQuantumGateway&) = delete;
    ~PostQuantumGateway() {
        if (gateway_ && free_) free_(gateway_);
        if (library_) dlclose(library_);
    }

    static std::expected<std::shared_ptr<PostQuantumGateway>, std::string> create(
        const std::filesystem::path& module, std::string route,
        Heartstrings::EncryptedHandler handler) {
#ifndef HEARTSTRINGS_PQ_STATIC
        if (!module.is_absolute()) return std::unexpected<std::string>("Post-quantum module path must be absolute");
#else
        (void)module;
#endif
        if (route.empty() || route.front() != '/' || route.size() > 4096 ||
            route.find_first_of("?#") != std::string::npos || !handler) {
            return std::unexpected<std::string>("Invalid encrypted route or handler");
        }
        for (std::size_t index = 0; index < route.size(); ++index) {
            const auto byte = static_cast<unsigned char>(route[index]);
            if (byte <= 0x20 || byte >= 0x7f) return std::unexpected<std::string>("Invalid encrypted route");
            if (byte == '%' && (index + 2 >= route.size() ||
                !std::isxdigit(static_cast<unsigned char>(route[index + 1])) ||
                !std::isxdigit(static_cast<unsigned char>(route[index + 2])))) {
                return std::unexpected<std::string>("Invalid encrypted route");
            }
        }
        auto result = std::shared_ptr<PostQuantumGateway>(new PostQuantumGateway);
#ifdef HEARTSTRINGS_PQ_STATIC
        auto version = &heartstrings_pq_abi_version;
        auto create = &heartstrings_pq_new;
        result->free_ = &heartstrings_pq_free;
        result->buffer_free_ = &heartstrings_pq_buffer_free;
        result->configuration_ = &heartstrings_pq_configuration;
        result->handle_ = &heartstrings_pq_handle;
#else
        result->library_ = dlopen(module.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!result->library_) {
            const char* error = dlerror();
            return std::unexpected<std::string>(std::string("Could not load post-quantum module: ") +
                                                (error ? error : "unknown error"));
        }
        auto version = reinterpret_cast<Version>(dlsym(result->library_, "heartstrings_pq_abi_version"));
        auto create = reinterpret_cast<New>(dlsym(result->library_, "heartstrings_pq_new"));
        result->free_ = reinterpret_cast<Free>(dlsym(result->library_, "heartstrings_pq_free"));
        result->buffer_free_ = reinterpret_cast<BufferFree>(dlsym(result->library_, "heartstrings_pq_buffer_free"));
        result->configuration_ = reinterpret_cast<Configuration>(dlsym(result->library_, "heartstrings_pq_configuration"));
        result->handle_ = reinterpret_cast<Handle>(dlsym(result->library_, "heartstrings_pq_handle"));
#endif
        if (!version || version() != 1 || !create || !result->free_ || !result->buffer_free_ ||
            !result->configuration_ || !result->handle_) {
            return std::unexpected<std::string>("Invalid post-quantum module");
        }
        result->gateway_ = create();
        if (!result->gateway_) return std::unexpected<std::string>("Could not initialize post-quantum module");
        {
            Buffer cfg{};
            if (!result->configuration_(result->gateway_, &cfg)) {
                return std::unexpected<std::string>("Could not get gateway configuration");
            }
            try {
                if (cfg.len > 0 && cfg.data != nullptr) {
                    result->cached_configuration_.assign(cfg.data, cfg.data + cfg.len);
                }
            } catch (...) {
                result->buffer_free_(cfg);
                throw;
            }
            result->buffer_free_(cfg);
        }
        result->handler_ = std::move(handler);
        result->route_ = std::move(route);
        return result;
    }

    const std::string& route() const noexcept { return route_; }

    std::expected<std::vector<std::uint8_t>, std::string> configuration() const {
        return cached_configuration_;
    }

    std::expected<std::vector<std::uint8_t>, std::string> handle(const std::vector<std::uint8_t>& body) {
        Buffer out{};
        if (body.empty()) {
            return std::unexpected<std::string>("Invalid encrypted request");
        }
        const int status = handle_(gateway_, body.data(), body.size(),
                reinterpret_cast<const std::uint8_t*>(route_.data()), route_.size(),
                heartstrings_pq_gateway_invoke_trampoline, this, &out);
        if (status == -2) {
            return std::unexpected<std::string>("Post-quantum replay capacity reached");
        }
        if (status != 1) {
            return std::unexpected<std::string>("Invalid encrypted request");
        }
        std::vector<std::uint8_t> result;
        try {
            if (out.len > 0 && out.data != nullptr) {
                result.assign(out.data, out.data + out.len);
            }
        } catch (...) {
            buffer_free_(out);
            throw;
        }
        buffer_free_(out);
        return result;
    }
};

extern "C" inline std::size_t heartstrings_pq_gateway_invoke_trampoline(
    void* context, const std::uint8_t* input, std::size_t size,
    std::uint8_t* output, std::size_t capacity) noexcept {
    return PostQuantumGateway::invoke(context, input, size, output, capacity);
}

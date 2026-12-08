#pragma once

#include <cstdint>
#include <functional>
#include <vector>

namespace Heartstrings {
// Invoked concurrently for valid encrypted POST messages. The input and result
// are application bytes, not HTTP headers. Applications must authorize requests.
using EncryptedHandler = std::function<std::vector<std::uint8_t>(
    const std::vector<std::uint8_t>&)>;
}

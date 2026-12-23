#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace veripack
{
   /// Canonical 32-byte SHA-256 Merkle chunk / digest (zero psibase/psio coupling).
   using Chunk = std::array<std::uint8_t, 32>;

   /// Placeholder C++20 zero-copy Layer 1 / Layer 2 interface (v0.1 incubation).
   inline constexpr std::uint32_t kSpecVersion = 1;
}  // namespace veripack

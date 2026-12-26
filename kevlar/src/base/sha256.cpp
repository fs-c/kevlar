#include "base/sha256.h"

#include <bit>
#include <cstring>

namespace {

constexpr uint32_t kRound[64] = { 0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
    0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee,
    0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2 };

using State = std::array<uint32_t, 8>;

void Add(State& Hash, const uint8_t* Block) {
    uint32_t W[64];
    for (int I = 0; I < 16; I++) {
        memcpy(&W[I], Block + 4 * I, 4);
        W[I] = __builtin_bswap32(W[I]);
    }
    for (int I = 16; I < 64; I++) {
        uint32_t A = W[I - 15], B = W[I - 2];
        W[I] = W[I - 16] + (std::rotr(A, 7) ^ std::rotr(A, 18) ^ A >> 3) + W[I - 7] + (std::rotr(B, 17) ^ std::rotr(B, 19) ^ B >> 10);
    }
    auto [A, B, C, D, E, F, G, H] = Hash;
    for (int I = 0; I < 64; I++) {
        uint32_t First = H + (std::rotr(E, 6) ^ std::rotr(E, 11) ^ std::rotr(E, 25)) + ((E & F) ^ (~E & G)) + kRound[I] + W[I];
        uint32_t Second = (std::rotr(A, 2) ^ std::rotr(A, 13) ^ std::rotr(A, 22)) + ((A & B) ^ (A & C) ^ (B & C));
        H = G, G = F, F = E, E = D + First, D = C, C = B, B = A, A = First + Second;
    }
    const State Round = { A, B, C, D, E, F, G, H };
    for (size_t I = 0; I < Hash.size(); I++) Hash[I] += Round[I];
}

}

Sha256Digest Sha256(const uint8_t* Data, size_t Size) {
    State Hash = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    size_t Whole = Size & ~(size_t)63, Rest = Size - Whole;
    for (size_t At = 0; At < Whole; At += 64) Add(Hash, Data + At);
    // The rest, a one bit, zeroes, and the length in bits.
    uint8_t Last[128] = {};
    if (Rest) memcpy(Last, Data + Whole, Rest);
    Last[Rest] = 0x80;
    size_t Length = Rest < 56 ? 64 : 128;
    uint64_t Bits = __builtin_bswap64((uint64_t)Size * 8);
    memcpy(Last + Length - 8, &Bits, 8);
    for (size_t At = 0; At < Length; At += 64) Add(Hash, Last + At);

    Sha256Digest Digest;
    for (size_t I = 0; I < Hash.size(); I++) {
        uint32_t Word = __builtin_bswap32(Hash[I]);
        memcpy(&Digest[4 * I], &Word, 4);
    }
    return Digest;
}

std::string ToHex(const Sha256Digest& Digest) {
    static const char kDigits[] = "0123456789abcdef";
    std::string Text;
    for (uint8_t Byte : Digest) {
        Text += kDigits[Byte >> 4];
        Text += kDigits[Byte & 15];
    }
    return Text;
}

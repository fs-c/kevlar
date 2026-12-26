// What the obfuscator obfuscates (obfuscate.py): small functions with loops, conditions, memory
// and calls. All take the same arguments: two numbers, a buffer of 64 bytes and a length below 32.
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned char u8;

u64 checksum(u64 a, u64 b, u8* p, u32 n) {
    u32 h = (u32)a;
    for (u32 i = 0; i < n; i++) {
        h ^= p[i];
        for (int k = 0; k < 4; k++) h = h & 1 ? h >> 1 ^ 0xEDB88320 : h >> 1;
    }
    return h + b;
}

u64 choose(u64 a, u64 b, u8* p, u32 n) {
    if (a == b) return 17;
    if ((a & 7) == 3) return b * 3;
    if (n == 5) return a ^ b;
    if ((long long)a < (long long)b) return n > 9 ? a - b : a + n;
    return p[1] > 100 ? b : 4;
}

u64 scan(u64 a, u64 b, u8* p, u32 n) {
    u32 found = 0;
    for (u32 i = 0; i < n; i++) {
        if (p[i] == (u8)b) return i;
        if (p[i] > 0xC0) found++;
    }
    return found + 100 + (a == 0);
}

u64 rewrite(u64 a, u64 b, u8* p, u32 n) {
    u64 changed = 0;
    for (u32 i = 0; i + 1 < n; i += 2) {
        u8 t = p[i];
        if (t < p[i + 1]) {
            p[i] = p[i + 1];
            p[i + 1] = t;
            changed |= 1ull << i;
        } else if (t & 1) {
            p[i] = (u8)(t + a);
        }
    }
    return changed ^ b;
}

u64 divide(u64 a, u64 b, u8* p, u32 n) {
    u32 x = (u32)a & 0xFFF, y = ((u32)b & 0xFF) + 1, q = 0;
    while (x >= y) {
        x -= y;
        q++;
        if (q > 40) break;
    }
    return (u64)q << 32 | x;
}

__attribute__((noinline)) u64 weigh(u64 a, u64 b, u8* p, u32 n) {
    if (a > 1000) return b + p[0];
    return a * 2 + n;
}

u64 caller(u64 a, u64 b, u8* p, u32 n) {
    u64 x = weigh(a & 0x7FF, b, p, n);
    if (x & 1) x += weigh(x, a, p + 8, 3);
    return x == 12 ? 0 : x ^ b;
}

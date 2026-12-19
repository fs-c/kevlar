#include "symparser.hpp"
#include <filesystem>

namespace symparser {
    namespace detail {
        std::filesystem::path get_cache_folder() {
            std::filesystem::path ret = KevlarGlobal::GetCacheDir();
            if (!std::filesystem::exists(ret)) std::filesystem::create_directories(ret);
            return ret;
        }
    }
    std::vector<sym_t> download_symbols(const std::filesystem::path&) { return {}; }
    std::optional<sym_t> find_symbol(const std::filesystem::path&, std::string_view) { return std::nullopt; }
    std::optional<sym_t> find_symbol(const std::filesystem::path&, std::ptrdiff_t) { return std::nullopt; }
}

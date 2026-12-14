// Research-only harness for authorized, isolated NVIDIA bug-bounty validation.
// Target: released nvFatbin 13.5.76 nvFatbinAddReloc parser boundary.

#include <nvFatbin.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <sys/mman.h>
#include <unistd.h>

namespace {

struct Mapping {
    void* base = MAP_FAILED;
    size_t length = 0;
    const unsigned char* data = nullptr;

    Mapping() = default;
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;

    Mapping(Mapping&& other) noexcept
        : base(other.base), length(other.length), data(other.data) {
        other.base = MAP_FAILED;
        other.length = 0;
        other.data = nullptr;
    }

    Mapping& operator=(Mapping&& other) noexcept {
        if (this != &other) {
            if (base != MAP_FAILED) {
                munmap(base, length);
            }
            base = other.base;
            length = other.length;
            data = other.data;
            other.base = MAP_FAILED;
            other.length = 0;
            other.data = nullptr;
        }
        return *this;
    }

    ~Mapping() {
        if (base != MAP_FAILED) {
            munmap(base, length);
        }
    }
};

std::vector<unsigned char> read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("open failed: " + path);
    }
    in.seekg(0, std::ios::end);
    const std::streamoff end = in.tellg();
    if (end < 0) {
        throw std::runtime_error("tellg failed: " + path);
    }
    in.seekg(0, std::ios::beg);
    std::vector<unsigned char> bytes(static_cast<size_t>(end));
    if (!bytes.empty()) {
        in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!in) {
            throw std::runtime_error("read failed: " + path);
        }
    }
    return bytes;
}

Mapping make_guarded(const std::vector<unsigned char>& bytes, bool right_aligned) {
    const long page_long = sysconf(_SC_PAGESIZE);
    if (page_long <= 0) {
        throw std::runtime_error("invalid page size");
    }
    const size_t page = static_cast<size_t>(page_long);
    const size_t payload = bytes.empty() ? 1 : bytes.size();
    const size_t data_pages = (payload + page - 1) / page;
    const size_t total_pages = data_pages + 2;
    const size_t total = total_pages * page;

    Mapping m;
    m.base = mmap(nullptr, total, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m.base == MAP_FAILED) {
        throw std::runtime_error(std::string("mmap failed: ") + std::strerror(errno));
    }
    m.length = total;

    auto* base = static_cast<unsigned char*>(m.base);
    if (mprotect(base, page, PROT_NONE) != 0 ||
        mprotect(base + (total_pages - 1) * page, page, PROT_NONE) != 0) {
        throw std::runtime_error(std::string("mprotect failed: ") + std::strerror(errno));
    }

    unsigned char* accessible = base + page;
    unsigned char* placed = right_aligned
        ? accessible + data_pages * page - payload
        : accessible;
    if (!bytes.empty()) {
        std::memcpy(placed, bytes.data(), bytes.size());
    } else {
        *placed = 0;
    }
    m.data = placed;
    return m;
}

std::string json_escape(const std::string& raw) {
    std::string out;
    for (const unsigned char c : raw) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    std::ostringstream os;
                    os << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                       << static_cast<unsigned int>(c);
                    out += os.str();
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string error_string(nvFatbinResult result) {
    const char* value = nvFatbinGetErrorString(result);
    return value == nullptr ? std::string() : std::string(value);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::cerr << "usage: " << argv[0]
                  << " <input> <heap|guard-left|guard-right> <output-fatbin-or-dash>\n";
        return 64;
    }

    try {
        const std::string input_path = argv[1];
        const std::string mode = argv[2];
        const std::string output_path = argv[3];
        const std::vector<unsigned char> bytes = read_file(input_path);

        std::vector<unsigned char> heap = bytes;
        std::unique_ptr<Mapping> guarded;
        const void* input = heap.empty() ? static_cast<const void*>("") : heap.data();

        if (mode == "guard-left" || mode == "guard-right") {
            guarded = std::make_unique<Mapping>(make_guarded(bytes, mode == "guard-right"));
            input = guarded->data;
        } else if (mode != "heap") {
            throw std::runtime_error("unknown mode: " + mode);
        }

        unsigned int api_major = 0;
        unsigned int api_minor = 0;
        const nvFatbinResult version_result = nvFatbinVersion(&api_major, &api_minor);

        const char* create_options[] = {"-cuda", "-64", "-compress=false"};
        nvFatbinHandle handle = nullptr;
        const nvFatbinResult create_result = nvFatbinCreate(
            &handle,
            create_options,
            sizeof(create_options) / sizeof(create_options[0]));

        nvFatbinResult add_result = NVFATBIN_ERROR_INTERNAL;
        nvFatbinResult size_result = NVFATBIN_ERROR_INTERNAL;
        nvFatbinResult get_result = NVFATBIN_ERROR_INTERNAL;
        size_t fatbin_size = 0;
        bool output_written = false;

        if (create_result == NVFATBIN_SUCCESS) {
            add_result = nvFatbinAddReloc(handle, input, bytes.size());
            if (add_result == NVFATBIN_SUCCESS) {
                size_result = nvFatbinSize(handle, &fatbin_size);
                if (size_result == NVFATBIN_SUCCESS && fatbin_size > 0 && fatbin_size < (1ULL << 32)) {
                    std::vector<unsigned char> fatbin(fatbin_size);
                    get_result = nvFatbinGet(handle, fatbin.data());
                    if (get_result == NVFATBIN_SUCCESS && output_path != "-") {
                        std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
                        if (!out) {
                            throw std::runtime_error("cannot create output: " + output_path);
                        }
                        out.write(reinterpret_cast<const char*>(fatbin.data()),
                                  static_cast<std::streamsize>(fatbin.size()));
                        if (!out) {
                            throw std::runtime_error("cannot write output: " + output_path);
                        }
                        output_written = true;
                    }
                }
            }
        }

        nvFatbinResult destroy_result = NVFATBIN_ERROR_INTERNAL;
        if (handle != nullptr) {
            destroy_result = nvFatbinDestroy(&handle);
        }

        std::cout
            << "{\"path\":\"" << json_escape(input_path)
            << "\",\"mode\":\"" << json_escape(mode)
            << "\",\"input_size\":" << bytes.size()
            << ",\"version_result\":" << static_cast<int>(version_result)
            << ",\"api_major\":" << api_major
            << ",\"api_minor\":" << api_minor
            << ",\"create_result\":" << static_cast<int>(create_result)
            << ",\"create_error\":\"" << json_escape(error_string(create_result))
            << "\",\"add_result\":" << static_cast<int>(add_result)
            << ",\"add_error\":\"" << json_escape(error_string(add_result))
            << "\",\"size_result\":" << static_cast<int>(size_result)
            << ",\"size_error\":\"" << json_escape(error_string(size_result))
            << "\",\"fatbin_size\":" << fatbin_size
            << ",\"get_result\":" << static_cast<int>(get_result)
            << ",\"get_error\":\"" << json_escape(error_string(get_result))
            << "\",\"output_path\":\"" << json_escape(output_path)
            << "\",\"output_written\":" << (output_written ? "true" : "false")
            << ",\"destroy_result\":" << static_cast<int>(destroy_result)
            << "}\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "HARNESS_ERROR: " << e.what() << "\n";
        return 65;
    }
}

// Research-only harness for authorized, isolated NVIDIA bug-bounty validation.
// Target: released nvFatbin 13.5.76 nvFatbinAddReloc caller-size boundary.

#include <nvFatbin.h>

#include <cerrno>
#include <cstdint>
#include <cstdlib>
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

struct FreeDeleter {
    void operator()(unsigned char* p) const noexcept { std::free(p); }
};

struct Mapping {
    void* base = MAP_FAILED;
    size_t length = 0;
    const unsigned char* data = nullptr;
    size_t accessible = 0;

    Mapping() = default;
    Mapping(const Mapping&) = delete;
    Mapping& operator=(const Mapping&) = delete;
    Mapping(Mapping&& other) noexcept
        : base(other.base), length(other.length), data(other.data), accessible(other.accessible) {
        other.base = MAP_FAILED;
        other.length = 0;
        other.data = nullptr;
        other.accessible = 0;
    }
    Mapping& operator=(Mapping&& other) noexcept {
        if (this != &other) {
            if (base != MAP_FAILED) munmap(base, length);
            base = other.base;
            length = other.length;
            data = other.data;
            accessible = other.accessible;
            other.base = MAP_FAILED;
            other.length = 0;
            other.data = nullptr;
            other.accessible = 0;
        }
        return *this;
    }
    ~Mapping() {
        if (base != MAP_FAILED) munmap(base, length);
    }
};

std::vector<unsigned char> read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("open failed: " + path);
    in.seekg(0, std::ios::end);
    const std::streamoff end = in.tellg();
    if (end < 0) throw std::runtime_error("tellg failed: " + path);
    in.seekg(0, std::ios::beg);
    std::vector<unsigned char> bytes(static_cast<size_t>(end));
    if (!bytes.empty()) {
        in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!in) throw std::runtime_error("read failed: " + path);
    }
    return bytes;
}

size_t page_size() {
    const long value = sysconf(_SC_PAGESIZE);
    if (value <= 0) throw std::runtime_error("invalid page size");
    return static_cast<size_t>(value);
}

Mapping allocate_guard_right(const std::vector<unsigned char>& bytes) {
    const size_t page = page_size();
    const size_t payload = bytes.empty() ? 1 : bytes.size();
    const size_t data_pages = (payload + page - 1) / page;
    const size_t total_pages = data_pages + 2;
    const size_t total = total_pages * page;

    Mapping m;
    m.base = mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m.base == MAP_FAILED) throw std::runtime_error(std::string("mmap: ") + std::strerror(errno));
    m.length = total;
    auto* base = static_cast<unsigned char*>(m.base);
    if (mprotect(base, page, PROT_NONE) != 0 ||
        mprotect(base + (total_pages - 1) * page, page, PROT_NONE) != 0) {
        throw std::runtime_error(std::string("mprotect: ") + std::strerror(errno));
    }
    unsigned char* accessible = base + page;
    unsigned char* placed = accessible + data_pages * page - payload;
    if (!bytes.empty()) std::memcpy(placed, bytes.data(), bytes.size());
    else *placed = 0;
    m.data = placed;
    m.accessible = payload;
    return m;
}

unsigned char pattern_byte(const std::string& mode, size_t index) {
    if (mode == "tail-zero") return 0x00;
    if (mode == "tail-aa") return 0xaa;
    if (mode == "tail-55") return 0x55;
    if (mode == "tail-seq") {
        uint64_t x = static_cast<uint64_t>(index) + 0x9e3779b97f4a7c15ULL;
        x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27; x *= 0x94d049bb133111ebULL;
        x ^= x >> 31;
        return static_cast<unsigned char>(x & 0xffU);
    }
    throw std::runtime_error("unknown tail mode: " + mode);
}

Mapping allocate_tail(const std::vector<unsigned char>& bytes, const std::string& mode, size_t tail_bytes) {
    const size_t page = page_size();
    if (tail_bytes == 0) throw std::runtime_error("tail mode requires nonzero tail bytes");
    if (bytes.size() > SIZE_MAX - tail_bytes) throw std::runtime_error("tail allocation overflow");
    const size_t requested = bytes.size() + tail_bytes;
    const size_t data_pages = (requested + page - 1) / page;
    const size_t total_pages = data_pages + 2;
    const size_t total = total_pages * page;

    Mapping m;
    m.base = mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m.base == MAP_FAILED) throw std::runtime_error(std::string("mmap: ") + std::strerror(errno));
    m.length = total;
    auto* base = static_cast<unsigned char*>(m.base);
    if (mprotect(base, page, PROT_NONE) != 0 ||
        mprotect(base + (total_pages - 1) * page, page, PROT_NONE) != 0) {
        throw std::runtime_error(std::string("mprotect: ") + std::strerror(errno));
    }
    unsigned char* placed = base + page;
    if (!bytes.empty()) std::memcpy(placed, bytes.data(), bytes.size());
    for (size_t i = 0; i < tail_bytes; ++i) placed[bytes.size() + i] = pattern_byte(mode, i);
    for (size_t i = requested; i < data_pages * page; ++i) placed[i] = 0xc3;
    m.data = placed;
    m.accessible = data_pages * page;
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
    if (argc != 5) {
        std::cerr << "usage: " << argv[0]
                  << " <input> <heap-exact|guard-right|tail-zero|tail-aa|tail-55|tail-seq>"
                  << " <tail-bytes> <output-fatbin-or-dash>\n";
        return 64;
    }

    try {
        const std::string input_path = argv[1];
        const std::string mode = argv[2];
        const size_t tail_bytes = static_cast<size_t>(std::stoull(argv[3], nullptr, 0));
        const std::string output_path = argv[4];
        const std::vector<unsigned char> bytes = read_file(input_path);
        if (bytes.empty()) throw std::runtime_error("input must be non-empty");

        std::unique_ptr<unsigned char, FreeDeleter> heap;
        std::unique_ptr<Mapping> mapping;
        const void* input = nullptr;
        size_t accessible_bytes = 0;

        if (mode == "heap-exact") {
            heap.reset(static_cast<unsigned char*>(std::malloc(bytes.size())));
            if (!heap) throw std::bad_alloc();
            std::memcpy(heap.get(), bytes.data(), bytes.size());
            input = heap.get();
            accessible_bytes = bytes.size();
        } else if (mode == "guard-right") {
            mapping = std::make_unique<Mapping>(allocate_guard_right(bytes));
            input = mapping->data;
            accessible_bytes = mapping->accessible;
        } else if (mode.rfind("tail-", 0) == 0) {
            mapping = std::make_unique<Mapping>(allocate_tail(bytes, mode, tail_bytes));
            input = mapping->data;
            accessible_bytes = mapping->accessible;
        } else {
            throw std::runtime_error("unknown mode: " + mode);
        }

        unsigned int api_major = 0;
        unsigned int api_minor = 0;
        const nvFatbinResult version_result = nvFatbinVersion(&api_major, &api_minor);
        const char* create_options[] = {"-cuda", "-64", "-compress=false"};
        nvFatbinHandle handle = nullptr;
        const nvFatbinResult create_result = nvFatbinCreate(
            &handle, create_options, sizeof(create_options) / sizeof(create_options[0]));

        nvFatbinResult add_result = NVFATBIN_ERROR_INTERNAL;
        nvFatbinResult size_result = NVFATBIN_ERROR_INTERNAL;
        nvFatbinResult get_result = NVFATBIN_ERROR_INTERNAL;
        size_t fatbin_size = 0;
        bool output_written = false;

        std::cerr << "PRE_ADDRELOC input_size=" << bytes.size()
                  << " accessible_bytes=" << accessible_bytes
                  << " mode=" << mode << "\n";
        std::cerr.flush();

        if (create_result == NVFATBIN_SUCCESS) {
            add_result = nvFatbinAddReloc(handle, input, bytes.size());
            std::cerr << "POST_ADDRELOC result=" << static_cast<int>(add_result) << "\n";
            std::cerr.flush();
            if (add_result == NVFATBIN_SUCCESS) {
                size_result = nvFatbinSize(handle, &fatbin_size);
                if (size_result == NVFATBIN_SUCCESS && fatbin_size > 0 && fatbin_size < (1ULL << 32)) {
                    std::vector<unsigned char> fatbin(fatbin_size);
                    get_result = nvFatbinGet(handle, fatbin.data());
                    if (get_result == NVFATBIN_SUCCESS && output_path != "-") {
                        std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
                        if (!out) throw std::runtime_error("cannot create output: " + output_path);
                        out.write(reinterpret_cast<const char*>(fatbin.data()),
                                  static_cast<std::streamsize>(fatbin.size()));
                        if (!out) throw std::runtime_error("cannot write output: " + output_path);
                        output_written = true;
                    }
                }
            }
        }

        nvFatbinResult destroy_result = NVFATBIN_ERROR_INTERNAL;
        if (handle != nullptr) destroy_result = nvFatbinDestroy(&handle);

        std::cout
            << "{\"path\":\"" << json_escape(input_path)
            << "\",\"mode\":\"" << json_escape(mode)
            << "\",\"input_size\":" << bytes.size()
            << ",\"accessible_bytes\":" << accessible_bytes
            << ",\"tail_bytes_requested\":" << tail_bytes
            << ",\"version_result\":" << static_cast<int>(version_result)
            << ",\"api_major\":" << api_major
            << ",\"api_minor\":" << api_minor
            << ",\"create_result\":" << static_cast<int>(create_result)
            << ",\"create_error\":\"" << json_escape(error_string(create_result))
            << "\",\"add_result\":" << static_cast<int>(add_result)
            << ",\"add_error\":\"" << json_escape(error_string(add_result))
            << "\",\"size_result\":" << static_cast<int>(size_result)
            << ",\"fatbin_size\":" << fatbin_size
            << ",\"get_result\":" << static_cast<int>(get_result)
            << ",\"output_written\":" << (output_written ? "true" : "false")
            << ",\"destroy_result\":" << static_cast<int>(destroy_result)
            << "}\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "HARNESS_ERROR: " << e.what() << "\n";
        return 65;
    }
}

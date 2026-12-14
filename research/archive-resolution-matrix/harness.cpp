#include <nvJitLink.h>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

static std::vector<char> read_all(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) throw std::runtime_error("open failed: " + path);
  f.seekg(0, std::ios::end);
  auto n = f.tellg();
  f.seekg(0, std::ios::beg);
  if (n < 0) throw std::runtime_error("size failed: " + path);
  std::vector<char> b(static_cast<size_t>(n));
  if (n > 0 && !f.read(b.data(), n)) throw std::runtime_error("read failed: " + path);
  return b;
}

static void write_all(const std::string& path, const std::vector<char>& b) {
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) throw std::runtime_error("output open failed: " + path);
  if (!b.empty()) f.write(b.data(), static_cast<std::streamsize>(b.size()));
  if (!f) throw std::runtime_error("output write failed: " + path);
}

static void logs(nvJitLinkHandle h) {
  size_t n = 0;
  if (nvJitLinkGetErrorLogSize(h, &n) == NVJITLINK_SUCCESS && n) {
    std::vector<char> b(n + 1, 0);
    if (nvJitLinkGetErrorLog(h, b.data()) == NVJITLINK_SUCCESS) std::cerr << "ERROR_LOG_BEGIN\n" << b.data() << "\nERROR_LOG_END\n";
  }
  n = 0;
  if (nvJitLinkGetInfoLogSize(h, &n) == NVJITLINK_SUCCESS && n) {
    std::vector<char> b(n + 1, 0);
    if (nvJitLinkGetInfoLog(h, b.data()) == NVJITLINK_SUCCESS) std::cerr << "INFO_LOG_BEGIN\n" << b.data() << "\nINFO_LOG_END\n";
  }
}

int main(int argc, char** argv) {
  if (argc != 5) {
    std::cerr << "usage: harness <adddata|addfile> <library> <caller-object> <output>\n";
    return 64;
  }
  const std::string mode = argv[1], library = argv[2], caller = argv[3], output = argv[4];
  if (mode != "adddata" && mode != "addfile") return 64;
  unsigned major = 0, minor = 0;
  nvJitLinkResult r = nvJitLinkVersion(&major, &minor);
  std::cerr << "version_rc=" << static_cast<int>(r) << " version=" << major << "." << minor << "\n";
  const char* options[] = {"-arch=sm_80", "-verbose"};
  nvJitLinkHandle h = nullptr;
  r = nvJitLinkCreate(&h, 2, options);
  std::cerr << "create_rc=" << static_cast<int>(r) << "\n";
  if (r != NVJITLINK_SUCCESS || !h) return 10;
  r = nvJitLinkAddFile(h, NVJITLINK_INPUT_OBJECT, caller.c_str());
  std::cerr << "caller_rc=" << static_cast<int>(r) << "\n";
  if (r != NVJITLINK_SUCCESS) { logs(h); nvJitLinkDestroy(&h); return 11; }
  std::vector<char> bytes;
  if (mode == "adddata") {
    bytes = read_all(library);
    r = nvJitLinkAddData(h, NVJITLINK_INPUT_LIBRARY, bytes.data(), bytes.size(), library.c_str());
  } else {
    r = nvJitLinkAddFile(h, NVJITLINK_INPUT_LIBRARY, library.c_str());
  }
  std::cerr << "library_rc=" << static_cast<int>(r) << " library_size=" << bytes.size() << "\n";
  if (r != NVJITLINK_SUCCESS) { logs(h); nvJitLinkDestroy(&h); return 12; }
  r = nvJitLinkComplete(h);
  std::cerr << "complete_rc=" << static_cast<int>(r) << "\n";
  logs(h);
  if (r != NVJITLINK_SUCCESS) { nvJitLinkDestroy(&h); return 13; }
  size_t n = 0;
  r = nvJitLinkGetLinkedCubinSize(h, &n);
  std::cerr << "size_rc=" << static_cast<int>(r) << " cubin_size=" << n << "\n";
  if (r != NVJITLINK_SUCCESS || !n || n > (512u << 20)) { nvJitLinkDestroy(&h); return 14; }
  std::vector<char> out(n);
  r = nvJitLinkGetLinkedCubin(h, out.data());
  std::cerr << "get_rc=" << static_cast<int>(r) << "\n";
  if (r != NVJITLINK_SUCCESS) { nvJitLinkDestroy(&h); return 15; }
  write_all(output, out);
  r = nvJitLinkDestroy(&h);
  return r == NVJITLINK_SUCCESS ? 0 : 16;
}

#include <cuobjclient.h>
#include <cuobjserver.h>
#include <infiniband/verbs.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

static ssize_t unused_get(const void*, char*, size_t, loff_t, const cufileRDMAInfo_t*) {
    return -ENOSYS;
}

static ssize_t unused_put(const void*, const char*, size_t, loff_t, const cufileRDMAInfo_t*) {
    return -ENOSYS;
}

static bool all_bytes(const unsigned char* p, size_t n, unsigned char value) {
    return std::all_of(p, p + n, [value](unsigned char c) { return c == value; });
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s SERVER_IP PORT\n", argv[0]);
        return 2;
    }

    const char* ip = argv[1];
    const auto port = static_cast<unsigned short>(std::strtoul(argv[2], nullptr, 10));
    std::printf("SERVER_VERSION=%s CLIENT_VERSION=%s IP=%s PORT=%u\n",
                cuObjServer::getVersionString(), cuObjClient::getVersionString(), ip, port);

    cuObjServer::setupTelemetry(false, &std::cerr);
    cuObjClient::setupTelemetry(false, &std::cerr);
    int final_rc = 0;

    {
        cuObjRDMATunable params;
        params.setNumDcis(4);
        params.setCqDepth(64);
        params.setMaxSge(10);
        params.setDelayMode(CUOBJ_DELAY_NONE);

        cuObjServer server(ip, port, CUOBJ_PROTO_RDMA_DC_V1, params);
        CUObjOps_t ops{};
        ops.get = unused_get;
        ops.put = unused_put;
        cuObjClient client(ops, CUOBJ_PROTO_RDMA_DC_V1);

        const bool server_connected = server.isConnected();
        const bool client_connected = client.isConnected();
        std::printf("SERVER_CONNECTED=%d CLIENT_CONNECTED=%d\n",
                    server_connected ? 1 : 0, client_connected ? 1 : 0);
        if (!server_connected || !client_connected) {
            std::printf("CLASSIFICATION=TEST_BLOCKED_CONNECTION\n");
            final_rc = 20;
        } else {
            const uint16_t channel = server.allocateChannelId();
            std::printf("CHANNEL=%u\n", static_cast<unsigned>(channel));
            if (channel == UINT16_MAX) {
                std::printf("CLASSIFICATION=TEST_BLOCKED_CHANNEL\n");
                final_rc = 21;
            } else {
                void* client_void = nullptr;
                void* server_void = nullptr;
                if (posix_memalign(&client_void, 4096, 4096) != 0 ||
                    posix_memalign(&server_void, 4096, 8192) != 0) {
                    std::printf("CLASSIFICATION=HARNESS_ALLOCATION_FAILURE\n");
                    final_rc = 22;
                } else {
                    auto* client_buf = static_cast<unsigned char*>(client_void);
                    auto* server_mem = static_cast<unsigned char*>(server_void);
                    std::memset(client_buf, 0, 4096);
                    std::memset(server_mem, 'A', 4096);
                    std::memset(server_mem + 4096, 'S', 4096);

                    const cuObjErr_t reg_result = client.cuMemObjGetDescriptor(client_buf, 4096);
                    std::printf("CLIENT_REGISTER=%d\n", static_cast<int>(reg_result));
                    if (reg_result != CU_OBJ_SUCCESS) {
                        std::printf("CLASSIFICATION=TEST_BLOCKED_CLIENT_REGISTRATION\n");
                        final_rc = 23;
                    } else {
                        rdma_buffer* base = server.registerBuffer(server_mem, 4096);
                        std::printf("SERVER_REGISTER=%d\n", base ? 1 : 0);
                        if (!base) {
                            std::printf("CLASSIFICATION=TEST_BLOCKED_SERVER_REGISTRATION\n");
                            final_rc = 24;
                        } else {
                            rdma_buffer* valid = server.getRDMABufferFromSgList(base, {{0, 64}});
                            rdma_buffer* oob = server.getRDMABufferFromSgList(base, {{4096, 64}});
                            rdma_buffer* aggregate_bad =
                                server.getRDMABufferFromSgList(base, {{0, 4097}});
                            std::printf("VIEW_VALID=%d VIEW_OOB=%d VIEW_AGGREGATE_BAD=%d\n",
                                        valid ? 1 : 0, oob ? 1 : 0,
                                        aggregate_bad ? 1 : 0);

                            if (!valid || !oob || aggregate_bad) {
                                std::printf("CLASSIFICATION=HARNESS_VIEW_GATE_FAILURE\n");
                                final_rc = 25;
                            } else {
                                char* get_token = nullptr;
                                const cuObjErr_t get_token_rc = client.cuMemObjGetRDMAToken(
                                    client_buf, 64, 0, CUOBJ_GET, &get_token);
                                std::printf("GET_TOKEN_RESULT=%d GET_TOKEN_PRESENT=%d\n",
                                            static_cast<int>(get_token_rc), get_token ? 1 : 0);
                                if (get_token_rc != CU_OBJ_SUCCESS || !get_token) {
                                    std::printf("CLASSIFICATION=TEST_BLOCKED_GET_TOKEN\n");
                                    final_rc = 26;
                                } else {
                                    ibv_wc_status valid_status = IBV_WC_GENERAL_ERR;
                                    const ssize_t valid_rc = server.handleGetObject(
                                        "valid-get", valid,
                                        reinterpret_cast<uint64_t>(client_buf), 64,
                                        std::string(get_token), channel, 0,
                                        &valid_status, nullptr);
                                    const bool valid_data = all_bytes(client_buf, 64, 'A');
                                    std::printf(
                                        "VALID_GET_RC=%zd VALID_GET_STATUS=%d VALID_GET_DATA=%d\n",
                                        valid_rc, static_cast<int>(valid_status),
                                        valid_data ? 1 : 0);

                                    std::memset(client_buf, 0, 64);
                                    ibv_wc_status oob_get_status = IBV_WC_GENERAL_ERR;
                                    const ssize_t oob_get_rc = server.handleGetObject(
                                        "oob-get", oob,
                                        reinterpret_cast<uint64_t>(client_buf), 64,
                                        std::string(get_token), channel, 0,
                                        &oob_get_status, nullptr);
                                    const bool leaked_secret = all_bytes(client_buf, 64, 'S');
                                    const bool client_unchanged = all_bytes(client_buf, 64, 0);
                                    std::printf(
                                        "OOB_GET_RC=%zd OOB_GET_STATUS=%d "
                                        "OOB_GET_LEAKED_SECRET=%d OOB_GET_CLIENT_UNCHANGED=%d\n",
                                        oob_get_rc, static_cast<int>(oob_get_status),
                                        leaked_secret ? 1 : 0,
                                        client_unchanged ? 1 : 0);
                                    client.cuMemObjPutRDMAToken(get_token);

                                    std::memset(client_buf, 'B', 64);
                                    std::memset(server_mem + 4096, 'S', 64);
                                    char* put_token = nullptr;
                                    const cuObjErr_t put_token_rc = client.cuMemObjGetRDMAToken(
                                        client_buf, 64, 0, CUOBJ_PUT, &put_token);
                                    std::printf("PUT_TOKEN_RESULT=%d PUT_TOKEN_PRESENT=%d\n",
                                                static_cast<int>(put_token_rc),
                                                put_token ? 1 : 0);
                                    if (put_token_rc == CU_OBJ_SUCCESS && put_token) {
                                        ibv_wc_status oob_put_status = IBV_WC_GENERAL_ERR;
                                        const ssize_t oob_put_rc = server.handlePutObject(
                                            "oob-put", oob,
                                            reinterpret_cast<uint64_t>(client_buf), 64,
                                            std::string(put_token), channel, 0,
                                            &oob_put_status, nullptr);
                                        const bool corrupted_secret =
                                            all_bytes(server_mem + 4096, 64, 'B');
                                        const bool secret_unchanged =
                                            all_bytes(server_mem + 4096, 64, 'S');
                                        std::printf(
                                            "OOB_PUT_RC=%zd OOB_PUT_STATUS=%d "
                                            "OOB_PUT_CORRUPTED_SECRET=%d "
                                            "OOB_PUT_SECRET_UNCHANGED=%d\n",
                                            oob_put_rc, static_cast<int>(oob_put_status),
                                            corrupted_secret ? 1 : 0,
                                            secret_unchanged ? 1 : 0);
                                        client.cuMemObjPutRDMAToken(put_token);
                                    } else {
                                        std::printf("CLASSIFICATION=TEST_BLOCKED_PUT_TOKEN\n");
                                        final_rc = std::max(final_rc, 27);
                                    }

                                    if (valid_rc == 64 &&
                                        valid_status == IBV_WC_SUCCESS && valid_data) {
                                        if (leaked_secret) {
                                            std::printf(
                                                "CLASSIFICATION=POSITIVE_OOB_RDMA_DISCLOSURE\n");
                                        } else {
                                            std::printf(
                                                "CLASSIFICATION=VALID_PATH_WORKS_"
                                                "OOB_GET_BLOCKED_OR_NO_EFFECT\n");
                                        }
                                    } else {
                                        std::printf(
                                            "CLASSIFICATION=TEST_BLOCKED_VALID_TRANSFER\n");
                                        final_rc = std::max(final_rc, 28);
                                    }
                                }
                            }

                            if (aggregate_bad) {
                                server.putRDMABufferFromSgList(aggregate_bad);
                            }
                            if (oob) server.putRDMABufferFromSgList(oob);
                            if (valid) server.putRDMABufferFromSgList(valid);
                            server.deRegisterBuffer(base);
                        }
                        client.cuMemObjPutDescriptor(client_buf);
                    }
                    std::free(server_mem);
                    std::free(client_buf);
                }
                server.freeChannelId(channel);
            }
        }
    }

    cuObjClient::shutdownTelemetry();
    cuObjServer::shutdownTelemetry();
    return final_rc;
}

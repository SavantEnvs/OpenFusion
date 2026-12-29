// One-off helper (not built by build.sh): regenerates the starter seeds from the packet table.
// Each seed is [u16 len][u32 type + zero struct sized per Packets::packets] for one packet type.
#include "core/CNProtocol.hpp"
#include <fstream>
#include <string>
#include <sys/stat.h>

static void emit(std::ofstream &f, uint32_t type, size_t size, const void *body) {
    uint16_t len = 4 + size;
    f.write((char*)&len, 2);
    f.write((char*)&type, 4);
    if (size) {
        std::string z(size, 0);
        f.write(body ? (const char*)body : z.data(), size);
    }
}

int main(int argc, char **argv) {
    std::string dirShard = argv[1], dirLogin = argv[2];
    mkdir(dirShard.c_str(), 0755);
    mkdir(dirLogin.c_str(), 0755);
    // a valid login: sP_CL2LS_REQ_LOGIN with "fuzzuser1" / "fuzzpass1", iLoginType 1
    std::string login(Packets::packets[P_CL2LS_REQ_LOGIN].size, 0); // pack(4) pads the struct
    const char *id = "fuzzuser1", *pw = "fuzzpass1";
    for (int i = 0; id[i]; i++) login[2 * i] = id[i];
    for (int i = 0; pw[i]; i++) login[66 + 2 * i] = pw[i];
    int32_t ltype = 1;
    memcpy(&login[66 + 66 + 12], &ltype, 4);
    for (auto &kv : Packets::packets) {
        uint32_t t = kv.first;
        const PacketDesc &d = kv.second;
        char name[64];
        snprintf(name, sizeof(name), "%08x", t);
        if ((t & CL2FE) == CL2FE && isInboundPacketID(t)) {
            std::ofstream f(dirShard + "/" + name, std::ios::binary);
            emit(f, t, d.size, nullptr);
        } else if ((t & CL2LS) == CL2LS && isInboundPacketID(t)) {
            std::ofstream f(dirLogin + "/" + name, std::ios::binary);
            if (t != P_CL2LS_REQ_LOGIN)
                emit(f, P_CL2LS_REQ_LOGIN, login.size(), login.data());
            emit(f, t, d.size, t == P_CL2LS_REQ_LOGIN ? login.data() : nullptr);
        }
    }
    return 0;
}

// Shared in-process environment for the OpenFusion harnesses and the functional oracle.
// Brings up the real server state (table data, packet managers, in-memory sqlite) the way
// src/main.cpp does, and drives the real CNSocket::step() through a socketpair.
#pragma once

// The packet handler entry points (CNShardServer::handlePacket, CNLoginServer::handlePacket)
// are private static members. Constructing the servers would bind TCP ports, so the harness
// takes the handler pointers directly instead of going through a listening socket.
#include <iostream>
#include <sstream>
#include <fstream>
#include <map>
#include <list>
#include <queue>
#include <set>
#include <unordered_map>
#include <string>
#include <vector>
#include <algorithm>
#include <mutex>
#include <thread>
#include <regex>
#include <codecvt>
#include <locale>
#include <functional>
#include <memory>
#include <chrono>
#define private public
#include "servers/CNLoginServer.hpp"
#include "servers/CNShardServer.hpp"
#undef private

#include "PlayerManager.hpp"
#include "PlayerMovement.hpp"
#include "BuiltinCommands.hpp"
#include "Buddies.hpp"
#include "CustomCommands.hpp"
#include "Combat.hpp"
#include "Items.hpp"
#include "Missions.hpp"
#include "Nanos.hpp"
#include "NPCManager.hpp"
#include "Transport.hpp"
#include "db/Database.hpp"
#include "TableData.hpp"
#include "Groups.hpp"
#include "Racing.hpp"
#include "Trading.hpp"
#include "Email.hpp"
#include "Vendors.hpp"
#include "Chat.hpp"
#include "Eggs.hpp"
#include "Rand.hpp"
#include "core/CNShared.hpp"
#include "settings.hpp"

#include <sqlite3.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <string>
#include <vector>

#ifndef TDATA_DIR
#define TDATA_DIR "/opt/toolchains/deps/tabledata-fed031b/src"
#endif

extern sqlite3 *db; // src/db/init.cpp

namespace ofenv {

static unsigned char *g_snapshot = nullptr;
static sqlite3_int64 g_snapshot_size = 0;
static int32_t g_playerId = 0;
static int32_t g_accountId = 0;
static const int64_t SERIAL = 0x1122334455667788LL;
static const uint64_t FEKEY = 0x0123456789abcdefULL;

// Start-up shared by every harness: chdir next to the binary (sql/ is read relative to cwd),
// configure the server for in-memory operation, load the tables and register the handlers.
inline void init_world(bool withPlayer) {
    char exe[PATH_MAX] = {0};
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (n > 0) {
        // sql/tables.sql is read relative to cwd: start at the binary's directory (the oracle lives
        // in build/, the fuzzers in /mayhem) and walk up to the repo root that holds sql/.
        exe[n] = 0;
        std::string dir = dirname(exe);
        for (int i = 0; i < 4; i++) {
            if (access((dir + "/sql/tables.sql").c_str(), R_OK) == 0) {
                if (chdir(dir.c_str()) != 0) { /* then sql/ is looked up in cwd */ }
                break;
            }
            dir += "/..";
        }
    }
    signal(SIGPIPE, SIG_IGN);

    settings::VERBOSITY = 0;
    settings::DBPATH = ":memory:";
    settings::TDATADIR = TDATA_DIR;
    settings::SANDBOX = false;

    // the server logs heavily to cout/cerr; silence it (ASan reports use fd 2 directly)
    if (!getenv("OF_VERBOSE")) {
        std::cout.rdbuf(nullptr);
        std::cerr.rdbuf(nullptr);
    }

    Database::init();
    Rand::init(1);
    TableData::init();

    PlayerManager::init();
    PlayerMovement::init();
    BuiltinCommands::init();
    Buddies::init();
    CustomCommands::init();
    Combat::init();
    Chat::init();
    Items::init();
    Eggs::init();
    Missions::init();
    Nanos::init();
    NPCManager::init();
    Vendors::init();
    Transport::init();
    Email::init();
    Groups::init();
    Racing::init();
    Trading::init();

    Database::open();

    if (withPlayer) {
        g_accountId = Database::addAccount("fuzzuser", "fuzzpass");
        g_playerId = Database::createCharacter(1, g_accountId, "Fuzz", "Tester", 1);
        sP_CL2LS_REQ_CHAR_CREATE cc;
        memset(&cc, 0, sizeof(cc));
        cc.PCStyle.iPC_UID = g_playerId;
        cc.PCStyle.iGender = 1;
        cc.PCStyle.iFaceStyle = 1;
        cc.PCStyle.iHairStyle = 1;
        cc.PCStyle.iHairColor = 1;
        cc.PCStyle.iSkinColor = 1;
        cc.PCStyle.iEyeColor = 1;
        cc.PCStyle.iHeight = 0;
        cc.PCStyle.iBody = 0;
        cc.sOn_Item.iEquipUBID = 11;
        cc.sOn_Item.iEquipLBID = 11;
        cc.sOn_Item.iEquipFootID = 11;
        Database::finishCharacter(&cc, g_accountId);
        Database::finishTutorial(g_playerId, g_accountId);
        Database::updateSelected(g_accountId, 1);
    }
}

// Freeze the database so every iteration starts from the same rows.
inline void snapshot_db() {
    g_snapshot = sqlite3_serialize(db, "main", &g_snapshot_size, 0);
}

inline void restore_db() {
    if (!g_snapshot)
        return;
    unsigned char *copy = (unsigned char*)sqlite3_malloc64(g_snapshot_size);
    memcpy(copy, g_snapshot, g_snapshot_size);
    sqlite3_deserialize(db, "main", copy, g_snapshot_size, g_snapshot_size,
                        SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE);
    sqlite3_exec(db, "PRAGMA foreign_keys=ON;", NULL, NULL, NULL);
}

struct Conn {
    CNSocket *sock = nullptr;
    int peer = -1;

    Conn(PacketHandler h) {
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
            abort();
        int big = 1 << 20;
        for (int i = 0; i < 2; i++) {
            setsockopt(sv[i], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
            setsockopt(sv[i], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
        }
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        setSockNonblocking(sv[0], sv[0]);
        sock = new CNSocket(sv[0], addr, h);
        sock->setActiveKey(SOCKETKEY_E);
        peer = sv[1];
    }

    // Frame (length + encrypted body) the plaintext packet [type][struct][trailers] like the client does.
    void send_plain(const uint8_t *plain, size_t len) {
        std::vector<uint8_t> frame(4 + len);
        int32_t l = (int32_t)len;
        memcpy(frame.data(), &l, 4);
        if (len)
            memcpy(frame.data() + 4, plain, len);
        uint64_t key = sock->getEKey();
        CNSocketEncryption::encryptData(frame.data() + 4, (uint8_t*)&key, (int)len);
        size_t off = 0;
        while (off < frame.size()) {
            ssize_t w = send(peer, frame.data() + off, frame.size() - off, MSG_NOSIGNAL);
            if (w <= 0)
                return;
            off += (size_t)w;
        }
    }

    // Let the server consume everything that was written.
    void pump() {
        for (int i = 0; i < 16 && sock->isAlive(); i++) {
            struct pollfd p = { sock->sock, POLLIN, 0 };
            if (poll(&p, 1, 0) <= 0)
                break;
            sock->step();
        }
    }

    // Everything the server sent back, decrypted: a list of (type, body) with the server key.
    std::vector<std::vector<uint8_t>> drain(uint64_t key) {
        std::vector<uint8_t> raw;
        uint8_t tmp[65536];
        for (;;) {
            ssize_t r = recv(peer, tmp, sizeof(tmp), MSG_DONTWAIT);
            if (r <= 0)
                break;
            raw.insert(raw.end(), tmp, tmp + r);
        }
        std::vector<std::vector<uint8_t>> out;
        size_t off = 0;
        while (off + 4 <= raw.size()) {
            int32_t l;
            memcpy(&l, raw.data() + off, 4);
            off += 4;
            if (l < 4 || off + (size_t)l > raw.size())
                break;
            std::vector<uint8_t> body(raw.begin() + off, raw.begin() + off + l);
            CNSocketEncryption::decryptData(body.data(), (uint8_t*)&key, l);
            out.push_back(body);
            off += l;
        }
        return out;
    }

    ~Conn() {
        if (sock) {
            sock->kill();
            delete sock;
        }
        if (peer >= 0)
            close(peer);
    }
};

// Log the fake client in through the real REQ_PC_ENTER path.
inline bool enter_shard(Conn &c) {
    LoginMetadata *lm = CNShared::getLoginMetadata(SERIAL);
    if (lm == nullptr) {
        lm = new LoginMetadata();
        CNShared::storeLoginMetadata(SERIAL, lm);
    }
    lm->FEKey = FEKEY;
    lm->playerId = g_playerId;
    lm->timestamp = getTime();

    sP_CL2FE_REQ_PC_ENTER enter;
    memset(&enter, 0, sizeof(enter));
    enter.iEnterSerialKey = SERIAL;
    uint8_t buf[4 + sizeof(enter)];
    uint32_t type = P_CL2FE_REQ_PC_ENTER;
    memcpy(buf, &type, 4);
    memcpy(buf + 4, &enter, sizeof(enter));
    c.send_plain(buf, sizeof(buf));
    c.pump();
    return PlayerManager::players.find(c.sock) != PlayerManager::players.end();
}

inline void leave_shard(Conn &c) {
    if (PlayerManager::players.find(c.sock) != PlayerManager::players.end())
        CNShardServer::_killConnection(c.sock);
}

// Split fuzz input into packets: repeated [u16 little-endian length][plaintext packet bytes].
template <class F>
inline void for_each_packet(const uint8_t *data, size_t size, F f) {
    size_t off = 0;
    int count = 0;
    while (off + 2 <= size && count < 64) {
        size_t len = data[off] | (data[off + 1] << 8);
        off += 2;
        if (len > size - off)
            len = size - off;
        f(data + off, len);
        off += len;
        count++;
    }
}

} // namespace ofenv

// Login server packet stream: the fuzz input is framed as client packets, encrypted with the
// default key and fed to the real CNSocket::step() -> parsePacket() -> CNLoginServer handlers
// (login incl. auth cookie, name check, character create/delete/select, shard select ...)
// backed by an in-memory sqlite database.
//
// Input: repeated [u16 LE length][plaintext packet = u32 type + struct + trailers].
#include "of_env.hpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    ofenv::init_world(false);
    ofenv::snapshot_db();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ofenv::restore_db();
    Rand::init(1);

    ofenv::Conn c(&CNLoginServer::handlePacket);
    ofenv::for_each_packet(data, size, [&](const uint8_t *p, size_t n) {
        c.send_plain(p, n);
        c.pump();
        c.drain(c.sock->getEKey());
    });

    // what CNLoginServer::killConnection does for a dropped client
    CNLoginServer::loginSessions.erase(c.sock);
    return 0;
}

// Shard server packet stream: frames the fuzz input as client packets, encrypts them with the
// session key and feeds them to the real CNSocket::step() -> parsePacket() -> shard handlers,
// for a player that has logged in through REQ_PC_ENTER.
//
// Input: repeated [u16 LE length][plaintext packet = u32 type + struct + trailers].
#include "of_env.hpp"

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    ofenv::init_world(true);
    ofenv::snapshot_db();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // per-input state: database rows are restored; the player is created and removed below.
    // Kept across inputs on purpose: the static world (tables, NPC/mob entities, ID counters).
    ofenv::restore_db();
    Rand::init(1);

    ofenv::Conn c(&CNShardServer::handlePacket);
    if (!ofenv::enter_shard(c))
        return 0;
    c.drain(c.sock->getFEKey());

    ofenv::for_each_packet(data, size, [&](const uint8_t *p, size_t n) {
        c.send_plain(p, n);
        c.pump();
        c.drain(c.sock->getFEKey());
    });

    ofenv::leave_shard(c);
    return 0;
}

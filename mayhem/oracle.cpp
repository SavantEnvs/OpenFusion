// Functional oracle for mayhem/test.sh: drives the real server code (CNSocket::step -> packet
// handlers) through a socketpair and checks the replies for known answers. Built with the
// project's NORMAL flags (no sanitizers) by build.sh; prints PASS/FAIL lines that test.sh counts.
#include "of_env.hpp"
#include <stdio.h>

static int fails = 0, passes = 0;
static void check(bool ok, const char *name) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    ok ? passes++ : fails++;
}

static std::vector<uint8_t> pkt(uint32_t type, const void *body, size_t n) {
    std::vector<uint8_t> v(4 + n);
    memcpy(v.data(), &type, 4);
    if (n)
        memcpy(v.data() + 4, body, n);
    return v;
}

static const std::vector<uint8_t>* find(const std::vector<std::vector<uint8_t>> &all, uint32_t type) {
    for (auto &b : all) {
        uint32_t t;
        memcpy(&t, b.data(), 4);
        if (t == type)
            return &b;
    }
    return nullptr;
}

static void u16(char16_t *dst, const char *s) {
    for (; *s; s++)
        *dst++ = (char16_t)*s;
}

int main() {
    ofenv::init_world(true);
    ofenv::snapshot_db();

    // encryption known answer: encrypt/decrypt round trip with the default key restores the data
    {
        uint8_t buf[40], orig[40];
        for (int i = 0; i < 40; i++)
            buf[i] = orig[i] = (uint8_t)(i * 7 + 3);
        uint64_t key;
        memcpy(&key, CNSocketEncryption::defaultKey, 8);
        CNSocketEncryption::encryptData(buf, (uint8_t*)&key, 40);
        check(memcmp(buf, orig, 40) != 0, "encrypt changes the data");
        CNSocketEncryption::decryptData(buf, (uint8_t*)&key, 40);
        check(memcmp(buf, orig, 40) == 0, "decrypt(encrypt(x)) == x");
    }

    // variadic packet size arithmetic
    check(validInVarPacket(16, 2, 8, 32), "validInVarPacket accepts exact size");
    check(!validInVarPacket(16, 2, 8, 33), "validInVarPacket rejects wrong size");
    check(!validInVarPacket(16, 0x7fffffff, 1000, 16), "validInVarPacket rejects overflowing count");

    // shard: log in through REQ_PC_ENTER, then a request with a known reply
    {
        ofenv::restore_db();
        ofenv::Conn c(&CNShardServer::handlePacket);
        check(ofenv::enter_shard(c), "REQ_PC_ENTER creates the player");
        auto replies = c.drain(c.sock->getFEKey());
        auto enter = find(replies, P_FE2CL_REP_PC_ENTER_SUCC);
        check(enter != nullptr, "PC_ENTER_SUCC is sent");
        if (enter) {
            auto *succ = (sP_FE2CL_REP_PC_ENTER_SUCC*)(enter->data() + 4);
            check(succ->iID == ofenv::g_playerId && succ->iID > 0, "PC_ENTER_SUCC carries the player id");
        }

        sP_CL2FE_REQ_PC_CHANGE_MENTOR m;
        m.iMentor = 3;
        auto p = pkt(P_CL2FE_REQ_PC_CHANGE_MENTOR, &m, sizeof(m));
        c.send_plain(p.data(), p.size());
        c.pump();
        replies = c.drain(c.sock->getFEKey());
        auto r = find(replies, P_FE2CL_REP_PC_CHANGE_MENTOR_SUCC);
        check(r != nullptr, "CHANGE_MENTOR is answered");
        if (r) {
            auto *s = (sP_FE2CL_REP_PC_CHANGE_MENTOR_SUCC*)(r->data() + 4);
            check(s->iMentor == 3 && s->iMentorCnt == 1, "CHANGE_MENTOR echoes mentor 3, count 1");
        }
        check(PlayerManager::getPlayer(c.sock)->mentor == 3, "CHANGE_MENTOR updates the player");

        // wrong-size packet is rejected by parsePacket: no reply, state unchanged
        uint8_t bad[4 + 5];
        uint32_t t = P_CL2FE_REQ_PC_CHANGE_MENTOR;
        memcpy(bad, &t, 4);
        memset(bad + 4, 0, 5);
        c.send_plain(bad, sizeof(bad));
        c.pump();
        replies = c.drain(c.sock->getFEKey());
        check(find(replies, P_FE2CL_REP_PC_CHANGE_MENTOR_SUCC) == nullptr, "wrong-size packet is rejected");
        ofenv::leave_shard(c);
        check(PlayerManager::players.find(c.sock) == PlayerManager::players.end(), "player is removed on leave");
    }

    // login: an unknown account is auto-created and answered with LOGIN_SUCC
    {
        ofenv::restore_db();
        ofenv::Conn c(&CNLoginServer::handlePacket);
        sP_CL2LS_REQ_LOGIN l;
        memset(&l, 0, sizeof(l));
        u16(l.szID, "oracleuser");
        u16(l.szPassword, "oraclepass1");
        l.iClientVerC = 1;
        l.iLoginType = 1;
        auto p = pkt(P_CL2LS_REQ_LOGIN, &l, sizeof(l));
        c.send_plain(p.data(), p.size());
        c.pump();
        uint64_t defKey;
        memcpy(&defKey, CNSocketEncryption::defaultKey, 8);
        auto replies = c.drain(defKey); // LOGIN_SUCC is sent with the original key, then the keys change
        auto r = find(replies, P_LS2CL_REP_LOGIN_SUCC);
        check(r != nullptr, "login of a new account succeeds");
        if (r) {
            auto *succ = (sP_LS2CL_REP_LOGIN_SUCC*)(r->data() + 4);
            check(succ->iCharCount == 0 && succ->szID[0] == u'o', "LOGIN_SUCC: no characters, id echoed");
        }
        check(CNLoginServer::loginSessions.find(c.sock) != CNLoginServer::loginSessions.end(), "login session is opened");

        // a too-short username is refused and no session is created
        ofenv::Conn c2(&CNLoginServer::handlePacket);
        memset(&l, 0, sizeof(l));
        u16(l.szID, "ab");
        u16(l.szPassword, "oraclepass1");
        l.iLoginType = 1;
        p = pkt(P_CL2LS_REQ_LOGIN, &l, sizeof(l));
        c2.send_plain(p.data(), p.size());
        c2.pump();
        replies = c2.drain(defKey);
        check(find(replies, P_LS2CL_REP_LOGIN_SUCC) == nullptr, "short username is refused");
        CNLoginServer::loginSessions.erase(c.sock);
    }

    printf("RESULT passed=%d failed=%d\n", passes, fails);
    return fails ? 1 : 0;
}

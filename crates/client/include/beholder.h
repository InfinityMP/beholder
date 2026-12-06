/* beholder-client: host, list and join online rooms through Beholder (InfinityMP/beholder).
 *
 * The game keeps its UDP socket (IPv4). Every frame:
 *   - pass each received datagram to bh_on_packet() first; if it returns 1, drop it;
 *   - send everything bh_next_send() gives you (call it until it returns 0);
 *   - drain bh_poll_event().
 * Every function is safe from any thread. Link the static library plus, on Windows,
 * unwind ws2_32 bcrypt ntdll userenv advapi32 (llvm-mingw), or -lpthread -ldl -lm on Linux.
 *
 * License: MIT (LICENSE-MIT in InfinityMP/beholder). Third-party notices: THIRD_PARTY_NOTICES.txt. */
#ifndef BEHOLDER_H
#define BEHOLDER_H

#include <stdint.h>
#ifdef _WIN32
#include <winsock2.h>
#else
#include <netinet/in.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

enum {
    BH_EV_HOSTING = 1,       /* text = room id, name = NAT type ("open"/"restricted"/"symmetric"/"unknown") */
    BH_EV_HOST_ERROR = 2,    /* text = reason (announce failed, no STUN answer...) — keeps retrying */
    BH_EV_PEER_INCOMING = 3, /* addr = the joiner's address (its HELLO will come from there; a relay port if it came through the relay), key = its install key id, name = its player name. Can come twice for one joiner: direct, then relay. text = "direct" or "relay" */
    BH_EV_JOIN_READY = 4,    /* addr = the host's address that answered, or the relay port standing in for it: use exactly this one. text = "direct" or "relay" (relayed links add a round trip through the relay: raise input delay) */
    BH_EV_JOIN_FAILED = 5,   /* text = reason (INCOMPATIBLE (host runs x), ROOM_FULL, NOT_FOUND, NAT...) */
    BH_EV_ROOMS_UPDATED = 6, /* bh_rooms_get() has the new list */
    BH_EV_ROOMS_FAILED = 7   /* text = reason */
};

typedef struct bh_event {
    int kind;
    struct sockaddr_in addr;
    char text[160];
    char key[48];
    char name[48];
} bh_event;

/* data_dir: kept across updates (holds beholder.key: same key = same room id). base_url: NULL for
 * https://beholder.anarqz.dev. Returns 0. */
int  bh_init(const char *data_dir, const char *base_url);
/* Stops and joins the worker thread and frees everything; call before unloading the module. */
void bh_shutdown(void);

/* Host. meta_json: flat JSON object or NULL (MetroidCoop: {"gameVersion":"2.1.0","ingame":false}). */
int  bh_host_start(const char *game, const char *name, const char *version, int capacity, const char *meta_json, int port);
void bh_host_update(int players, const char *meta_json /* NULL = unchanged */);
void bh_host_stop(void);

/* Join. local_port = the game socket's bound port. */
int  bh_join(const char *game, const char *room_id, const char *version, const char *name, int local_port);
void bh_cancel_join(void);

/* Room list (Beholder's /v2/<game>/listings JSON: {"game","kind","items":[{"id","name","region",
 * "version","players","capacity","meta","nat","firstSeen","lastSeen"}]}). bh_rooms_get returns the
 * full length and copies at most cap-1 bytes + NUL. */
void bh_rooms_refresh(const char *game);
int  bh_rooms_get(char *out, int cap);

/* Socket plumbing. */
int  bh_on_packet(const uint8_t *buf, int len, const struct sockaddr_in *from);
int  bh_next_send(uint8_t *buf, int cap, struct sockaddr_in *to);
int  bh_poll_event(bh_event *out);

/* {"host":{"state","roomId","nat","players"}|null,"join":"stun"|"asking"|"punching"|"relaying"|null,"key"} */
int  bh_status(char *out, int cap);
int  bh_key_id(char *out, int cap);
const char *bh_version(void);

#ifdef __cplusplus
}
#endif
#endif

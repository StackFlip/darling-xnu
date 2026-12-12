/* Published Skywalk user ABI subset (channel transport). Attribute object
 * lifecycle lives in libsyscall/wrappers/skywalk/channel_attributes.c; this
 * file retains the 12 truthful ENOTSUP (45) Skywalk channel-transport
 * entry points and never supplies a fake ring or descriptor.
 */
#include <stddef.h>
#include <stdint.h>
extern int *__error(void);
extern void abort(void) __attribute__((noreturn));
extern void _simple_dprintf(int, const char *, ...);

struct channel_attr;
typedef struct channel_attr *channel_attr_t;

static int unavailable(void) { *__error() = 45; return -1; }

void *os_channel_create_extended(const uint8_t *uuid, uint32_t port, int direction,
                                 uint32_t ring, channel_attr_t attributes)
{
    (void)uuid; (void)port; (void)direction; (void)ring; (void)attributes;
    unavailable();
    return NULL;
}
void *os_channel_create(const uint8_t *uuid, uint32_t port)
{
    return os_channel_create_extended(uuid, port, 0, UINT32_MAX, NULL);
}
int os_channel_get_fd(const void *channel) { (void)channel; return unavailable(); }
int os_channel_read_attr(const void *channel, channel_attr_t attributes)
{
    (void)channel; (void)attributes;
    return unavailable();
}
int os_channel_sync(const void *channel, int mode)
{
    (void)channel;
    return mode < 0 || mode > 1 ? 22 : unavailable();
}
uint32_t os_channel_ring_id(const void *channel, int type)
{
    (void)channel; (void)type;
    unavailable();
    return UINT32_MAX;
}
void *os_channel_tx_ring(const void *channel, uint32_t id)
{
    (void)channel; (void)id;
    unavailable();
    return NULL;
}
void *os_channel_rx_ring(const void *channel, uint32_t id) { return os_channel_tx_ring(channel, id); }
void *os_channel_get_next_slot(const void *ring, const void *slot, void *properties)
{
    (void)ring; (void)slot; (void)properties;
    unavailable();
    return NULL;
}
int os_channel_advance_slot(void *ring, const void *slot) { (void)ring; (void)slot; return 45; }
void os_channel_set_slot_properties(const void *ring, const void *slot, const void *properties)
{
    (void)ring; (void)slot; (void)properties;
    _simple_dprintf(2, "xsim: Skywalk slot mutation requires an unavailable channel backend\n");
    abort();
}
void os_channel_destroy(void *channel)
{
    if (channel) {
        _simple_dprintf(2, "xsim: cannot destroy a foreign Skywalk channel\n");
        abort();
    }
}

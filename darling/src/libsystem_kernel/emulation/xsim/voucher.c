/* Forward voucher clearing to the callback table registered with libkernel.
 * Darling's release deliberately omits the public clear wrapper. The table is
 * private, so the checked adapter build obtains its address relative to the
 * exported mach_msg function from this exact kernel dylib's symbol table.
 */
#include <stdint.h>

struct voucher_functions {
    unsigned long version;
    int (*set)(void *message);
    void (*clear)(void *message);
    void *(*adopt)(void *message);
    void (*revert)(void *state);
};

extern struct voucher_functions *_libkernel_voucher_functions;

void voucher_mach_msg_clear(void *message) {
    struct voucher_functions *functions = _libkernel_voucher_functions;
    if (functions && functions->clear) {
        functions->clear(message);
    }
}

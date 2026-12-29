/* Interface between Cassia and rules in native libraries, version 1.
 *
 * A library exports `cassia_plugin`. Cassia calls everything from one thread
 * of a separate process without access to files, network or other programs.
 * All integers in buffers are little-endian; see src/wire.rs for the layout.
 */
#ifndef CASSIA_PLUGIN_H
#define CASSIA_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#define CASSIA_ABI 1

/* Takes output. It copies the data; several calls append. */
typedef void (*cassia_write)(void *context, const uint8_t *data, size_t length);

typedef struct {
    /* CASSIA_ABI */
    uint32_t abi;
    /* sizeof(cassia_plugin_v1) */
    uint32_t size;
    /* Writes the descriptions of all rules as a JSON array. 0 on success. */
    int32_t (*describe)(void *context, cassia_write write);
    /* Judges a batch and writes the findings. 0 on success; otherwise what
     * was written is a message in UTF-8. */
    int32_t (*check)(const uint8_t *batch, size_t length, void *context, cassia_write write);
} cassia_plugin_v1;

/* The one symbol a plugin exports. The result has to stay valid. */
const cassia_plugin_v1 *cassia_plugin(void);

#endif

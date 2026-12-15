/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "crc32c.h"

/* CRC32C slicing-by-8. Standard implementation (Intel paper), table-free
 * init cost via runtime generation (deterministic). */
static u32 T8[8][256];
static int inited = 0;

static void init_tables(void){
    /* reflected polynomial 0x82f63b78. v2.1.2 (bug-hunt U9): the K8 table
     * computed here was read by nothing — dead init on every call
     * (T8 is the only table the CRC uses). Removed. */
    for (u32 i=0;i<256;i++){
        u32 c = i;
        for (int k=0;k<8;k++) c = (c&1)? (0x82f63b78u^(c>>1)) : (c>>1);
        T8[0][i]=c;
    }
    for (u32 i=0;i<256;i++)
        for (int j=1;j<8;j++)
            T8[j][i] = (T8[j-1][i]>>8) ^ T8[0][T8[j-1][i]&0xff];
    inited = 1;
}

u32 a_crc32c_upd(u32 crc, const void* data, size_t len){
    if (!inited) init_tables();
    const u8* p = (const u8*)data;
    crc = ~crc;
    while (len >= 8){
        u32 lo = a_get_le32(p) ^ crc;
        u32 hi = a_get_le32(p+4);
        crc = T8[7][lo&0xff] ^ T8[6][(lo>>8)&0xff] ^ T8[5][(lo>>16)&0xff] ^ T8[4][lo>>24]
            ^ T8[3][hi&0xff] ^ T8[2][(hi>>8)&0xff] ^ T8[1][(hi>>16)&0xff] ^ T8[0][hi>>24];
        p += 8; len -= 8;
    }
    while (len--) crc = (crc >> 8) ^ T8[0][(crc ^ *p++) & 0xff];
    return ~crc;
}

u32 a_crc32c(const void* data, size_t len){ return a_crc32c_upd(0, data, len); }

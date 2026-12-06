/* Access lists (filled in below, stage 2). */
#define _POSIX_C_SOURCE 200809L
#include "netsim.h"

int acl_check(Device *d, int ifidx, int out, const Packet *p)
{
    (void)d, (void)ifidx, (void)out, (void)p;
    return 1;
}

void nat_outside_in(Device *d, int in_if, Packet *p)
{
    (void)d, (void)in_if, (void)p;
}

void nat_inside_out(Device *d, int in_if, int out_if, Packet *p)
{
    (void)d, (void)in_if, (void)out_if, (void)p;
}

int dev_listens(const Device *d, int proto, int port)
{
    (void)d, (void)proto, (void)port;
    return 0;
}

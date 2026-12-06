/*
 * The lab, drawn: a box per device where the lab file puts it, a line per
 * cable with the port names at its ends, green when the link is up and red
 * when it is down, and the addresses underneath.
 */
#define _POSIX_C_SOURCE 200809L
#include "netsim.h"

#include <stdlib.h>
#include <string.h>

enum { COL_NONE, COL_UP, COL_DOWN, COL_BOX, COL_DIM };

typedef struct {
    int w, h;
    char *c;
    unsigned char *k;
} Grid;

static void put(Grid *g, int x, int y, char ch, int col)
{
    if (x < 0 || y < 0 || x >= g->w || y >= g->h)
        return;
    char *p = &g->c[y * g->w + x];
    /* lines that cross make a +; boxes win over lines */
    if (g->k[y * g->w + x] == COL_BOX)
        return;
    if ((*p == '-' && ch == '|') || (*p == '|' && ch == '-'))
        ch = '+';
    *p = ch;
    g->k[y * g->w + x] = (unsigned char)col;
}

static void text(Grid *g, int x, int y, const char *s, int col, int force)
{
    for (int i = 0; s[i]; i++) {
        if (x + i < 0 || x + i >= g->w || y < 0 || y >= g->h)
            continue;
        if (!force && g->c[y * g->w + x + i] != ' ')
            continue;
        g->c[y * g->w + x + i] = s[i];
        g->k[y * g->w + x + i] = (unsigned char)col;
    }
}

static int box_w(const Device *d)
{
    return (int)strlen(d->name) + 4;
}

static void hline(Grid *g, int x1, int x2, int y, int col)
{
    if (x1 > x2) {
        int t = x1;
        x1 = x2;
        x2 = t;
    }
    for (int x = x1; x <= x2; x++)
        put(g, x, y, '-', col);
}

static void vline(Grid *g, int x, int y1, int y2, int col)
{
    if (y1 > y2) {
        int t = y1;
        y1 = y2;
        y2 = t;
    }
    for (int y = y1; y <= y2; y++)
        put(g, x, y, '|', col);
}

static int link_col(const Device *a, int ia)
{
    const Iface *f = &a->ifs[ia];
    const Device *b = &LAB.devs[f->peer_dev];
    return if_link_up(a, ia) && if_link_up(b, f->peer_if) ? COL_UP : COL_DOWN;
}

char *diagram_text(int width, int color)
{
    Buf out = {0};
    if (!LAB.ndev) {
        buf_adds(&out, "no lab loaded\n");
        return buf_take(&out);
    }
    int W = 0, H = 0;
    for (int i = 0; i < LAB.ndev; i++) {
        Device *d = &LAB.devs[i];
        if (d->x + box_w(d) + 8 > W)
            W = d->x + box_w(d) + 8;
        if (d->y + 4 > H)
            H = d->y + 4;
    }
    if (W < width)
        W = width;
    Grid g = { W, H, xmalloc((size_t)(W * H)), xcalloc((size_t)(W * H), 1) };
    memset(g.c, ' ', (size_t)(W * H));
    /* boxes first, so lines know to stop at them */
    for (int i = 0; i < LAB.ndev; i++) {
        Device *d = &LAB.devs[i];
        int w = box_w(d);
        for (int x = 0; x < w; x++) {
            g.c[d->y * W + d->x + x] = x == 0 || x == w - 1 ? '+' : '-';
            g.c[(d->y + 2) * W + d->x + x] = x == 0 || x == w - 1 ? '+' : '-';
            g.k[d->y * W + d->x + x] = g.k[(d->y + 2) * W + d->x + x] = COL_BOX;
        }
        Buf mid = {0};
        buf_printf(&mid, "| %s |", d->name);
        for (int x = 0; x < w; x++) {
            g.c[(d->y + 1) * W + d->x + x] = mid.s[x];
            g.k[(d->y + 1) * W + d->x + x] = COL_BOX;
        }
        buf_free(&mid);
    }
    /* how many cables leave each box downward with a bend: several make a bus */
    int *bends = xcalloc((size_t)LAB.ndev, sizeof *bends);
    for (int ai = 0; ai < LAB.ndev; ai++) {
        Device *a = &LAB.devs[ai];
        for (int ia = 0; ia < a->nif; ia++) {
            Iface *f = &a->ifs[ia];
            if (f->peer_dev < 0)
                continue;
            Device *b = &LAB.devs[f->peer_dev];
            if (b->y <= a->y)
                continue;
            int acx = a->x + box_w(a) / 2, bcx = b->x + box_w(b) / 2;
            int straight = acx == bcx || (b->x <= acx && acx < b->x + box_w(b)) ||
                           (a->x <= bcx && bcx < a->x + box_w(a));
            if (!straight)
                bends[ai]++;
        }
    }
    /* cables */
    for (int ai = 0; ai < LAB.ndev; ai++) {
        Device *a = &LAB.devs[ai];
        for (int ia = 0; ia < a->nif; ia++) {
            Iface *f = &a->ifs[ia];
            if (f->peer_dev < 0 || f->peer_dev < ai || (f->peer_dev == ai && f->peer_if < ia))
                continue;
            Device *b = &LAB.devs[f->peer_dev];
            Iface *q = &b->ifs[f->peer_if];
            int col = link_col(a, ia);
            int acx = a->x + box_w(a) / 2, bcx = b->x + box_w(b) / 2;
            const char *la = f->shortname, *lb = b->type == DEV_PC ? "" : q->shortname;
            if (a->type == DEV_PC)
                la = "";
            if (a->y == b->y) {
                /* side by side */
                Device *l = a->x < b->x ? a : b, *r = l == a ? b : a;
                const char *ll = l == a ? la : lb, *rl = l == a ? lb : la;
                int x1 = l->x + box_w(l), x2 = r->x - 1;
                hline(&g, x1, x2, l->y + 1, col);
                text(&g, x1, l->y, ll, col, 0);
                text(&g, x2 - (int)strlen(rl) + 1, r->y, rl, col, 0);
                continue;
            }
            Device *top = a->y < b->y ? a : b, *bot = top == a ? b : a;
            const char *tl = top == a ? la : lb, *bl = top == a ? lb : la;
            int tx = top == a ? acx : bcx, bx = top == a ? bcx : acx;
            /* spread several cables from one box */
            int y1 = top->y + 3, y2 = bot->y - 1;
            if (tx == bx || (bot->x <= tx && tx < bot->x + box_w(bot))) {
                vline(&g, tx, y1, y2, col);
                text(&g, tx + 1, y1, tl, col, 0);
                text(&g, tx + 1, y2, bl, col, 0);
            } else if (top->x <= bx && bx < top->x + box_w(top)) {
                vline(&g, bx, y1, y2, col);
                text(&g, bx + 1, y1, tl, col, 0);
                text(&g, bx + 1, y2, bl, col, 0);
            } else if (bends[dev_index(top)] == 1) {
                /* down, then into the side of the lower box */
                int row = bot->y + 1;
                int side = bx > tx ? bot->x - 1 : bot->x + box_w(bot);
                vline(&g, tx, y1, row, col);
                hline(&g, tx, side, row, col);
                put(&g, tx, row, '+', col);
                text(&g, tx + 1, y1, tl, col, 0);
                if (*bl) {
                    int lx = bx > tx ? side - (int)strlen(bl) : side + 1;
                    text(&g, lx, row - 1, bl, col, 0);
                }
            } else {
                int my = (y1 + y2) / 2;
                vline(&g, tx, y1, my, col);
                hline(&g, tx, bx, my, col);
                vline(&g, bx, my, y2, col);
                put(&g, tx, my, '+', col);
                put(&g, bx, my, '+', col);
                /* the top end's port goes by the branch that leads away */
                if (my + 1 < y2)
                    text(&g, bx + 1, my + 1, tl, col, 0);
                else
                    text(&g, bx + 2, my - 1, tl, col, 0);
                if (*bl)
                    text(&g, bx + 1, y2, bl, col, 0);
            }
        }
    }
    free(bends);
    static const char *ansi[] = { "", "\033[32m", "\033[31m", "\033[1m", "\033[2m" };
    for (int y = 0; y < H; y++) {
        int end = W;
        while (end > 0 && g.c[y * W + end - 1] == ' ')
            end--;
        int cur = COL_NONE;
        for (int x = 0; x < end; x++) {
            int k = g.k[y * W + x];
            if (color && k != cur) {
                buf_adds(&out, "\033[0m");
                buf_adds(&out, ansi[k]);
                cur = k;
            }
            buf_add(&out, &g.c[y * W + x], 1);
        }
        if (color && cur)
            buf_adds(&out, "\033[0m");
        buf_adds(&out, "\n");
    }
    free(g.c);
    free(g.k);
    /* the addresses */
    buf_adds(&out, "\n");
    for (int i = 0; i < LAB.ndev; i++) {
        Device *d = &LAB.devs[i];
        Buf line = {0};
        for (int k = 0; k < d->nif; k++) {
            Iface *f = &d->ifs[k];
            if (!f->exists || !f->ip_set)
                continue;
            char ip[16];
            ip_str(f->ip, ip);
            buf_printf(&line, "%s%s %s/%d", line.len ? "  " : "", d->type == DEV_PC ? "" : f->shortname, ip,
                       mask_len(f->mask));
        }
        if (d->default_gw) {
            char gw[16];
            ip_str(d->default_gw, gw);
            buf_printf(&line, "%sgw %s", line.len ? "  " : "", gw);
        }
        if (line.len)
            buf_printf(&out, "  %-6s%s\n", d->name, line.s);
        buf_free(&line);
    }
    return buf_take(&out);
}

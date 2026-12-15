/*
 * The IOS command line: the line editor, the parser, ? and Tab, the error
 * messages, the modes and their prompts, --More--.
 *
 * Parsing follows IOS: a keyword may be abbreviated to any prefix that is
 * unique where it stands (an exact keyword wins over longer ones), an
 * interface may be written gi0/0 or gi 0/0, and when nothing matches the
 * caret goes under the first character that cannot be part of any command.
 */
#define _POSIX_C_SOURCE 200809L
#include "cli.h"

#include <ctype.h>
#include <regex.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* --- the command table, split once ---------------------------------------------- */

#define MAX_SYN 16

typedef struct {
    int n;
    char *t[MAX_SYN];
    char *h[MAX_SYN];
} Syn;

static Syn *SYN;
static Cmd *ALL;
static int NALL;

Cmd *nosim_cmds(int *count);

static void syn_init(void)
{
    if (SYN)
        return;
    int nn;
    Cmd *extra = nosim_cmds(&nn);
    NALL = NCMDS + nn;
    ALL = xcalloc((size_t)NALL, sizeof *ALL);
    memcpy(ALL, CMDS, (size_t)NCMDS * sizeof *CMDS);
    memcpy(ALL + NCMDS, extra, (size_t)nn * sizeof *extra);
    free(extra);
    SYN = xcalloc((size_t)NALL, sizeof *SYN);
    for (int i = 0; i < NALL; i++) {
        char *syn = xstrdup(ALL[i].syn), *save;
        for (char *t = strtok_r(syn, " ", &save); t && SYN[i].n < MAX_SYN; t = strtok_r(NULL, " ", &save))
            SYN[i].t[SYN[i].n++] = xstrdup(t);
        free(syn);
        const char *h = ALL[i].help ? ALL[i].help : "";
        for (int k = 0; k < SYN[i].n; k++) {
            const char *bar = strchr(h, '|');
            SYN[i].h[k] = bar ? xstrndup(h, (size_t)(bar - h)) : xstrdup(h);
            h = bar ? bar + 1 : h + strlen(h);
        }
    }
}

static int is_param(const char *t)
{
    return !strcmp(t, "A.B.C.D") || !strcmp(t, "WORD") || !strcmp(t, "LINE") || !strcmp(t, "IF") ||
           !strcmp(t, "IFNEW") || !strcmp(t, "IFRANGE") || t[0] == '<' || !strcmp(t, "H.H.H") ||
           !strncmp(t, "X:X:X:X::X", 10);
}

/* --- interface names as typed ---------------------------------------------------- */

static const char *IFTYPES[] = { "GigabitEthernet", "FastEthernet", "Vlan", "Loopback", "Ethernet", "Port-channel" };
#define NIFTYPES 6

static int dev_has_type(const Device *d, int k)
{
    if (k == 3)
        return d->type == DEV_ROUTER || d->type == DEV_SWITCH;
    if (k == 2)
        return d->type == DEV_SWITCH;
    if (k == 4)
        return 0;
    if (k == 5)
        return d->type == DEV_SWITCH;
    for (int i = 0; i < d->nif; i++)
        if (!strncmp(d->ifs[i].name, IFTYPES[k], strlen(IFTYPES[k])))
            return 1;
    return 0;
}

/*
 * The interface in tok (and maybe the next token): its canonical name in
 * out. Returns tokens used (1 or 2), 0 for not an interface, and sets
 * *caret to how far into tok it made sense.
 */
static int match_if(const Device *d, char **tok, int ntok, int i, int allow_new, char *out, int *caret)
{
    const char *t = tok[i];
    size_t a = 0;
    while (t[a] && (isalpha((unsigned char)t[a]) || (t[a] == '-' && isalpha((unsigned char)t[a + 1]))))
        a++;
    *caret = 0;
    if (!a)
        return 0;
    int found = -1, n = 0;
    for (int k = 0; k < NIFTYPES; k++)
        if (dev_has_type(d, k) && a <= strlen(IFTYPES[k]) && !strncasecmp(t, IFTYPES[k], a)) {
            found = k;
            n++;
        }
    if (n != 1) {
        /* how much of the word could be a type */
        size_t best = 0;
        for (int k = 0; k < NIFTYPES; k++) {
            if (!dev_has_type(d, k))
                continue;
            size_t m = 0;
            while (m < a && tolower((unsigned char)t[m]) == tolower((unsigned char)IFTYPES[k][m]))
                m++;
            best = m > best ? m : best;
        }
        *caret = (int)best;
        return 0;
    }
    const char *num = t + a;
    int used = 1;
    if (!*num) {
        if (i + 1 >= ntok)
            return -1;      /* the number is still to come */
        num = tok[i + 1];
        used = 2;
    }
    char full[64];
    snprintf(full, sizeof full, "%s%s", IFTYPES[found], num);
    int idx = if_find((Device *)d, full);
    if (idx >= 0) {
        snprintf(out, 64, "%s", d->ifs[idx].name);
        return used;
    }
    /* creatable: subinterfaces of existing ports, loopbacks, VLAN interfaces */
    if (allow_new) {
        char *end;
        if (found == 3 || found == 2 || found == 5) {
            long v = strtol(num, &end, 10);
            long lo = found == 3 ? 0 : 1, hi = found == 2 ? 4094 : found == 5 ? 6 : 2147483647L;
            if (!*end && end != num && v >= lo && v <= hi) {
                snprintf(out, 64, "%s%ld", IFTYPES[found], v);
                return used;
            }
        } else if (d->type == DEV_ROUTER) {
            const char *dot = strchr(num, '.');
            if (dot) {
                char base[64];
                snprintf(base, sizeof base, "%s%.*s", IFTYPES[found], (int)(dot - num), num);
                long v = strtol(dot + 1, &end, 10);
                if (if_find((Device *)d, base) >= 0 && !*end && end != dot + 1 && v >= 0 && v <= 4294967295L) {
                    snprintf(out, 64, "%.40s.%ld", base, v);
                    return used;
                }
            }
        }
    }
    *caret = used == 2 ? 0 : (int)a;
    return used == 2 ? -2 : 0;
}

/* --- matching -------------------------------------------------------------------- */

static int match_param(const char *p, const char *t)
{
    if (!strcmp(p, "WORD") || !strcmp(p, "LINE"))
        return 1;
    if (!strcmp(p, "A.B.C.D")) {
        uint32_t ip;
        return ip_parse(t, &ip) == 0;
    }
    if (!strcmp(p, "X:X:X:X::X")) {
        uint8_t a[16];
        return !strchr(t, '/') && ip6_parse(t, a) == 0;
    }
    if (!strcmp(p, "X:X:X:X::X/<0-128>")) {
        uint8_t a[16];
        int l;
        return ip6_prefix_parse(t, a, &l) == 0;
    }
    if (!strcmp(p, "H.H.H")) {
        unsigned a, b, c;
        char x;
        return sscanf(t, "%4x.%4x.%4x%c", &a, &b, &c, &x) == 3;
    }
    if (p[0] == '<') {
        long lo, hi;
        if (sscanf(p, "<%ld-%ld>", &lo, &hi) != 2)
            return 0;
        char *end;
        long v = strtol(t, &end, 10);
        return *t && !*end && v >= lo && v <= hi;
    }
    return 0;
}

static size_t common_prefix(const char *a, const char *b)
{
    size_t n = 0;
    while (a[n] && b[n] && tolower((unsigned char)a[n]) == tolower((unsigned char)b[n]))
        n++;
    return n;
}

typedef struct {
    int ci;                 /* the command */
    int ti;                 /* where in its syntax */
    int ii;                 /* where in the input */
    int exact;              /* exact keywords so far (a tie-break) */
    char *v[MAX_SYN];
} Cand;

enum { P_OK, P_INVALID, P_INCOMPLETE, P_AMBIG, P_NONE };

typedef struct {
    int status;
    int ci;
    char *v[MAX_SYN];
    int nv;
    int caret;              /* P_INVALID: offset in the line */
    int bad_tok;            /* P_INVALID: which token */
    /* for ? and Tab: the candidates still alive after the whole words */
    Cand *alive;
    int nalive;
} Parse;

typedef struct {
    char *t[64];
    int start[64];
    int n;
    int trailing_space;
} Toks;

static void tokenize(const char *line, Toks *k)
{
    memset(k, 0, sizeof *k);
    const char *p = line;
    while (*p && k->n < 64) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        const char *s = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        k->start[k->n] = (int)(s - line);
        k->t[k->n++] = xstrndup(s, (size_t)(p - s));
    }
    size_t l = strlen(line);
    k->trailing_space = l && (line[l - 1] == ' ' || line[l - 1] == '\t');
}

static void toks_free(Toks *k)
{
    for (int i = 0; i < k->n; i++)
        free(k->t[i]);
}

static int cmd_ok(const Session *s, int ci, int mode, int neg)
{
    const Cmd *c = &ALL[ci];
    if (!(c->modes & MODE(mode)))
        return 0;
    if (c->devs && !(c->devs & (1u << s->dev->type)))
        return 0;
    if (neg)
        return (c->flags & (F_NO | F_ONLY_NO)) != 0;
    return !(c->flags & F_ONLY_NO);
}

static void cand_free(Cand *c)
{
    for (int k = 0; k < MAX_SYN; k++) {
        free(c->v[k]);
        c->v[k] = NULL;
    }
}

/*
 * Match tokens [from, upto) of k against the commands of mode. With
 * upto < k->n the rest is left for ? and Tab (p->alive).
 */
static void parse(Session *s, Toks *k, int from, int upto, int mode, int neg, Parse *p, int keep)
{
    syn_init();
    memset(p, 0, sizeof *p);
    Cand *al = xcalloc((size_t)NALL, sizeof *al);
    int na = 0;
    for (int ci = 0; ci < NALL; ci++)
        if (cmd_ok(s, ci, mode, neg)) {
            al[na].ci = ci;
            al[na].ii = from;
            na++;
        }
    int best_caret = -1, best_tok = from;
    for (int i = from; i < upto && na; i++) {
        const char *t = k->t[i];
        /* the keywords this word could be, among those waiting for it */
        const char *kw[256];
        int nkw = 0, exact = -1;
        for (int a = 0; a < na; a++) {
            if (al[a].ii != i || al[a].ti >= SYN[al[a].ci].n)
                continue;
            const char *st = SYN[al[a].ci].t[al[a].ti];
            if (is_param(st) || strlen(t) > strlen(st) || strncasecmp(t, st, strlen(t)))
                continue;
            int dup = 0;
            for (int q = 0; q < nkw; q++)
                if (!strcmp(kw[q], st))
                    dup = 1;
            if (!dup && nkw < 256) {
                if (!strcasecmp(t, st))
                    exact = nkw;
                kw[nkw++] = st;
            }
        }
        if (nkw > 1 && exact < 0) {
            p->status = P_AMBIG;
            for (int a = 0; a < na; a++)
                cand_free(&al[a]);
            free(al);
            return;
        }
        const char *chosen = nkw ? kw[exact >= 0 ? exact : 0] : NULL;
        int w = 0;
        for (int a = 0; a < na; a++) {
            Cand c = al[a];
            if (c.ii > i) {
                al[w++] = c;
                continue;
            }
            int caret = -1;
            if (c.ti >= SYN[c.ci].n) {
                caret = 0;              /* a word too many */
            } else {
                const char *st = SYN[c.ci].t[c.ti];
                if (!is_param(st)) {
                    if (chosen && !strcmp(st, chosen)) {
                        c.v[c.ti++] = xstrdup(st);
                        c.ii = i + 1;
                        c.exact += !strcasecmp(t, st);
                        al[w++] = c;
                        continue;
                    }
                    caret = (int)common_prefix(t, st);
                } else if (!strcmp(st, "IF") || !strcmp(st, "IFNEW")) {
                    char name[64];
                    int ic;
                    int used = match_if(s->dev, k->t, upto, i, !strcmp(st, "IFNEW"), name, &ic);
                    if (used > 0) {
                        c.v[c.ti++] = xstrdup(name);
                        c.ii = i + used;
                        al[w++] = c;
                        continue;
                    }
                    if (used == -1) {       /* "interface gi" and no number yet */
                        c.ii = upto + 1;
                        c.v[c.ti] = xstrdup("");
                        al[w++] = c;
                        continue;
                    }
                    if (used == -2) {
                        caret = -2;     /* the number (next word) is wrong */
                    } else
                        caret = ic;
                } else if (!strcmp(st, "LINE") || !strcmp(st, "IFRANGE")) {
                    c.v[c.ti++] = xstrdup(s->base >= 0 ? "" : "");
                    free(c.v[c.ti - 1]);
                    /* the rest of the line, as typed */
                    c.v[c.ti - 1] = xstrdup(k->t[i]);
                    Buf b = {0};
                    for (int q = i; q < upto; q++) {
                        if (q > i)
                            buf_adds(&b, " ");
                        buf_adds(&b, k->t[q]);
                    }
                    free(c.v[c.ti - 1]);
                    c.v[c.ti - 1] = buf_take(&b);
                    c.ii = upto;
                    al[w++] = c;
                    continue;
                } else if (match_param(st, t)) {
                    c.v[c.ti++] = xstrdup(t);
                    c.ii = i + 1;
                    al[w++] = c;
                    continue;
                } else {
                    caret = 0;
                    if (!strcmp(st, "A.B.C.D")) {
                        /* as far as it looks like an address */
                        int m = 0, dots = 0, digits = 0;
                        while (t[m] && (isdigit((unsigned char)t[m]) || (t[m] == '.' && digits && dots < 3))) {
                            if (t[m] == '.') {
                                dots++;
                                digits = 0;
                            } else if (++digits > 3)
                                break;
                            m++;
                        }
                        caret = m;
                    }
                }
            }
            int off = caret == -2 ? k->start[i + 1] : k->start[i] + caret;
            int tokn = caret == -2 ? i + 1 : i;
            if (off > best_caret) {
                best_caret = off;
                best_tok = tokn;
            }
            cand_free(&c);
        }
        na = w;
        /* a keyword chosen here outranks a WORD that also took the word */
        (void)chosen;
    }
    if (upto < k->n || keep) {
        p->alive = al;
        p->nalive = na;
        p->status = na ? P_NONE : P_INVALID;
        p->caret = best_caret;
        p->bad_tok = best_tok;
        return;
    }
    /* whole: who is complete */
    int pick = -1, incomplete = 0;
    for (int a = 0; a < na; a++) {
        if (al[a].ii > upto) {
            incomplete = 1;
            continue;
        }
        if (al[a].ti == SYN[al[a].ci].n) {
            if (pick < 0 || al[a].exact > al[pick].exact)
                pick = a;
        } else
            incomplete = 1;
    }
    if (pick >= 0) {
        p->status = P_OK;
        p->ci = al[pick].ci;
        p->nv = al[pick].ti;
        memcpy(p->v, al[pick].v, sizeof p->v);
        memset(al[pick].v, 0, sizeof al[pick].v);
    } else if (incomplete) {
        p->status = P_INCOMPLETE;
    } else {
        p->status = P_INVALID;
        p->caret = best_caret < 0 ? 0 : best_caret;
        p->bad_tok = best_tok;
    }
    for (int a = 0; a < na; a++)
        cand_free(&al[a]);
    free(al);
}

static void parse_free(Parse *p)
{
    for (int k = 0; k < MAX_SYN; k++)
        free(p->v[k]);
    if (p->alive) {
        for (int a = 0; a < p->nalive; a++)
            cand_free(&p->alive[a]);
        free(p->alive);
    }
    memset(p, 0, sizeof *p);
}

/* --- output ----------------------------------------------------------------------- */

void sess_out(Session *s, const char *text)
{
    if (*text)
        s->col0 = text[strlen(text) - 1] == '\n';
    for (const char *p = text; *p; p++) {
        if (*p == '\n' && !s->script)
            buf_add(&s->out, "\r\n", 2);
        else
            buf_add(&s->out, p, 1);
    }
}

void sess_printf(Session *s, const char *fmt, ...)
{
    Buf b = {0};
    va_list ap;
    va_start(ap, fmt);
    char tmp[2048];
    vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    buf_adds(&b, tmp);
    sess_out(s, b.s);
    buf_free(&b);
}

/* a command's output: paged later */
void out(Session *s, const char *text)
{
    buf_adds(&s->cmdout, text);
}

void outf(Session *s, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    char *tmp = xmalloc((size_t)n + 1);
    vsnprintf(tmp, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    buf_adds(&s->cmdout, tmp);
    free(tmp);
}

static const char MORE[] = " --More-- ";

/* as much of pending as fits a page (or lines more), then --More-- */
static void page(Session *s, int lines)
{
    const char *p = s->pending.s ? s->pending.s : "";
    const char *q = p;
    int n = 0;
    while (*q && n < lines) {
        const char *nl = strchr(q, '\n');
        q = nl ? nl + 1 : q + strlen(q);
        n++;
    }
    char *chunk = xstrndup(p, (size_t)(q - p));
    sess_out(s, chunk);
    free(chunk);
    if (*q) {
        char *rest = xstrdup(q);
        buf_free(&s->pending);
        buf_adds(&s->pending, rest);
        free(rest);
        s->more = 1;
        sess_out(s, MORE);
    } else {
        buf_free(&s->pending);
        s->more = 0;
    }
}

static void flush_cmdout(Session *s)
{
    if (!s->cmdout.len)
        return;
    if (s->script || s->term_length == 0) {
        sess_out(s, s->cmdout.s);
    } else {
        buf_free(&s->pending);
        buf_adds(&s->pending, s->cmdout.s);
        page(s, s->term_length - 1);
    }
    buf_free(&s->cmdout);
}

/* --- modes and prompts -------------------------------------------------------------- */

static const char *mode_suffix(const Session *s)
{
    switch (s->mode) {
    case M_USER: return ">";
    case M_PRIV: return "#";
    case M_CONFIG: return "(config)#";
    case M_IF: return "(config-if)#";
    case M_SUBIF: return "(config-subif)#";
    case M_RANGE: return "(config-if-range)#";
    case M_LINE: return "(config-line)#";
    case M_VLAN: return "(config-vlan)#";
    case M_ROUTER: return "(config-router)#";
    case M_ROUTER6: return "(config-rtr)#";
    case M_RAGUARD: return "(config-ra-guard)#";
    case M_TACSRV: return "(config-server-tacacs)#";
    case M_RADSRV: return "(config-radius-server)#";
    case M_ACL_STD: return "(config-std-nacl)#";
    case M_ACL_EXT: return "(config-ext-nacl)#";
    case M_DHCP: return "(dhcp-config)#";
    }
    return "#";
}

void cli_prompt(Session *s)
{
    if (s->script)
        return;
    if (s->pc && s->dev->os != OS_WINDOWS) {
        char p[96];
        pc_unix_prompt(s, p, sizeof p);
        s->prompt_len = (int)strlen(p);
        sess_out(s, p);
        return;
    }
    if (s->pc) {
        sess_out(s, "C:\\>");
        s->prompt_len = 4;
        return;
    }
    char p[128];
    snprintf(p, sizeof p, "%s%s", s->dev->hostname, mode_suffix(s));
    s->prompt_len = (int)strlen(p);
    sess_out(s, p);
}

void go_config_mode(Session *s)
{
    s->mode = M_CONFIG;
}

void ask(Session *s, int what, const char *prompt)
{
    s->asking = what;
    s->len = s->pos = 0;
    s->line[0] = '\0';
    if (!s->script) {
        out(s, prompt);
    }
    /* netsim exec: the next line is the answer, as when pasting into IOS (none: the default) */
}

void changed(Session *s)
{
    s->dev->config_changed = 1;
    lab_changed();
}

/* --- running one line ------------------------------------------------------------- */

static const char *g_line = "";

static void caret(Session *s, int off)
{
    Buf b = {0};
    int pad = (s->script ? 0 : s->prompt_len) + s->base + off;
    for (int i = 0; i < pad; i++)
        buf_adds(&b, " ");
    buf_adds(&b, "^\n");
    out(s, b.s);
    buf_free(&b);
    out(s, "% Invalid input detected at '^' marker.\n\n");
}

/* the line as typed from word n on (descriptions, banners keep their spaces) */
const char *line_from_word(int n)
{
    Toks k;
    tokenize(g_line, &k);
    int off = n < k.n ? k.start[n] : (int)strlen(g_line);
    toks_free(&k);
    return g_line + off;
}

/* a command rejects one of its words: the caret under word n of the line */
void caret_word(Session *s, int n)
{
    Toks k;
    tokenize(g_line, &k);
    int off = n < k.n ? k.start[n] : (int)strlen(g_line);
    toks_free(&k);
    caret(s, off);
}

static int is_config_mode(int m)
{
    return m >= M_CONFIG;
}

static void run_cmd(Session *s, Parse *p, int neg)
{
    const Cmd *c = &ALL[p->ci];
    unsigned char *before = NULL;
    if (LAB.ndev) {
        before = xmalloc((size_t)LAB.ndev * MAX_IF);
        if_snapshot(before);
    }
    void *ob = ospf_snapshot();
    hsrp_snapshot();
    c->fn(s, p->v, p->nv, neg);
    if (before) {
        if_report(before);
        free(before);
    }
    ospf_report(ob);
    stp_changed();
    stp_guards();
    hsrp_report();
}

/* exec mode: a word that is no command is a host to telnet to */
static void unknown_host(Session *s, const char *word)
{
    if (s->dev->domain_lookup) {
        outf(s, "Translating \"%s\"...domain server (255.255.255.255)\n", word);
        outf(s, "%% Unknown command or computer name, or unable to find computer address\n");
    } else {
        outf(s, "Translating \"%s\"\n", word);
        outf(s, "%% Unknown command or computer name, or unable to find computer address\n");
    }
}

/* Run line in mode (and the parent config mode, from a submode). */
void cli_exec(Session *s, const char *line, int base)
{
    Toks k;
    tokenize(line, &k);
    s->base = base;
    const char *saved_line = g_line;
    g_line = line;
    if (!k.n) {
        g_line = saved_line;
        toks_free(&k);
        return;
    }
    int neg = 0, from = 0;
    if (is_config_mode(s->mode) && !strcasecmp(k.t[0], "no")) {
        neg = 1;
        from = 1;
        if (k.n == 1) {
            out(s, "% Incomplete command.\n\n");
            toks_free(&k);
            return;
        }
    }
    Parse p;
    parse(s, &k, from, k.n, s->mode, neg, &p, 0);
    if (p.status != P_OK && p.status != P_AMBIG &&
        s->mode > M_CONFIG) {
        Parse q;
        parse(s, &k, from, k.n, M_CONFIG, neg, &q, 0);
        if (q.status == P_OK || q.status == P_AMBIG ||
            (q.status == P_INVALID && p.status == P_INVALID && q.caret > p.caret) ||
            (q.status == P_INCOMPLETE && p.status == P_INVALID)) {
            int was = s->mode;
            parse_free(&p);
            p = q;
            if (p.status == P_OK)
                s->mode = M_CONFIG;
            (void)was;
        } else
            parse_free(&q);
    }
    switch (p.status) {
    case P_OK:
        run_cmd(s, &p, neg);
        break;
    case P_AMBIG:
        outf(s, "%% Ambiguous command:  \"%s\"\n", line);
        break;
    case P_INCOMPLETE:
        out(s, "% Incomplete command.\n\n");
        break;
    default:
        if ((s->mode == M_USER || s->mode == M_PRIV) && p.bad_tok == 0 && k.n == 1)
            unknown_host(s, k.t[0]);
        else
            caret(s, p.caret);
        break;
    }
    parse_free(&p);
    toks_free(&k);
    g_line = saved_line;
}

/* --- ? and Tab ---------------------------------------------------------------------- */

typedef struct {
    const char *word;
    const char *help;
} HelpItem;

static int cmp_help(const void *a, const void *b)
{
    const HelpItem *x = a, *y = b;
    int px = is_param(x->word), py = is_param(y->word);
    if (px != py)
        return py - px;
    if (!strcmp(x->word, "<cr>"))
        return 1;
    if (!strcmp(y->word, "<cr>"))
        return -1;
    return strcasecmp(x->word, y->word);
}

/* the words that could come next, in the current mode (and config's) */
static int next_words(Session *s, Toks *k, int upto, int mode, int neg, int from, HelpItem *items, int max,
                      int *status, int *caret_off)
{
    Parse p;
    parse(s, k, from, upto, mode, neg, &p, 1);
    /* the whole words must all match: parse treats upto < n as "more to come" */
    int n = 0;
    *status = p.status;
    *caret_off = p.caret;
    if (p.status == P_AMBIG || (p.status == P_INVALID && !p.nalive)) {
        parse_free(&p);
        return -1;
    }
    for (int a = 0; a < p.nalive; a++) {
        Cand *c = &p.alive[a];
        if (c->ii > upto)
            continue;           /* "interface gi" waiting for the number */
        const char *w = c->ti < SYN[c->ci].n ? SYN[c->ci].t[c->ti] : "<cr>";
        const char *h = c->ti < SYN[c->ci].n ? SYN[c->ci].h[c->ti] : "";
        if (ALL[c->ci].flags & F_HIDDEN)
            continue;
        if (!strcmp(w, "IF") || !strcmp(w, "IFNEW") || !strcmp(w, "IFRANGE")) {
            /* the interface types this device has */
            for (int t = 0; t < NIFTYPES && n < max; t++) {
                if (!dev_has_type(s->dev, t))
                    continue;
                int dup = 0;
                for (int q = 0; q < n; q++)
                    if (!strcmp(items[q].word, IFTYPES[t]))
                        dup = 1;
                if (dup)
                    continue;
                static const char *ifh[] = { "GigabitEthernet IEEE 802.3z", "FastEthernet IEEE 802.3",
                                             "Catalyst Vlans", "Loopback interface", "IEEE 802.3",
                                             "Ethernet Channel of interfaces" };
                items[n].word = IFTYPES[t];
                items[n].help = ifh[t];
                n++;
            }
            if (!strcmp(w, "IFRANGE") && n < max) {
                items[n].word = "macro";
                items[n].help = "Use a defined macro";
                n++;
            }
            continue;
        }
        int dup = 0;
        for (int q = 0; q < n; q++)
            if (!strcmp(items[q].word, w))
                dup = 1;
        if (!dup && n < max) {
            items[n].word = w;
            items[n].help = h;
            n++;
        }
    }
    parse_free(&p);
    if (upto == from && !neg && mode >= M_CONFIG && n < max) {
        items[n].word = "no";
        items[n].help = "Negate a command or set its defaults";
        n++;
    }
    return n;
}

static void show_help(Session *s)
{
    char line[512];
    snprintf(line, sizeof line, "%.*s", s->len, s->line);
    Toks k;
    tokenize(line, &k);
    int partial = k.n && !k.trailing_space;
    int upto = partial ? k.n - 1 : k.n;
    int neg = 0, from = 0;
    if (is_config_mode(s->mode) && k.n && !strcasecmp(k.t[0], "no") && (upto >= 1)) {
        neg = 1;
        from = 1;
    }
    /* "do" in config: help is for exec */
    int mode = s->mode;
    if (is_config_mode(mode) && upto >= 1 && !strcasecmp(k.t[0], "do")) {
        mode = M_PRIV;
        from = 1;
    }
    HelpItem items[300];
    int st, co;
    int n = next_words(s, &k, upto, mode, neg, from, items, 300, &st, &co);
    if (n <= 0 && mode >= M_IF && st != P_AMBIG) {
        int n2 = next_words(s, &k, upto, M_CONFIG, neg, from, items, 300, &st, &co);
        if (n2 > 0)
            n = n2;
    } else if (n > 0 && mode >= M_IF && !partial && upto == from) {
        /* a submode's ? lists its own commands only */
    }
    sess_out(s, "?\n");
    s->base = 0;
    if (n < 0 || (n == 0 && !partial)) {
        if (st == P_AMBIG)
            outf(s, "%% Ambiguous command:  \"%s\"\n", line);
        else if (upto == from)
            out(s, "% Unrecognized command\n");
        else
            caret(s, co < 0 ? 0 : co);
    } else if (partial) {
        const char *pre = k.t[k.n - 1];
        HelpItem m[300];
        int nm = 0;
        for (int i = 0; i < n; i++)
            if (!is_param(items[i].word) && strcmp(items[i].word, "<cr>") &&
                !strncasecmp(items[i].word, pre, strlen(pre)))
                m[nm++] = items[i];
        if (!nm) {
            if (upto == from)
                out(s, "% Unrecognized command\n");
            else
                caret(s, k.start[k.n - 1]);
        } else {
            qsort(m, (size_t)nm, sizeof *m, cmp_help);
            int col = 0;
            for (int i = 0; i < nm; i++) {
                int w = (int)strlen(m[i].word) + 2;
                if (col && col + w > 79) {
                    out(s, "\n");
                    col = 0;
                }
                outf(s, "%s  ", m[i].word);
                col += w;
            }
            out(s, "\n\n");
        }
    } else {
        qsort(items, (size_t)n, sizeof *items, cmp_help);
        int w = 0;
        for (int i = 0; i < n; i++)
            if ((int)strlen(items[i].word) > w)
                w = (int)strlen(items[i].word);
        for (int i = 0; i < n; i++) {
            if (!strcmp(items[i].word, "<cr>"))
                outf(s, "  <cr>\n");
            else
                outf(s, "  %-*s  %s\n", w, items[i].word, items[i].help);
        }
        out(s, "\n");
    }
    toks_free(&k);
    flush_cmdout(s);
    if (!s->more) {
        cli_prompt(s);
        char tmp[512];
        snprintf(tmp, sizeof tmp, "%.*s", s->len, s->line);
        sess_out(s, tmp);
        s->pos = s->len;
    }
}

static void tab_complete(Session *s)
{
    char line[512];
    snprintf(line, sizeof line, "%.*s", s->len, s->line);
    Toks k;
    tokenize(line, &k);
    if (!k.n || k.trailing_space) {
        toks_free(&k);
        return;
    }
    int neg = 0, from = 0, mode = s->mode;
    if (is_config_mode(mode) && k.n > 1 && !strcasecmp(k.t[0], "no")) {
        neg = 1;
        from = 1;
    }
    if (is_config_mode(mode) && k.n > 1 && !strcasecmp(k.t[0], "do")) {
        mode = M_PRIV;
        from = 1;
    }
    HelpItem items[300];
    int st, co;
    const char *pre = k.t[k.n - 1];
    int n = next_words(s, &k, k.n - 1, mode, neg, from, items, 300, &st, &co);
    int any = 0;
    for (int i = 0; i < n; i++)
        if (!strncasecmp(items[i].word, pre, strlen(pre)))
            any = 1;
    if (!any && mode >= M_IF)
        n = next_words(s, &k, k.n - 1, M_CONFIG, neg, from, items, 300, &st, &co);
    const char *hit = NULL;
    int nh = 0;
    for (int i = 0; i < n; i++) {
        if (is_param(items[i].word) || !strcmp(items[i].word, "<cr>"))
            continue;
        if (!strncasecmp(items[i].word, pre, strlen(pre))) {
            if (!strcasecmp(items[i].word, pre)) {
                hit = items[i].word;
                nh = 1;
                break;
            }
            hit = items[i].word;
            nh++;
        }
    }
    if (nh == 1) {
        /* replace the partial word */
        int st0 = k.start[k.n - 1];
        char nl[512];
        snprintf(nl, sizeof nl, "%.*s%s ", st0, line, hit);
        /* erase what is on screen and type the new line */
        Buf b = {0};
        for (int i = s->pos; i > st0; i--)
            buf_adds(&b, "\b");
        buf_adds(&b, nl + st0);
        sess_out(s, b.s);
        buf_free(&b);
        snprintf(s->line, sizeof s->line, "%s", nl);
        s->len = s->pos = (int)strlen(nl);
    }
    /* no unique word: IOS leaves the line as it is */
    toks_free(&k);
}

/* --- the console line editor ----------------------------------------------------------- */

static void hist_add(Session *s, const char *line)
{
    if (!*line)
        return;
    if (s->nhist && !strcmp(s->hist[s->nhist - 1], line))
        return;
    if (s->nhist == 20) {
        free(s->hist[0]);
        memmove(s->hist, s->hist + 1, 19 * sizeof *s->hist);
        s->nhist--;
    }
    s->hist[s->nhist++] = xstrdup(line);
}

static void set_line(Session *s, const char *text)
{
    Buf b = {0};
    for (int i = 0; i < s->pos; i++)
        buf_adds(&b, "\b");
    for (int i = 0; i < s->len; i++)
        buf_adds(&b, " ");
    for (int i = 0; i < s->len; i++)
        buf_adds(&b, "\b");
    snprintf(s->line, sizeof s->line, "%s", text);
    s->len = s->pos = (int)strlen(s->line);
    buf_adds(&b, s->line);
    sess_out(s, b.s);
    buf_free(&b);
}

/* draw from pos to the end, then put the cursor back at pos */
static void redraw_tail(Session *s, int extra_blank)
{
    Buf b = {0};
    buf_add(&b, s->line + s->pos, (size_t)(s->len - s->pos));
    for (int i = 0; i < extra_blank; i++)
        buf_adds(&b, " ");
    for (int i = 0; i < s->len - s->pos + extra_blank; i++)
        buf_adds(&b, "\b");
    sess_out(s, b.s);
    buf_free(&b);
}

static int quiet_ask(int a)
{
    return a == ASK_PASSWORD_ENABLE || a == ASK_PASSWORD_LOGIN || a == ASK_VTY_PASS || a == ASK_SSH_PASS ||
           a == ASK_XF_PASS || a == ASK_XF_PCPASS;
}

void cli_answer(Session *s, const char *answer);    /* cmds.c */
void cli_login_answer(Session *s, const char *answer);

/* "show ... | include|exclude|begin|section REGEX": IOS's output filters.
 * Returns the filter (0 none, 'i', 'e', 'b', 's') and splits the line. */
static int pipe_filter(const char *line, char *cmd, size_t cn, char *re, size_t rn)
{
    const char *bar = strchr(line, '|');
    if (!bar)
        return 0;
    const char *k = bar + 1;
    while (*k == ' ')
        k++;
    const char *ke = k;
    while (*ke && *ke != ' ')
        ke++;
    size_t kl = (size_t)(ke - k);
    static const char *const names[] = { "include", "exclude", "begin", "section" };
    int f = 0;
    for (int i = 0; i < 4 && kl; i++)
        if (strncasecmp(k, names[i], kl) == 0 && kl <= strlen(names[i])) {
            if (f)          /* "e" alone is exclude; nothing else is two-way */
                return 0;
            f = "iebs"[i];
        }
    if (!f)
        return 0;
    const char *r = *ke ? ke + 1 : ke;
    size_t n = (size_t)(bar - line);
    while (n && line[n - 1] == ' ')
        n--;
    snprintf(cmd, cn, "%.*s", (int)n, line);
    snprintf(re, rn, "%s", r);
    return f;
}

static void filter_cmdout(Session *s, int f, const char *re)
{
    regex_t rx;
    if (regcomp(&rx, re, REG_EXTENDED | REG_NOSUB) != 0) {
        buf_free(&s->cmdout);
        out(s, "% Invalid regular expression\n");
        return;
    }
    char *all = xstrdup(s->cmdout.s ? s->cmdout.s : "");
    buf_free(&s->cmdout);
    Buf b = {0};
    int on = 0;                 /* begin: from the first match; section: in one */
    for (char *ln = all, *nl; *ln; ln = nl) {
        nl = strchr(ln, '\n');
        nl = nl ? nl + 1 : ln + strlen(ln);
        char save = *nl;
        *nl = '\0';
        char text[1024];
        snprintf(text, sizeof text, "%s", ln);
        text[strcspn(text, "\n")] = '\0';
        int m = regexec(&rx, text, 0, NULL, 0) == 0;
        int keep;
        if (f == 'i')
            keep = m;
        else if (f == 'e')
            keep = !m;
        else if (f == 'b')
            keep = on = on || m;
        else {
            if (text[0] != ' ')
                on = m;
            keep = on;
        }
        if (keep)
            buf_adds(&b, ln);
        *nl = save;
    }
    free(all);
    regfree(&rx);
    if (b.s)
        buf_adds(&s->cmdout, b.s);
    buf_free(&b);
}

/* One line at an IOS prompt, with an output filter if it has one. */
void cli_exec_line(Session *s, const char *line)
{
    char cmd[512], re[256];
    int f;
    if ((f = pipe_filter(line, cmd, sizeof cmd, re, sizeof re)) != 0) {
        const char *w = cmd;
        while (*w == ' ')
            w++;
        if (strncasecmp(w, "sh", 2) != 0 && strncasecmp(w, "do sh", 5) != 0) {
            cli_exec(s, line, 0);           /* IOS filters show output only */
        } else {
            buf_free(&s->cmdout);
            cli_exec(s, cmd, 0);
            filter_cmdout(s, f, re);
        }
    } else {
        cli_exec(s, line, 0);
    }
}

void cli_run_line(Session *s, const char *line)
{
    if (s->asking)
        cli_answer(s, line);
    else if (s->pc)
        pc_run_line(s, line);
    else
        cli_exec_line(s, line);
    flush_cmdout(s);
}

static void enter(Session *s)
{
    s->line[s->len] = '\0';
    char line[512];
    snprintf(line, sizeof line, "%s", s->line);
    sess_out(s, "\n");
    int asking = s->asking;
    s->len = s->pos = 0;
    s->line[0] = '\0';
    s->hist_at = s->nhist;
    if (!asking && !s->pc)
        hist_add(s, line);
    if (!asking && s->pc && *line)
        hist_add(s, line);
    cli_run_line(s, line);
    if (s->closing || s->waiting_return)
        return;
    if (!s->asking && !s->more)
        cli_prompt(s);
}

static void more_key(Session *s, unsigned char c)
{
    sess_out(s, "\b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b");
    if (c == ' ') {
        page(s, s->term_length - 1);
    } else if (c == '\r' || c == '\n') {
        page(s, 1);
    } else {
        buf_free(&s->pending);
        s->more = 0;
    }
    if (!s->more)
        cli_prompt(s);
}

void cli_key(Session *s, unsigned char c)
{
    if (s->waiting_return) {
        if (c == '\r' || c == '\n') {
            s->waiting_return = 0;
            cli_begin(s);
        }
        return;
    }
    if (s->more) {
        more_key(s, c);
        return;
    }
    /* escape sequences: arrows */
    if (s->esc) {
        if (s->esc == 1) {
            s->esc = c == '[' || c == 'O' ? 2 : 0;
            return;
        }
        s->esc = 0;
        if (c == 'A')
            c = 0x10;
        else if (c == 'B')
            c = 0x0e;
        else if (c == 'C')
            c = 0x06;
        else if (c == 'D')
            c = 0x02;
        else
            return;
    }
    if (c == 0x1b) {
        s->esc = 1;
        return;
    }
    if (c == '\n' && s->escbuf[0] == '\r') {
        s->escbuf[0] = 0;       /* the \n of \r\n */
        return;
    }
    s->escbuf[0] = (char)c;
    if (c == '\r' || c == '\n') {
        enter(s);
        return;
    }
    if (s->asking && quiet_ask(s->asking)) {
        if (c == 0x7f || c == 0x08) {
            if (s->len)
                s->len--;
        } else if (c >= 0x20 && s->len < (int)sizeof s->line - 1) {
            s->line[s->len++] = (char)c;
        }
        s->pos = s->len;
        return;
    }
    switch (c) {
    case 0x01:      /* ^A */
        while (s->pos) {
            sess_out(s, "\b");
            s->pos--;
        }
        return;
    case 0x05:      /* ^E */
        if (s->pos < s->len) {
            char tmp[512];
            snprintf(tmp, sizeof tmp, "%.*s", s->len - s->pos, s->line + s->pos);
            sess_out(s, tmp);
            s->pos = s->len;
        }
        return;
    case 0x02:      /* ^B, left */
        if (s->pos) {
            sess_out(s, "\b");
            s->pos--;
        }
        return;
    case 0x06:      /* ^F, right */
        if (s->pos < s->len) {
            char ch[2] = { s->line[s->pos], 0 };
            sess_out(s, ch);
            s->pos++;
        }
        return;
    case 0x10:      /* ^P, up */
        if (s->hist_at > 0) {
            s->hist_at--;
            set_line(s, s->hist[s->hist_at]);
        }
        return;
    case 0x0e:      /* ^N, down */
        if (s->hist_at < s->nhist) {
            s->hist_at++;
            set_line(s, s->hist_at < s->nhist ? s->hist[s->hist_at] : "");
        }
        return;
    case 0x7f:
    case 0x08:
        if (s->pos) {
            memmove(s->line + s->pos - 1, s->line + s->pos, (size_t)(s->len - s->pos));
            s->pos--;
            s->len--;
            sess_out(s, "\b");
            redraw_tail(s, 1);
        }
        return;
    case 0x04:      /* ^D: delete under the cursor */
        if (s->pos < s->len) {
            memmove(s->line + s->pos, s->line + s->pos + 1, (size_t)(s->len - s->pos - 1));
            s->len--;
            redraw_tail(s, 1);
        }
        return;
    case 0x15:      /* ^U */
    case 0x18:      /* ^X */
    {
        int was = s->len;
        Buf b = {0};
        for (int i = 0; i < s->pos; i++)
            buf_adds(&b, "\b");
        memmove(s->line, s->line + s->pos, (size_t)(s->len - s->pos));
        s->len -= s->pos;
        s->pos = 0;
        buf_add(&b, s->line, (size_t)s->len);
        for (int i = s->len; i < was; i++)
            buf_adds(&b, " ");
        for (int i = 0; i < was; i++)
            buf_adds(&b, "\b");
        sess_out(s, b.s);
        buf_free(&b);
        return;
    }
    case 0x17:      /* ^W: the word before the cursor */
    {
        int p = s->pos;
        while (p && s->line[p - 1] == ' ')
            p--;
        while (p && s->line[p - 1] != ' ')
            p--;
        int gone = s->pos - p;
        if (!gone)
            return;
        memmove(s->line + p, s->line + s->pos, (size_t)(s->len - s->pos));
        Buf b = {0};
        for (int i = 0; i < gone; i++)
            buf_adds(&b, "\b");
        sess_out(s, b.s);
        buf_free(&b);
        s->pos = p;
        s->len -= gone;
        redraw_tail(s, gone);
        return;
    }
    case 0x0b:      /* ^K */
    {
        int gone = s->len - s->pos;
        s->len = s->pos;
        redraw_tail(s, gone);
        return;
    }
    case 0x03:      /* ^C */
        if (s->asking) {
            s->asking = 0;
            s->rdev = NULL;
            sess_out(s, "\n");
            cli_prompt(s);
            return;
        }
        if (is_config_mode(s->mode)) {
            sess_out(s, "^C\n");
            s->mode = M_PRIV;
            s->len = s->pos = 0;
            cli_prompt(s);
        }
        return;
    case 0x1a:      /* ^Z */
        if (is_config_mode(s->mode)) {
            sess_out(s, "^Z\n");
            s->mode = M_PRIV;
            s->len = s->pos = 0;
            dev_log_later(s->dev, 300, "%%SYS-5-CONFIG_I: Configured from console by console");
            cli_prompt(s);
        }
        return;
    case '\t':
        if (!s->asking && !s->pc)
            tab_complete(s);
        return;
    case '?':
        if (!s->asking && !s->pc) {
            show_help(s);
            return;
        }
        break;
    }
    if (c < 0x20 || s->len >= (int)sizeof s->line - 2)
        return;
    memmove(s->line + s->pos + 1, s->line + s->pos, (size_t)(s->len - s->pos));
    s->line[s->pos] = (char)c;
    s->len++;
    char ch[2] = { (char)c, 0 };
    sess_out(s, ch);
    s->pos++;
    if (s->pos < s->len)
        redraw_tail(s, 0);
}

/* After RETURN: the banner, a login if the line asks for one, a prompt. */
void cli_begin(Session *s)
{
    if (s->pc) {
        pc_begin(s);
        return;
    }
    Device *d = s->dev;
    s->mode = M_USER;
    sess_out(s, "\n");
    if (d->banner_motd)
        sess_printf(s, "%s\n", d->banner_motd);
    if (d->con.login && d->con.password) {
        sess_out(s, "\n\nUser Access Verification\n\n");
        s->pw_tries = 0;
        ask(s, ASK_PASSWORD_LOGIN, "Password: ");
        flush_cmdout(s);
        return;
    }
    s->logged_in = 1;
    cli_prompt(s);
    flush_cmdout(s);
}

/* config text, as typed in global configuration mode (startup, lab files) */
extern int net_quiet;

void cli_apply_config(Device *d, const char *text)
{
    int quiet = net_quiet;
    net_quiet = 1;
    Session s;
    memset(&s, 0, sizeof s);
    s.fd = -1;
    s.dev = d;
    s.mode = M_CONFIG;
    s.script = 2;           /* quiet: no messages, no output */
    char *copy = xstrdup(text);
    for (char *line = copy, *next; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next)
            *next++ = '\0';
        size_t l = strlen(line);
        if (l && line[l - 1] == '\r')
            line[--l] = '\0';
        char *p = line;
        while (*p == ' ')
            p++;
        if (s.asking) {
            cli_answer(&s, line);
            buf_free(&s.cmdout);
            continue;
        }
        if (!*p || *p == '!')
            continue;
        /* a submode ends when a line is not indented */
        if (line == p && s.mode != M_CONFIG)
            s.mode = M_CONFIG;
        if (!strcmp(p, "end"))
            break;
        cli_exec(&s, p, 0);
        buf_free(&s.cmdout);
    }
    free(copy);
    buf_free(&s.out);
    buf_free(&s.pending);
    for (int i = 0; i < d->nif; i++)
        if (d->ifs[i].ip_set == 1)
            d->ifs[i].ip_set = 2;
    net_quiet = quiet;
}

const char *mode_header(int mode)
{
    (void)mode;
    return "";
}

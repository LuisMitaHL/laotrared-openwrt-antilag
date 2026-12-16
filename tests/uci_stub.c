#include "uci.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_OPTS 256
#define MAX_LIST 512
#define MAX_STR  256

struct uci_section {
    char name[64];
};

struct uci_package {
    struct uci_section sec;
};

struct uci_context {
    int dummy;
};

static struct uci_option opts[MAX_OPTS];
static char opt_names[MAX_OPTS][64];
static char str_vals[MAX_OPTS][512];
static int n_opts;

static struct uci_element elems[MAX_LIST];
static char elem_names[MAX_LIST][128];
static int n_elems;

static struct uci_package pkg;
static char section_name[64] = "wan";
static int missing_section;

void uci_test_reset(void)
{
    memset(opts, 0, sizeof(opts));
    memset(opt_names, 0, sizeof(opt_names));
    memset(str_vals, 0, sizeof(str_vals));
    memset(elems, 0, sizeof(elems));
    memset(elem_names, 0, sizeof(elem_names));
    n_opts = 0;
    n_elems = 0;
    missing_section = 0;
    snprintf(section_name, sizeof(section_name), "%s", "wan");
}

void uci_test_set_section(const char *name)
{
    snprintf(section_name, sizeof(section_name), "%s", name);
}

void uci_test_set_missing_section(int missing)
{
    missing_section = missing;
}

static int find_opt(const char *name)
{
    for (int i = 0; i < n_opts; i++)
        if (strcmp(opt_names[i], name) == 0)
            return i;
    return -1;
}

void uci_test_set_string(const char *name, const char *value)
{
    int idx = find_opt(name);
    if (idx < 0) {
        if (n_opts >= MAX_OPTS)
            abort();
        idx = n_opts++;
        snprintf(opt_names[idx], sizeof(opt_names[idx]), "%s", name);
    }
    opts[idx].type = UCI_TYPE_STRING;
    opts[idx].v.list.head = NULL;
    snprintf(str_vals[idx], sizeof(str_vals[idx]), "%s", value);
    opts[idx].v.string = str_vals[idx];
}

void uci_test_add_list(const char *name, const char *value)
{
    int idx = find_opt(name);
    if (idx < 0) {
        if (n_opts >= MAX_OPTS)
            abort();
        idx = n_opts++;
        snprintf(opt_names[idx], sizeof(opt_names[idx]), "%s", name);
        opts[idx].type = UCI_TYPE_LIST;
        opts[idx].v.list.head = NULL;
    }
    if (opts[idx].type != UCI_TYPE_LIST || n_elems >= MAX_LIST)
        abort();
    struct uci_element *e = &elems[n_elems];
    snprintf(elem_names[n_elems], sizeof(elem_names[n_elems]), "%s", value);
    e->name = elem_names[n_elems];
    e->next = NULL;
    n_elems++;

    if (!opts[idx].v.list.head) {
        opts[idx].v.list.head = e;
    } else {
        struct uci_element *tail = opts[idx].v.list.head;
        while (tail->next)
            tail = tail->next;
        tail->next = e;
    }
}

struct uci_context *uci_alloc_context(void)
{
    return calloc(1, sizeof(struct uci_context));
}

void uci_free_context(struct uci_context *ctx)
{
    free(ctx);
}

int uci_load(struct uci_context *ctx, const char *package,
             struct uci_package **out)
{
    (void)ctx;
    (void)package;
    snprintf(pkg.sec.name, sizeof(pkg.sec.name), "%s", section_name);
    *out = &pkg;
    return UCI_OK;
}

void uci_unload(struct uci_context *ctx, struct uci_package *p)
{
    (void)ctx;
    (void)p;
}

struct uci_section *uci_lookup_section(struct uci_context *ctx,
                                       struct uci_package *p,
                                       const char *section)
{
    (void)ctx;
    (void)p;
    if (missing_section || strcmp(section, section_name) != 0)
        return NULL;
    return &pkg.sec;
}

struct uci_option *uci_lookup_option(struct uci_context *ctx,
                                     struct uci_section *sec,
                                     const char *name)
{
    (void)ctx;
    if (!sec)
        return NULL;
    int idx = find_opt(name);
    return idx < 0 ? NULL : &opts[idx];
}

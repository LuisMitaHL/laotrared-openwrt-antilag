#ifndef UCI_STUB_H
#define UCI_STUB_H

#include <stddef.h>

enum uci_option_type {
    UCI_TYPE_STRING = 0,
    UCI_TYPE_LIST = 1,
};

struct uci_element {
    struct uci_element *next;
    char *name;
};

struct uci_list {
    struct uci_element *head;
};

struct uci_option {
    enum uci_option_type type;
    union {
        char *string;
        struct uci_list list;
    } v;
};

struct uci_section;
struct uci_package;
struct uci_context;

#define UCI_OK 0

#define uci_foreach_element(list, e) \
    for ((e) = (list)->head; (e); (e) = (e)->next)

struct uci_context *uci_alloc_context(void);
void uci_free_context(struct uci_context *ctx);
int uci_load(struct uci_context *ctx, const char *package,
             struct uci_package **pkg);
void uci_unload(struct uci_context *ctx, struct uci_package *pkg);
struct uci_section *uci_lookup_section(struct uci_context *ctx,
                                       struct uci_package *pkg,
                                       const char *section);
struct uci_option *uci_lookup_option(struct uci_context *ctx,
                                     struct uci_section *sec,
                                     const char *name);

/* Test helpers */
void uci_test_reset(void);
void uci_test_set_section(const char *name);
void uci_test_set_string(const char *name, const char *value);
void uci_test_add_list(const char *name, const char *value);
void uci_test_set_missing_section(int missing);

#endif

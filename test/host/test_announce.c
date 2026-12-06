/* Host tests for components/voice/announce.c (alarm sentences, rule 8).
 * With -DWITH_LEX (voice parts fetched), every sentence the table can produce
 * also goes through the voice's dictionary: an unknown word fails the test. */
#include <stdio.h>
#include <string.h>
#include "announce.h"
#include "announce_table.h"
#ifdef WITH_LEX
#include "nano_lex_g2p.h"
#endif

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

static int printable(const char *s)
{
    for (; *s; s++) if ((unsigned char)*s < 0x20 || (unsigned char)*s > 0x7e || *s == '{' || *s == '}') return 0;
    return 1;
}

static void words_eq(unsigned n, const char *want)
{
    char b[96];
    announce_number_words(n, b, sizeof(b));
    if (strcmp(b, want) != 0) printf("  %u -> '%s' (want '%s')\n", n, b, want);
    CHECK(strcmp(b, want) == 0);
}

#ifdef WITH_LEX
static int lex_bad;
static void lex(const char *s)
{
    int32_t ids[NANO_LEX_MAX_TOKENS];
    const int n = nano_lex_g2p_text_to_ids(s, ids, NANO_LEX_MAX_TOKENS);
    nano_lex_g2p_stats_t st;
    nano_lex_g2p_get_stats(&st);
    if (n <= 2 || st.oov_words != 0) {
        lex_bad++;
        printf("  voice: %u unknown word(s) in: %s\n", st.oov_words, s);
    }
}
#endif

int main(void)
{
    words_eq(0, "zero");
    words_eq(1, "one");
    words_eq(13, "thirteen");
    words_eq(20, "twenty");
    words_eq(66, "sixty six");
    words_eq(100, "one hundred");
    words_eq(105, "one hundred five");
    words_eq(254, "two hundred fifty four");
    words_eq(1000, "one thousand");
    words_eq(4321, "four thousand three hundred twenty one");
    words_eq(999999, "nine hundred ninety nine thousand nine hundred ninety nine");
    words_eq(4000000000u, "nine hundred ninety nine thousand nine hundred ninety nine");
    char tiny[4];
    CHECK(announce_number_words(66, tiny, sizeof(tiny)) == 0 && tiny[0] == '\0');

    char out[ANNOUNCE_TEXT_MAX + 1];
    announce_vars_t v = { .kind = ANNOUNCE_LOGIN, .service = "telnet", .has_ip = true,
                          .ip = { 192, 168, 1, 66 }, .device_class = -1, .count = 3 };
    CHECK(announce_build(&v, out, sizeof(out)) > 0);
    CHECK(strstr(out, "sixty six") != NULL && strstr(out, "Telnet") != NULL && printable(out));
    CHECK(strstr(out, "192") == NULL);

    v.device_class = 5;    /* computer */
    CHECK(announce_build(&v, out, sizeof(out)) > 0 && strstr(out, "computer") != NULL);
    v.device_class = 0;    /* unknown: default sentence */
    CHECK(announce_build(&v, out, sizeof(out)) > 0 && strstr(out, "A device") != NULL);
    v.device_class = 99;
    CHECK(announce_build(&v, out, sizeof(out)) > 0 && printable(out));

    /* Rule 8: a service id that isn't in the table is never spoken. */
    strcpy(v.service, "<script>");
    CHECK(announce_build(&v, out, sizeof(out)) > 0 && strstr(out, "script") == NULL &&
          strstr(out, ANNOUNCE_SERVICE_FALLBACK) != NULL);
    memset(v.service, 'A', sizeof(v.service));          /* unterminated */
    CHECK(announce_build(&v, out, sizeof(out)) > 0 && strstr(out, "AAAA") == NULL);

    /* Vendor (rule 8): only an exact match in our table is spoken, and only
     * with a device type. */
    announce_vars_t w = { .kind = ANNOUNCE_IDENTIFIED, .has_ip = true, .ip = { 10, 0, 0, 7 },
                          .device_class = -1, .vendor = "Samsung" };
    CHECK(announce_build(&w, out, sizeof(out)) == 0 && out[0] == '\0');   /* no type: no update */
    w.device_class = 4;    /* phone_tablet */
    const char *samsung = NULL;
    for (size_t i = 0; i < ANNOUNCE_N_VENDORS; i++)
        if (strcmp(ANNOUNCE_VENDORS[i].id, "Samsung") == 0) samsung = ANNOUNCE_VENDORS[i].spoken;
    char want[96];
    snprintf(want, sizeof(want), "%s phone or tablet", samsung ? samsung : "?");
    CHECK(samsung != NULL && announce_build(&w, out, sizeof(out)) > 0 && strstr(out, want) != NULL &&
          strstr(out, "seven") != NULL);
    snprintf(w.vendor, sizeof(w.vendor), "Apple");
    CHECK(announce_build(&w, out, sizeof(out)) > 0 && strstr(out, "an Apple phone or tablet") != NULL);
    snprintf(w.vendor, sizeof(w.vendor), "samsung");                   /* not exact */
    CHECK(announce_build(&w, out, sizeof(out)) > 0 && strstr(out, "sung") == NULL &&
          strstr(out, "a phone or tablet") != NULL);
    snprintf(w.vendor, sizeof(w.vendor), "Samsung Electronics <b>");   /* device text */
    CHECK(announce_build(&w, out, sizeof(out)) > 0 && strstr(out, "Electronics") == NULL && printable(out));
    memset(w.vendor, 'S', sizeof(w.vendor));                           /* unterminated */
    CHECK(announce_build(&w, out, sizeof(out)) > 0 && strstr(out, "SSS") == NULL);
    w.vendor[0] = '\0';
    CHECK(announce_build(&w, out, sizeof(out)) > 0 && strstr(out, "Update") != NULL);
    w.has_ip = false;
    CHECK(announce_build(&w, out, sizeof(out)) == 0);
    /* An alarm with a vendor but no type: the default sentence, no vendor. */
    announce_vars_t x0 = { .kind = ANNOUNCE_SCAN, .service = "ssh", .has_ip = true, .device_class = -1,
                           .vendor = "Samsung" };
    CHECK(announce_build(&x0, out, sizeof(out)) > 0 && strstr(out, "sung") == NULL);
    x0.device_class = 4;
    CHECK(announce_build(&x0, out, sizeof(out)) > 0 && strstr(out, want) != NULL);

    /* The suffix: fixed, printable, short. */
    const char *suf = announce_suffix();
    CHECK(suf == NULL || (strlen(suf) <= ANNOUNCE_SUFFIX_MAX && printable(suf)));
#ifdef WITH_LEX
    if (suf != NULL) lex(suf);
#endif

    /* ARP spoof without an address; login without an address is refused. */
    announce_vars_t a = { .kind = ANNOUNCE_ARP_SPOOF, .device_class = -1 };
    CHECK(announce_build(&a, out, sizeof(out)) > 0 && strstr(out, "router") != NULL);
    a.kind = ANNOUNCE_SESSION_SPOOF;
    CHECK(announce_build(&a, out, sizeof(out)) > 0 && strstr(out, "dashboard") != NULL && strstr(out, "router") == NULL);
    a.kind = ANNOUNCE_LOGIN;
    CHECK(announce_build(&a, out, sizeof(out)) == 0 && out[0] == '\0');
    a.kind = 9;
    CHECK(announce_build(&a, out, sizeof(out)) == 0);
    CHECK(announce_build(NULL, out, sizeof(out)) == 0);
    CHECK(announce_build(&v, out, 10) == 0 && out[0] == '\0');

    /* Every sentence the table can produce: fits, printable, no braces left. */
    unsigned n = 0;
    const char *svcs[sizeof(ANNOUNCE_SERVICES) / sizeof(ANNOUNCE_SERVICES[0]) + 1];
    size_t ns = 0;
    for (; ns < sizeof(ANNOUNCE_SERVICES) / sizeof(ANNOUNCE_SERVICES[0]); ns++) svcs[ns] = ANNOUNCE_SERVICES[ns].id;
    svcs[ns++] = "unknown-svc";
    static const uint8_t last[] = { 0, 1, 19, 66, 100, 177, 255 };
    /* Vendors: none, every one in the table, one that isn't. */
    const char *vens[ANNOUNCE_N_VENDORS + 2];
    size_t nv = 0;
    vens[nv++] = "";
    for (size_t i = 0; i < ANNOUNCE_N_VENDORS; i++) vens[nv++] = ANNOUNCE_VENDORS[i].id;
    vens[nv++] = "Evil Corp";
    for (uint8_t k = 0; k <= ANNOUNCE_TEST; k++)
        for (size_t s = 0; s < ns; s++)
            for (int c = -1; c < ANNOUNCE_N_CLASSES; c++)
                for (size_t vi = 0; vi < (s == 0 ? nv : 2); vi++)      /* every vendor with one service */
                    for (size_t l = 0; l < sizeof(last); l++)
                        for (int ip = 0; ip < 2; ip++) {
                            announce_vars_t x = { .kind = k, .has_ip = ip, .ip = { 10, 0, 0, last[l] },
                                                  .device_class = (int8_t)c, .count = 999999 };
                            snprintf(x.service, sizeof(x.service), "%s", svcs[s]);
                            snprintf(x.vendor, sizeof(x.vendor), "%s", vens[vi]);
                            const size_t len = announce_build(&x, out, sizeof(out));
                            const bool typed = c > 0 && ANNOUNCE_DEVICES[c] != NULL;
                            const bool no_ip_kind = k == ANNOUNCE_ARP_SPOOF || k == ANNOUNCE_SESSION_SPOOF || k == ANNOUNCE_TEST;
                            if ((!ip && !no_ip_kind) || (k == ANNOUNCE_IDENTIFIED && !typed) ||
                                ((k == ANNOUNCE_SESSION_SPOOF || k == ANNOUNCE_TEST) && ip)) {
                                CHECK(len == 0);
                                continue;
                            }
                            CHECK(len > 0 && len <= 160 && printable(out));
                            if (vi + 1 == nv) CHECK(strstr(out, "Evil") == NULL);
#ifdef WITH_LEX
                            if (l == 3) lex(out);
#endif
                            n++;
                        }
#ifdef WITH_LEX
    CHECK(lex_bad == 0);
    printf("test_announce: every sentence checked against the voice's dictionary\n");
#endif
    printf("test_announce: %u sentences built; %d checks, %d failures\n", n, checks, fails);
    return fails != 0;
}

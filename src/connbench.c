/* connbench: time N libpq connection establishments (TCP + optional TLS + startup + auth).
 * Usage: connbench "<conninfo>" <n> <warmup>
 * Prints one line per timed connection: elapsed nanoseconds from PQconnectdb() call until CONNECTION_OK.
 * Each connection is closed (PQfinish) outside the timed section. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <libpq-fe.h>

static long long now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s conninfo n warmup\n", argv[0]); return 2; }
    int n = atoi(argv[2]), warm = atoi(argv[3]);
    for (int i = 0; i < n + warm; i++) {
        long long t0 = now_ns();
        PGconn *c = PQconnectdb(argv[1]);
        long long t1 = now_ns();
        if (PQstatus(c) != CONNECTION_OK) {
            fprintf(stderr, "connection failed: %s", PQerrorMessage(c));
            PQfinish(c); return 1;
        }
        if (i == 0) fprintf(stderr, "ssl_in_use=%d protocol=%s cipher=%s\n", PQsslInUse(c),
                            PQsslAttribute(c, "protocol") ? PQsslAttribute(c, "protocol") : "-",
                            PQsslAttribute(c, "cipher") ? PQsslAttribute(c, "cipher") : "-");
        PQfinish(c);
        if (i >= warm) printf("%lld\n", t1 - t0);
    }
    return 0;
}

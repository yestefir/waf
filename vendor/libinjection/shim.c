#include <stddef.h>
#include "libinjection.h"

int waf_libinjection_is_sqli(const char *input, size_t length) {
    char fingerprint[8];
    injection_result_t result = libinjection_sqli(input, length, fingerprint);
    if (result == LIBINJECTION_RESULT_TRUE) {
        return 1;
    }
    if (result == LIBINJECTION_RESULT_FALSE) {
        return 0;
    }
    return -1;
}

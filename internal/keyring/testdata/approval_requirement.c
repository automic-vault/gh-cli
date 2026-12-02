#include "approval_requirement_darwin.h"
#include <assert.h>
#include <string.h>

int main(void) {
    xpc_object_t req = av_approval_requirement();
    assert(xpc_dictionary_get_count(req) == 3);
    assert(strcmp(xpc_dictionary_get_string(req, "signing-identifier"), "com.automicvault") == 0);
    assert(strcmp(xpc_dictionary_get_string(req, "team-identifier"), "ZU76A67LGU") == 0);
    assert(xpc_dictionary_get_int64(req, "validation-category") == 6);
    xpc_release(req);
}

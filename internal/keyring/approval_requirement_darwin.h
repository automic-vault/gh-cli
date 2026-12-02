#include <xpc/xpc.h>

static inline xpc_object_t av_approval_requirement(void) {
    xpc_object_t requirement = xpc_dictionary_create_empty();
    xpc_dictionary_set_string(requirement, "signing-identifier", "com.automicvault");
    xpc_dictionary_set_string(requirement, "team-identifier", "ZU76A67LGU");
    xpc_dictionary_set_int64(requirement, "validation-category", 6); // Developer ID
    return requirement;
}

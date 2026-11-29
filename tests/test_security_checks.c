#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "security_checks.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
static int failures;
#define ASSERT_TRUE(condition) do { if (!(condition)) { fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #condition); failures++; } } while (0)
static void test_secure_host_key_metadata(void)
{
    /* Arrange */
    uid_t root = 0;
    /* Act / Assert */
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFREG | 0600) == 1);
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFREG | 0400) == 1);
}
static void test_insecure_host_key_metadata(void)
{
    /* Arrange */
    uid_t root = 0;
    /* Act / Assert */
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(1000, S_IFREG | 0600) == 0);
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFREG | 0640) == 0);
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFREG | 0604) == 0);
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFREG | 0000) == 0);
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFREG | 0700) == 0);
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFLNK | 0600) == 0);
    ASSERT_TRUE(audit_ssh_host_key_metadata_secure(root, S_IFDIR | 0700) == 0);
}
int main(void)
{
    test_secure_host_key_metadata();
    test_insecure_host_key_metadata();
    if (failures != 0) {
        fprintf(stderr, "%d security-check assertion(s) failed.\n", failures);
        return EXIT_FAILURE;
    }
    puts("All security-check tests passed.");
    return EXIT_SUCCESS;
}

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "security_checks.h"
#include "security_audits.h"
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

static void test_home_and_ssh_metadata(void)
{
    /* Arrange */
    uid_t user = 1000;
    /* Act / Assert */
    ASSERT_TRUE(audit_home_directory_secure(user, user, S_IFDIR | 0750) == 1);
    ASSERT_TRUE(audit_home_directory_secure(user, user, S_IFDIR | 0755) == 0);
    ASSERT_TRUE(audit_home_directory_secure(user, user, S_IFDIR | 0770) == 0);
    ASSERT_TRUE(audit_home_directory_secure(1001, user, S_IFDIR | 0700) == 0);
    ASSERT_TRUE(audit_home_directory_secure(0, 0, S_IFDIR | 0700) == 1);
    ASSERT_TRUE(audit_home_directory_secure(0, 0, S_IFDIR | 0750) == 0);
    ASSERT_TRUE(audit_ssh_directory_secure(user, user, S_IFDIR | 0700) == 1);
    ASSERT_TRUE(audit_ssh_directory_secure(user, user, S_IFDIR | 0750) == 0);
    ASSERT_TRUE(audit_ssh_directory_secure(1001, user, S_IFDIR | 0700) == 0);
    ASSERT_TRUE(audit_ssh_directory_secure(user, user, S_IFREG | 0700) == 0);
}

static void test_owned_file_permissions(void)
{
    /* Arrange */
    uid_t user = 1000;
    /* Act / Assert */
    ASSERT_TRUE(audit_owned_file_secure(user, user, S_IFREG | 0600, 0600) == 1);
    ASSERT_TRUE(audit_owned_file_secure(user, user, S_IFREG | 0644, 0600) == 0);
    ASSERT_TRUE(audit_owned_file_secure(1001, user, S_IFREG | 0600, 0600) == 0);
    ASSERT_TRUE(audit_owned_file_secure(user, user, S_IFLNK | 0600, 0600) == 0);
    ASSERT_TRUE(audit_owned_file_secure(user, user, S_IFREG | 0644, 0644) == 1);
}

static void test_cron_and_log_metadata(void)
{
    /* Arrange */
    uid_t user = 1000;
    /* Act / Assert */
    ASSERT_TRUE(audit_cron_directory_secure(0, S_IFDIR | 0755) == 1);
    ASSERT_TRUE(audit_cron_directory_secure(0, S_IFDIR | 0775) == 0);
    ASSERT_TRUE(audit_cron_directory_secure(user, S_IFDIR | 0700) == 0);
    ASSERT_TRUE(audit_at_directory_secure(0, S_IFDIR | 0700) == 1);
    ASSERT_TRUE(audit_at_directory_secure(0, S_IFDIR | 0755) == 0);
    ASSERT_TRUE(audit_at_directory_secure(user, S_IFDIR | 0700) == 0);
    ASSERT_TRUE(audit_cron_file_secure(user, S_IFREG | 0600, user) == 1);
    ASSERT_TRUE(audit_cron_file_secure(user, S_IFREG | 0640, user) == 0);
    ASSERT_TRUE(audit_cron_file_secure(0, S_IFREG | 0600, user) == 0);
    ASSERT_TRUE(audit_cron_file_secure(0, S_IFREG | 0644, 0) == 1);
    ASSERT_TRUE(audit_cron_file_secure(0, S_IFREG | 0644, (uid_t)-1) == 0);
    ASSERT_TRUE(audit_cron_file_secure(0, S_IFREG | 0664, 0) == 0);
    ASSERT_TRUE(audit_cron_file_secure(0, S_IFREG | 0600, (uid_t)-1) == 1);
    ASSERT_TRUE(audit_cron_file_secure(0, S_IFREG | 0644, (uid_t)-1) == 0);
    ASSERT_TRUE(audit_log_file_secure(0, S_IFREG | 0640, 0640) == 1);
    ASSERT_TRUE(audit_log_file_secure(0, S_IFREG | 0660, 0640) == 0);
    ASSERT_TRUE(audit_log_file_secure(user, S_IFREG | 0600, 0600) == 0);
}

static void test_shell_policy(void)
{
    /* Arrange */
    const char *shells = "# approved shells\n/bin/sh\n/bin/bash\n/usr/bin/zsh\n";
    /* Act / Assert */
    ASSERT_TRUE(audit_shell_allowed("/bin/bash", shells) == 1);
    ASSERT_TRUE(audit_shell_allowed("/usr/bin/zsh", shells) == 1);
    ASSERT_TRUE(audit_shell_allowed("/bin/false", shells) == 1);
    ASSERT_TRUE(audit_shell_allowed("/sbin/nologin", shells) == 1);
    ASSERT_TRUE(audit_shell_allowed("/bin/csh", shells) == 0);
    ASSERT_TRUE(audit_shell_allowed(NULL, shells) == -1);
    ASSERT_TRUE(audit_shell_allowed("/bin/sh", NULL) == -1);
}

static void test_shadow_aging_policy(void)
{
    /* Arrange */
    const char *valid = "alice:$6$hash:20000:1:90:7:30::";
    /* Act / Assert */
    ASSERT_TRUE(audit_shadow_aging_secure(valid, 90, 1, 7, 20050) == 1);
    ASSERT_TRUE(audit_shadow_aging_secure("alice:$6$hash::1:90:7:30::", 90, 1, 7, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure(valid, 90, 1, 91, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure(valid, 60, 1, 7, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure(valid, 90, 2, 7, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure(valid, 90, 1, 8, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure(valid, 90, 1, 7, 20121) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure("alice:$6$hash:20000:1:-1:7:30::", 90, 1, 7, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure("alice:$6$hash:20000:1:90:7:-1::", 90, 1, 7, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure("alice:$6$hash:20000:1:90:7:30:-1:", 90, 1, 7, 20050) == 0);
    ASSERT_TRUE(audit_shadow_aging_secure("alice:$6$hash:20000:1:90:7", 90, 1, 7, 20050) == -1);
    ASSERT_TRUE(audit_shadow_aging_secure(NULL, 90, 1, 7, 20050) == -1);
}

static void test_firewall_policy_parser(void)
{
    /* Arrange */
    const char *iptables_drop = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\nCOMMIT\n";
    const char *iptables_accept = "*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n";
    const char *iptables_nat_accept = "*filter\n:INPUT DROP [0:0]\nCOMMIT\n*nat\n:INPUT ACCEPT [0:0]\nCOMMIT\n";
    const char *nft_drop = "table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n }\n}\n";
    const char *nft_compact = "table inet filter { chain input { type filter hook input priority filter; policy drop; } }";
    const char *unrelated_drop = "table inet filter {\n chain output {\n  type filter hook output priority filter; policy drop;\n }\n}\n";
    const char *mixed_families = "# IPv4\n*filter\n:INPUT DROP [0:0]\nCOMMIT\n# IPv6\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n";
    /* Act / Assert */
    ASSERT_TRUE(audit_firewall_input_protected(iptables_drop) == 1);
    ASSERT_TRUE(audit_firewall_input_protected(iptables_accept) == 0);
    ASSERT_TRUE(audit_firewall_input_protected(iptables_nat_accept) == 1);
    ASSERT_TRUE(audit_firewall_input_protected(nft_drop) == 1);
    ASSERT_TRUE(audit_firewall_input_protected(nft_compact) == 1);
    ASSERT_TRUE(audit_firewall_input_protected(unrelated_drop) == -1);
    ASSERT_TRUE(audit_firewall_input_protected(mixed_families) == 0);
    ASSERT_TRUE(audit_firewall_input_protected(NULL) == -1);
}

int main(void)
{
    test_secure_host_key_metadata();
    test_insecure_host_key_metadata();
    test_home_and_ssh_metadata();
    test_owned_file_permissions();
    test_cron_and_log_metadata();
    test_shell_policy();
    test_shadow_aging_policy();
    test_firewall_policy_parser();
    if (failures != 0) {
        fprintf(stderr, "%d security-check assertion(s) failed.\n", failures);
        return EXIT_FAILURE;
    }
    puts("All security-check tests passed.");
    return EXIT_SUCCESS;
}

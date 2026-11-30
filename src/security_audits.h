#ifndef SECURITY_AUDITS_H
#define SECURITY_AUDITS_H

#include <sys/types.h>

/* Pure metadata and policy helpers used by fixture-based audit tests. */
int audit_home_directory_secure(uid_t owner, uid_t expected_owner, mode_t mode);
int audit_ssh_directory_secure(uid_t owner, uid_t expected_owner, mode_t mode);
int audit_owned_file_secure(uid_t owner, uid_t expected_owner, mode_t mode, mode_t allowed_permissions);
int audit_cron_directory_secure(uid_t owner, mode_t mode);
int audit_at_directory_secure(uid_t owner, mode_t mode);
int audit_cron_file_secure(uid_t owner, mode_t mode, uid_t expected_owner);
int audit_log_file_secure(uid_t owner, mode_t mode, mode_t allowed_permissions);
int audit_shell_allowed(const char *shell, const char *shells_text);
int audit_shadow_aging_secure(const char *record, int max_days, int min_days,
                              int warn_days, long today);
int audit_firewall_input_protected(const char *rules);

#endif

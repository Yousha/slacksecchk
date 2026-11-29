#ifndef SECURITY_CHECKS_H
#define SECURITY_CHECKS_H
#include <sys/types.h>
/* Return 1 only for a root-owned regular private key readable only by root. */
int audit_ssh_host_key_metadata_secure(uid_t owner, mode_t mode);
/* Inspect /etc/ssh host private-key files without following symlinks. */
void check_ssh_host_key_permissions(void);
#endif

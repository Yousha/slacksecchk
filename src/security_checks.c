#define _POSIX_C_SOURCE 200809L
#include "security_checks.h"
#include "audit_utils.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#define COLOR_GREEN "\033[1;32m"
#define COLOR_YELLOW "\033[1;33m"
#define COLOR_RED "\033[1;31m"
#define COLOR_RESET "\033[0m"
#define printf audit_printf

int audit_ssh_host_key_metadata_secure(uid_t owner, mode_t mode)
{
    if (!S_ISREG(mode) || owner != 0 || (mode & 0077) != 0 ||
        (mode & S_IRUSR) == 0 ||
        (mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0)
        return 0;
    return 1;
}

static int is_host_private_key(const char *name)
{
    static const char prefix[] = "ssh_host_";
    size_t length = strlen(name);
    size_t suffix_length = sizeof("_key") - 1;
    return strncmp(name, prefix, sizeof(prefix) - 1) == 0 &&
           length > sizeof(prefix) - 1 + suffix_length &&
           strcmp(name + length - suffix_length, "_key") == 0;
}

void check_ssh_host_key_permissions(void)
{
    printf("\n[Slackware] Checking SSH host private-key permissions...\n");
    DIR *directory = opendir("/etc/ssh");
    if (directory == NULL) {
        printf(COLOR_YELLOW "  Notice: /etc/ssh cannot be inspected (errno %d).\n" COLOR_RESET, errno);
        return;
    }
    int found = 0, issues = 0, incomplete = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        if (!is_host_private_key(entry->d_name))
            continue;
        char path[4096];
        int length = snprintf(path, sizeof(path), "/etc/ssh/%s", entry->d_name);
        if (length < 0 || (size_t)length >= sizeof(path)) {
            incomplete = 1;
            continue;
        }
        struct stat metadata;
        if (lstat(path, &metadata) != 0) {
            printf(COLOR_YELLOW "  Notice: cannot inspect %s (errno %d).\n" COLOR_RESET, path, errno);
            incomplete = 1;
            errno = 0;
            continue;
        }
        found++;
        if (!audit_ssh_host_key_metadata_secure(metadata.st_uid, metadata.st_mode)) {
            printf(COLOR_RED "  FAILED! %s must be a root-owned regular file, readable only by root.\n" COLOR_RESET, path);
            issues = 1;
        } else {
            printf(COLOR_GREEN "  PASSED! %s ownership and permissions are restricted.\n" COLOR_RESET, path);
        }
        errno = 0;
    }
    if (errno != 0)
        incomplete = 1;
    if (closedir(directory) != 0)
        incomplete = 1;
    if (found == 0 && !incomplete)
        printf(COLOR_YELLOW "  Notice: no SSH host private keys were found in /etc/ssh.\n" COLOR_RESET);
    else if (incomplete)
        printf(COLOR_YELLOW "  Notice: SSH host-key inspection was incomplete.\n" COLOR_RESET);
    else if (!issues)
        printf(COLOR_GREEN "  PASSED! All discovered SSH host private keys are restricted.\n" COLOR_RESET);
}

#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "rules.h"
#include "audit_utils.h"
#include "security_audits.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define printf audit_printf
#define COLOR_GREEN "\033[1;32m"
#define COLOR_YELLOW "\033[1;33m"
#define COLOR_RED "\033[1;31m"
#define COLOR_RESET "\033[0m"

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

int audit_home_directory_secure(uid_t owner, uid_t expected_owner, mode_t mode)
{
    if (!S_ISDIR(mode) || owner != expected_owner || (mode & S_IWGRP) != 0 ||
        (mode & 0007) != 0)
        return 0;
    if (expected_owner == 0 && (mode & 0077) != 0)
        return 0;
    return 1;
}

int audit_ssh_directory_secure(uid_t owner, uid_t expected_owner, mode_t mode)
{
    return S_ISDIR(mode) && owner == expected_owner &&
           (mode & 0777) == 0700;
}

int audit_owned_file_secure(uid_t owner, uid_t expected_owner, mode_t mode,
                            mode_t allowed_permissions)
{
    return S_ISREG(mode) && owner == expected_owner &&
           (mode & 0777 & ~allowed_permissions) == 0;
}

int audit_cron_directory_secure(uid_t owner, mode_t mode)
{
    return S_ISDIR(mode) && owner == 0 && (mode & 0022) == 0;
}

int audit_at_directory_secure(uid_t owner, mode_t mode)
{
    return S_ISDIR(mode) && owner == 0 && (mode & 0777) == 0700;
}

int audit_cron_file_secure(uid_t owner, mode_t mode, uid_t expected_owner)
{
    if (!S_ISREG(mode))
        return 0;
    if (expected_owner == (uid_t)-1)
        return owner == 0 && (mode & 0077) == 0;
    if (owner != expected_owner)
        return 0;
    if (expected_owner == 0)
        return (mode & 0022) == 0;
    return (mode & 0077) == 0;
}

int audit_log_file_secure(uid_t owner, mode_t mode, mode_t allowed_permissions)
{
    return S_ISREG(mode) && owner == 0 &&
           (mode & 0777 & ~allowed_permissions) == 0;
}

int audit_shell_allowed(const char *shell, const char *shells_text)
{
    if (shell == NULL || shell[0] == '\0' || shells_text == NULL)
        return -1;
    if (strcmp(shell, "/bin/false") == 0 ||
        strcmp(shell, "/sbin/nologin") == 0 ||
        strcmp(shell, "/usr/sbin/nologin") == 0)
        return 1;

    const char *line = shells_text;
    while (*line != '\0') {
        const char *end = strchr(line, '\n');
        size_t length = end != NULL ? (size_t)(end - line) : strlen(line);
        while (length > 0 && (line[length - 1] == '\r' ||
               isspace((unsigned char)line[length - 1])))
            length--;
        size_t start = 0;
        while (start < length && isspace((unsigned char)line[start]))
            start++;
        if (start < length && line[start] != '#' &&
            strlen(shell) == length - start &&
            memcmp(line + start, shell, length - start) == 0)
            return 1;
        if (end == NULL)
            break;
        line = end + 1;
    }
    return 0;
}

static int parse_shadow_number(const char *field, long *value)
{
    char *end = NULL;
    if (field == NULL || field[0] == '\0')
        return 0;
    errno = 0;
    long parsed = strtol(field, &end, 10);
    if (errno != 0 || end == field || *end != '\0')
        return -1;
    *value = parsed;
    return 1;
}

int audit_shadow_aging_secure(const char *record, int max_days, int min_days,
                              int warn_days, long today)
{
    if (record == NULL || max_days <= 0 || min_days < 0 || warn_days < 0)
        return -1;
    char copy[2048];
    size_t length = strlen(record);
    if (length >= sizeof(copy))
        return -1;
    memcpy(copy, record, length + 1);

    char *fields[9];
    size_t count = 0;
    char *start = copy;
    for (char *p = copy;; p++) {
        if (*p == ':' || *p == '\0') {
            if (count >= sizeof(fields) / sizeof(fields[0]))
                return -1;
            fields[count++] = start;
            if (*p == '\0')
                break;
            *p = '\0';
            start = p + 1;
        }
    }
    if (count < 8)
        return -1;

    long last_change = 0, account_max = 0, account_min = 0, account_warn = 0;
    long inactive = 0, account_expire = 0;
    int result;
    result = parse_shadow_number(fields[2], &last_change);
    if (result < 0) return -1;
    if (result == 0) return 0;
    result = parse_shadow_number(fields[3], &account_min);
    if (result < 0) return -1;
    if (result == 0) return 0;
    result = parse_shadow_number(fields[4], &account_max);
    if (result < 0) return -1;
    if (result == 0) return 0;
    result = parse_shadow_number(fields[5], &account_warn);
    if (result < 0) return -1;
    if (result == 0) return 0;

    if (last_change <= 0 || account_min < 0 || account_warn < 0 ||
        account_max <= 0 || account_max > (long)max_days ||
        account_min < (long)min_days || account_min > account_max ||
        account_warn < (long)warn_days || account_warn > account_max)
        return 0;

    if (fields[6][0] != '\0') {
        result = parse_shadow_number(fields[6], &inactive);
        if (result < 0)
            return -1;
        if (result == 0 || inactive < 0 || inactive > 90)
            return 0;
    }
    if (last_change > 0 && today > last_change + account_max + inactive)
        return 0;
    if (fields[7][0] != '\0') {
        result = parse_shadow_number(fields[7], &account_expire);
        if (result <= 0)
            return -1;
        if (account_expire < 0 || account_expire <= today)
            return 0;
    }
    return 1;
}

int audit_firewall_input_protected(const char *rules)
{
    if (rules == NULL || rules[0] == '\0')
        return -1;

    int input_seen = 0;
    int unprotected = 0;
    int in_iptables_filter = 0;
    int nft_input_chain = 0;
    int nft_input_hook = 0;
    int nft_policy_seen = 0;
    char line[2048];
    const char *cursor = rules;

    while (*cursor != '\0') {
        const char *end = strchr(cursor, '\n');
        size_t length = end != NULL ? (size_t)(end - cursor) : strlen(cursor);
        if (length >= sizeof(line))
            return -1;

        memcpy(line, cursor, length);
        line[length] = '\0';
        char *active = line;
        while (isspace((unsigned char)*active))
            active++;

        /* iptables-save contains several tables. Only the filter table
         * controls packet filtering; NAT's INPUT chain is not a firewall
         * default policy and must not override the filter table result.
         */
        if (active[0] == '*') {
            in_iptables_filter = strcmp(active, "*filter") == 0;
        } else if (strcmp(active, "COMMIT") == 0) {
            in_iptables_filter = 0;
        } else if (in_iptables_filter &&
                   (strncmp(active, ":INPUT ", 7) == 0 ||
                    strncmp(active, "-P INPUT ", 9) == 0)) {
            input_seen = 1;
            if (strstr(active, " DROP") == NULL &&
                strstr(active, " REJECT") == NULL)
                unprotected = 1;
        }

        char *input_chain = strstr(active, "chain input");
        if (input_chain != NULL &&
            (input_chain[11] == ' ' || input_chain[11] == '{') &&
            strchr(input_chain, '{') != NULL) {
            nft_input_chain = 1;
            nft_input_hook = 0;
            nft_policy_seen = 0;
        }
        if (nft_input_chain && strstr(active, "hook input") != NULL) {
            nft_input_hook = 1;
            input_seen = 1;
        }
        if (nft_input_chain && nft_input_hook &&
            (strstr(active, "policy drop") != NULL ||
             strstr(active, "policy reject") != NULL)) {
            nft_policy_seen = 1;
        } else if (nft_input_chain && nft_input_hook &&
                   strstr(active, "policy accept") != NULL) {
            nft_policy_seen = 1;
            unprotected = 1;
        }
        if (nft_input_chain && strchr(active, '}') != NULL) {
            if (nft_input_hook && !nft_policy_seen)
                unprotected = 1;
            nft_input_chain = 0;
            nft_input_hook = 0;
            nft_policy_seen = 0;
        }

        if (end == NULL)
            break;
        cursor = end + 1;
    }

    if (!input_seen)
        return -1;
    return unprotected ? 0 : 1;
}

static int inspect_path(const char *path, struct stat *metadata)
{
    if (lstat(path, metadata) == 0)
        return 1;
    return errno == ENOENT || errno == ENOTDIR ? 0 : -1;
}

static int make_home_path(char *target, size_t size, const char *home,
                          const char *leaf)
{
    int length = leaf != NULL
        ? snprintf(target, size, "%s/%s", home, leaf)
        : snprintf(target, size, "%s", home);
    return length >= 0 && (size_t)length < size ? 0 : -1;
}

static void inspect_home_file(const char *home, const char *name, uid_t uid,
                              mode_t allowed, int required_absent,
                              int *issues, int *incomplete)
{
    char path[PATH_MAX];
    struct stat metadata;
    if (make_home_path(path, sizeof(path), home, name) != 0) {
        (*incomplete)++;
        return;
    }
    int found = inspect_path(path, &metadata);
    if (found == 0)
        return;
    if (found < 0) {
        printf(COLOR_YELLOW "  Notice: cannot inspect %s (errno %d).\n" COLOR_RESET,
               path, errno);
        (*incomplete)++;
        return;
    }
    if (required_absent) {
        printf(COLOR_RED "  FAILED! Legacy trust file exists: %s\n" COLOR_RESET, path);
        (*issues)++;
    } else if (!audit_owned_file_secure(metadata.st_uid, uid, metadata.st_mode, allowed)) {
        printf(COLOR_RED "  FAILED! %s must be owned by its account and use permissions no broader than %04o.\n" COLOR_RESET,
               path, (unsigned int)allowed);
        (*issues)++;
    } else {
        printf(COLOR_GREEN "  PASSED! %s ownership and permissions are restricted.\n" COLOR_RESET, path);
    }
}

static void inspect_ssh_directory(const char *home, uid_t uid,
                                  int *issues, int *incomplete)
{
    char path[PATH_MAX];
    struct stat metadata;
    if (make_home_path(path, sizeof(path), home, ".ssh") != 0) {
        (*incomplete)++;
        return;
    }
    int found = inspect_path(path, &metadata);
    if (found == 0)
        return;
    if (found < 0) {
        printf(COLOR_YELLOW "  Notice: cannot inspect %s (errno %d).\n" COLOR_RESET, path, errno);
        (*incomplete)++;
        return;
    }
    if (!audit_ssh_directory_secure(metadata.st_uid, uid, metadata.st_mode)) {
        printf(COLOR_RED "  FAILED! %s must be owned by its account and have mode 0700.\n" COLOR_RESET, path);
        (*issues)++;
        return;
    }

    DIR *directory = opendir(path);
    if (directory == NULL) {
        printf(COLOR_YELLOW "  Notice: cannot inspect %s contents (errno %d).\n" COLOR_RESET, path, errno);
        (*incomplete)++;
        return;
    }
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;
        char child[PATH_MAX];
        if (make_home_path(child, sizeof(child), path, entry->d_name) != 0) {
            (*incomplete)++;
            continue;
        }
        struct stat child_metadata;
        if (lstat(child, &child_metadata) != 0) {
            (*incomplete)++;
            errno = 0;
            continue;
        }
        size_t name_length = strlen(entry->d_name);
        int public_file = strcmp(entry->d_name, "known_hosts") == 0 ||
                          strcmp(entry->d_name, "known_hosts.old") == 0 ||
                          strcmp(entry->d_name, "authorized_keys") == 0 ||
                          strcmp(entry->d_name, "authorized_keys2") == 0 ||
                          (name_length > 4 &&
                           strcmp(entry->d_name + name_length - 4, ".pub") == 0);
        mode_t allowed = public_file ? 0644 : 0600;
        if (!audit_owned_file_secure(child_metadata.st_uid, uid,
                                     child_metadata.st_mode, allowed)) {
            printf(COLOR_RED "  FAILED! SSH file %s must be a regular account-owned file with permissions no broader than %04o.\n" COLOR_RESET,
                   child, (unsigned int)allowed);
            (*issues)++;
        }
        errno = 0;
    }
    if (errno != 0)
        (*incomplete)++;
    if (closedir(directory) != 0)
        (*incomplete)++;
}

void check_user_home_security(void)
{
    printf("\n[Slackware] Checking user home and per-user trust-file security...\n");
    int issues = 0, incomplete = 0, accounts = 0;
    struct stat trust_metadata;
    int trust_file = inspect_path("/etc/hosts.equiv", &trust_metadata);
    if (trust_file == 1) {
        printf(COLOR_RED "  FAILED! Legacy trust file /etc/hosts.equiv exists.\n" COLOR_RESET);
        issues++;
    } else if (trust_file < 0) {
        printf(COLOR_YELLOW "  Notice: /etc/hosts.equiv cannot be inspected (errno %d).\n" COLOR_RESET, errno);
        incomplete++;
    }
    setpwent();
    struct passwd *account;
    while ((account = getpwent()) != NULL) {
        if ((account->pw_uid != 0 && account->pw_uid < 1000) ||
            account->pw_dir == NULL || account->pw_dir[0] != '/')
            continue;
        struct stat metadata;
        int found = inspect_path(account->pw_dir, &metadata);
        if (found < 0) {
            printf(COLOR_YELLOW "  Notice: cannot inspect home %s (errno %d).\n" COLOR_RESET,
                   account->pw_dir, errno);
            incomplete++;
            continue;
        }
        if (found == 0)
            continue;
        accounts++;
        if (!audit_home_directory_secure(metadata.st_uid, account->pw_uid, metadata.st_mode)) {
            printf(COLOR_RED "  FAILED! Home %s must be an account-owned directory without group/world write or world access.\n" COLOR_RESET,
                   account->pw_dir);
            issues++;
        }
        inspect_ssh_directory(account->pw_dir, account->pw_uid, &issues, &incomplete);
        inspect_home_file(account->pw_dir, ".rhosts", account->pw_uid, 0, 1, &issues, &incomplete);
        inspect_home_file(account->pw_dir, ".netrc", account->pw_uid, 0600, 0, &issues, &incomplete);
        inspect_home_file(account->pw_dir, ".forward", account->pw_uid, 0644, 0, &issues, &incomplete);
    }
    endpwent();
    if (accounts == 0 && incomplete == 0)
        printf(COLOR_YELLOW "  Notice: no account home directories were available for inspection.\n" COLOR_RESET);
    else if (incomplete != 0)
        printf(COLOR_YELLOW "  Notice: home security inspection incomplete (%d error(s)).\n" COLOR_RESET, incomplete);
    else if (issues == 0)
        printf(COLOR_GREEN "  PASSED! Inspected %d home directory/directories without policy violations.\n" COLOR_RESET, accounts);
}

static void inspect_cron_directory(const char *path, int spool, int *issues, int *incomplete)
{
    struct stat metadata;
    int found = inspect_path(path, &metadata);
    if (found == 0)
        return;
    if (found < 0) {
        printf(COLOR_YELLOW "  Notice: cannot inspect %s (errno %d).\n" COLOR_RESET, path, errno);
        (*incomplete)++;
        return;
    }
    int directory_secure = spool == 2
        ? audit_at_directory_secure(metadata.st_uid, metadata.st_mode)
        : audit_cron_directory_secure(metadata.st_uid, metadata.st_mode);
    if (!directory_secure) {
        printf(COLOR_RED "  FAILED! %s has unsafe scheduler directory ownership or permissions.\n" COLOR_RESET, path);
        (*issues)++;
        return;
    }
    DIR *directory = opendir(path);
    if (directory == NULL) {
        (*incomplete)++;
        return;
    }
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        char child[PATH_MAX];
        int length = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
        struct stat child_metadata;
        if (length < 0 || (size_t)length >= sizeof(child) ||
            lstat(child, &child_metadata) != 0) {
            (*incomplete)++;
            errno = 0;
            continue;
        }
        if (spool && S_ISDIR(child_metadata.st_mode)) {
            int nested_secure = spool == 2
                ? audit_at_directory_secure(child_metadata.st_uid, child_metadata.st_mode)
                : audit_cron_directory_secure(child_metadata.st_uid, child_metadata.st_mode);
            if (!nested_secure) {
                printf(COLOR_RED "  FAILED! Spool directory %s has unsafe ownership or permissions.\n" COLOR_RESET, child);
                (*issues)++;
            }
            errno = 0;
            continue;
        }
        uid_t expected = spool == 1
            ? (child_metadata.st_uid == 0 ? (uid_t)-1 : child_metadata.st_uid)
            : (spool == 2 ? (uid_t)-1 : 0);
        if (!audit_cron_file_secure(child_metadata.st_uid, child_metadata.st_mode, expected)) {
            printf(COLOR_RED "  FAILED! Scheduled-job file %s has unsafe type, ownership, or permissions.\n" COLOR_RESET, child);
            (*issues)++;
        }
        errno = 0;
    }
    if (errno != 0)
        (*incomplete)++;
    if (closedir(directory) != 0)
        (*incomplete)++;
}

static void inspect_cron_control_file(const char *path, int *issues, int *incomplete)
{
    struct stat metadata;
    int found = inspect_path(path, &metadata);
    if (found == 0)
        return;
    if (found < 0) {
        (*incomplete)++;
        return;
    }
    if (!audit_owned_file_secure(metadata.st_uid, 0, metadata.st_mode, 0644)) {
        printf(COLOR_RED "  FAILED! %s must be a root-owned regular file not writable by group/other.\n" COLOR_RESET, path);
        (*issues)++;
    }
}

void check_cron_at_permissions(void)
{
    static const char *const cron_directories[] = {
        "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
        "/etc/cron.monthly", "/etc/cron.weekly",
        "/var/spool/cron", "/var/spool/cron/crontabs", NULL
    };
    static const char *const at_directories[] = {
        "/var/spool/atjobs", "/var/spool/at", "/var/spool/atspool", NULL
    };
    static const char *const control_files[] = {
        "/etc/cron.allow", "/etc/cron.deny", "/etc/at.allow", "/etc/at.deny", NULL
    };
    printf("\n[Slackware] Checking cron and at scheduler permissions...\n");
    int issues = 0, incomplete = 0;
    for (size_t i = 0; cron_directories[i] != NULL; i++)
        inspect_cron_directory(cron_directories[i],
            strcmp(cron_directories[i], "/var/spool/cron") == 0 ||
            strcmp(cron_directories[i], "/var/spool/cron/crontabs") == 0,
            &issues, &incomplete);
    for (size_t i = 0; at_directories[i] != NULL; i++)
        inspect_cron_directory(at_directories[i], 2, &issues, &incomplete);
    for (size_t i = 0; control_files[i] != NULL; i++)
        inspect_cron_control_file(control_files[i], &issues, &incomplete);

    if (incomplete != 0)
        printf(COLOR_YELLOW "  Notice: cron/at permission inspection incomplete (%d error(s)).\n" COLOR_RESET, incomplete);
    else if (issues == 0)
        printf(COLOR_GREEN "  PASSED! Scheduler directories, spool files, and access-control files meet the permission policy.\n" COLOR_RESET);
}

static int read_policy_value(const char *path, const char *key, int *value)
{
    FILE *file = fopen(path, "r");
    if (file == NULL)
        return -1;
    char line[512];
    int found = 0, error = 0;
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strchr(line, '\n') == NULL && !feof(file)) {
            int ch;
            while ((ch = fgetc(file)) != '\n' && ch != EOF) {}
            error = 1;
            break;
        }
        char *p = line;
        while (isspace((unsigned char)*p)) p++;
        if (*p == '#' || *p == '\0')
            continue;
        char *comment = strchr(p, '#');
        if (comment != NULL)
            *comment = '\0';
        size_t key_length = strlen(key);
        if (strncmp(p, key, key_length) != 0 ||
            !isspace((unsigned char)p[key_length]))
            continue;
        p += key_length;
        while (isspace((unsigned char)*p)) p++;
        char *end = NULL;
        errno = 0;
        long parsed = strtol(p, &end, 10);
        while (end != NULL && isspace((unsigned char)*end)) end++;
        if (errno != 0 || end == p || (end != NULL && *end != '\0') ||
            parsed < 0 || parsed > 100000) {
            error = 1;
            break;
        }
        if (found) {
            error = 1;
            break;
        }
        *value = (int)parsed;
        found = 1;
    }
    if (ferror(file))
        error = 1;
    if (fclose(file) != 0)
        error = 1;
    return error ? -1 : (found ? 1 : 0);
}

static int read_account_shadow(const char *username, char *record, size_t size)
{
    FILE *file = fopen("/etc/shadow", "r");
    if (file == NULL)
        return -1;
    char line[2048];
    int found = 0, error = 0;
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strchr(line, '\n') == NULL && !feof(file)) {
            int ch;
            while ((ch = fgetc(file)) != '\n' && ch != EOF) {}
            error = 1;
            break;
        }
        char *separator = strchr(line, ':');
        if (separator == NULL)
            continue;
        size_t username_length = strlen(username);
        if ((size_t)(separator - line) == username_length &&
            strncmp(line, username, username_length) == 0) {
            size_t length = strlen(line);
            if (length >= size) {
                error = 1;
                break;
            }
            memcpy(record, line, length + 1);
            found = 1;
            break;
        }
    }
    if (ferror(file))
        error = 1;
    if (fclose(file) != 0)
        error = 1;
    return error ? -1 : (found ? 1 : 0);
}

static char *read_shell_list(void)
{
    FILE *file = fopen("/etc/shells", "r");
    if (file == NULL)
        return NULL;
    size_t capacity = 4096, used = 0;
    char *buffer = malloc(capacity);
    if (buffer == NULL) {
        fclose(file);
        return NULL;
    }
    int ch;
    while ((ch = fgetc(file)) != EOF) {
        if (used + 2 > capacity) {
            if (capacity >= 65536) {
                free(buffer);
                fclose(file);
                return NULL;
            }
            capacity *= 2;
            char *grown = realloc(buffer, capacity);
            if (grown == NULL) {
                free(buffer);
                fclose(file);
                return NULL;
            }
            buffer = grown;
        }
        buffer[used++] = (char)ch;
    }
    int read_error = ferror(file);
    if (fclose(file) != 0)
        read_error = 1;
    if (read_error) {
        free(buffer);
        return NULL;
    }
    buffer[used] = '\0';
    return buffer;
}

void check_account_aging_shell_policy(void)
{
    printf("\n[Slackware] Checking account aging and login-shell policy...\n");
    int max_days = 0, min_days = 0, warn_days = 0;
    int max_result = read_policy_value("/etc/login.defs", "PASS_MAX_DAYS", &max_days);
    int min_result = read_policy_value("/etc/login.defs", "PASS_MIN_DAYS", &min_days);
    int warn_result = read_policy_value("/etc/login.defs", "PASS_WARN_AGE", &warn_days);
    if (max_result != 1 || min_result != 1 || warn_result != 1 ||
        max_days <= 0 || max_days > 365 || min_days > max_days ||
        warn_days < 7 || warn_days > max_days) {
        printf(COLOR_RED "  FAILED! login.defs must define PASS_MAX_DAYS (1-365), PASS_MIN_DAYS, and PASS_WARN_AGE (at least 7).\n" COLOR_RESET);
    } else {
        printf(COLOR_GREEN "  PASSED! login.defs password-aging defaults are present.\n" COLOR_RESET);
    }

    char *shells = read_shell_list();
    if (shells == NULL) {
        printf(COLOR_YELLOW "  Notice: /etc/shells cannot be read; login-shell validation is incomplete.\n" COLOR_RESET);
    }
    FILE *passwd = fopen("/etc/passwd", "r");
    if (passwd == NULL) {
        printf(COLOR_YELLOW "  Notice: /etc/passwd cannot be read; account validation is incomplete.\n" COLOR_RESET);
        free(shells);
        return;
    }
    int issues = 0, incomplete = 0, users = 0, extra_uid0 = 0;
    char line[4096];
    long today = (long)(time(NULL) / 86400);
    while (fgets(line, sizeof(line), passwd) != NULL) {
        if (strchr(line, '\n') == NULL && !feof(passwd)) {
            int ch;
            while ((ch = fgetc(passwd)) != '\n' && ch != EOF) {}
            incomplete++;
            continue;
        }
        char copy[sizeof(line)];
        memcpy(copy, line, strlen(line) + 1);
        char *newline = strchr(copy, '\n');
        if (newline != NULL)
            *newline = '\0';
        char *fields[7];
        char *field = copy;
        int malformed = 0;
        for (size_t index = 0; index < 7; index++) {
            fields[index] = field;
            if (index < 6) {
                char *separator = strchr(field, ':');
                if (separator == NULL) {
                    malformed = 1;
                    break;
                }
                *separator = '\0';
                field = separator + 1;
            }
        }
        if (malformed) {
            incomplete++;
            continue;
        }
        char *end = NULL;
        errno = 0;
        unsigned long uid_value = strtoul(fields[2], &end, 10);
        if (errno != 0 || end == fields[2] || *end != '\0' || uid_value > (unsigned long)(uid_t)-1) {
            incomplete++;
            continue;
        }
        uid_t uid = (uid_t)uid_value;
        if (uid == 0 && strcmp(fields[0], "root") != 0) {
            printf(COLOR_RED "  FAILED! Additional UID 0 account: %s\n" COLOR_RESET, fields[0]);
            extra_uid0++;
            issues++;
        }
        if (uid < 1000 && uid != 0)
            continue;
        users++;
        const char *shell = fields[6][0] == '\0' ? "/bin/sh" : fields[6];
        int shell_result = shells != NULL ? audit_shell_allowed(shell, shells) : -1;
        if (shell_result == 0) {
            printf(COLOR_RED "  FAILED! %s uses unlisted login shell %s.\n" COLOR_RESET, fields[0], shell);
            issues++;
        } else if (shell_result < 0) {
            incomplete++;
        } else if (access(shell, X_OK) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                printf(COLOR_RED "  FAILED! %s login shell %s is missing or not executable.\n" COLOR_RESET, fields[0], shell);
                issues++;
            } else {
                printf(COLOR_YELLOW "  Notice: cannot verify executable login shell %s for %s (errno %d).\n" COLOR_RESET,
                       shell, fields[0], errno);
                incomplete++;
            }
        }
        if (strcmp(shell, "/bin/false") == 0 ||
            strcmp(shell, "/sbin/nologin") == 0 ||
            strcmp(shell, "/usr/sbin/nologin") == 0)
            continue;
        char shadow[2048];
        int shadow_result = read_account_shadow(fields[0], shadow, sizeof(shadow));
        if (shadow_result != 1) {
            printf(COLOR_YELLOW "  Notice: shadow aging for %s is unavailable.\n" COLOR_RESET, fields[0]);
            incomplete++;
            continue;
        }
        int aging = audit_shadow_aging_secure(shadow, max_days, min_days, warn_days, today);
        if (aging == 0) {
            printf(COLOR_RED "  FAILED! %s has non-compliant or expired password/account aging.\n" COLOR_RESET, fields[0]);
            issues++;
        } else if (aging < 0) {
            printf(COLOR_YELLOW "  Notice: shadow aging record for %s is malformed.\n" COLOR_RESET, fields[0]);
            incomplete++;
        }
    }
    if (ferror(passwd))
        incomplete++;
    if (fclose(passwd) != 0)
        incomplete++;
    free(shells);
    if (users == 0 && incomplete == 0)
        printf(COLOR_YELLOW "  Notice: no regular user accounts were found.\n" COLOR_RESET);
    else if (issues == 0 && incomplete == 0)
        printf(COLOR_GREEN "  PASSED! %d account(s) passed aging and shell checks; no additional UID 0 accounts found.\n" COLOR_RESET, users);
    if (extra_uid0 == 0 && issues == 0 && incomplete == 0)
        printf(COLOR_GREEN "  PASSED! Only root has UID 0.\n" COLOR_RESET);
    if (incomplete != 0)
        printf(COLOR_YELLOW "  Notice: account policy inspection incomplete (%d issue(s)).\n" COLOR_RESET, incomplete);
}

void check_sensitive_log_permissions(void)
{
    static const struct {
        const char *path;
        mode_t allowed;
    } logs[] = {
        {"/var/log/secure", 0600}, {"/var/log/auth.log", 0640},
        {"/var/log/btmp", 0600}, {"/var/log/faillog", 0600},
        {"/var/log/audit/audit.log", 0600}, {"/var/log/cron", 0600},
        {"/var/log/messages", 0640}, {"/var/log/syslog", 0640},
        {"/var/log/maillog", 0640}, {"/var/log/boot.log", 0640},
        {"/var/log/wtmp", 0664}, {"/var/log/lastlog", 0664},
        {NULL, 0}
    };
    printf("\n[Slackware] Checking authentication, system, and audit log permissions...\n");
    int issues = 0, incomplete = 0, found = 0;
    struct stat directory;
    if (lstat("/var/log", &directory) != 0) {
        printf(COLOR_YELLOW "  Notice: /var/log cannot be inspected (errno %d).\n" COLOR_RESET, errno);
        incomplete++;
    } else if (!S_ISDIR(directory.st_mode) || directory.st_uid != 0 ||
               (directory.st_mode & 0022) != 0) {
        printf(COLOR_RED "  FAILED! /var/log must be a root-owned directory and not world-writable.\n" COLOR_RESET);
        issues++;
    }
    struct stat audit_directory;
    if (lstat("/var/log/audit", &audit_directory) == 0) {
        if (!S_ISDIR(audit_directory.st_mode) || audit_directory.st_uid != 0 ||
            (audit_directory.st_mode & 0022) != 0) {
            printf(COLOR_RED "  FAILED! /var/log/audit must be root-owned and not writable by group/other.\n" COLOR_RESET);
            issues++;
        }
    } else if (errno != ENOENT && errno != ENOTDIR) {
        printf(COLOR_YELLOW "  Notice: /var/log/audit cannot be inspected (errno %d).\n" COLOR_RESET, errno);
        incomplete++;
    }
    for (size_t i = 0; logs[i].path != NULL; i++) {
        struct stat metadata;
        int exists = inspect_path(logs[i].path, &metadata);
        if (exists == 0)
            continue;
        if (exists < 0) {
            printf(COLOR_YELLOW "  Notice: cannot inspect %s (errno %d).\n" COLOR_RESET, logs[i].path, errno);
            incomplete++;
            continue;
        }
        found++;
        if (!audit_log_file_secure(metadata.st_uid, metadata.st_mode, logs[i].allowed)) {
            printf(COLOR_RED "  FAILED! %s must be root-owned and use permissions no broader than %04o.\n" COLOR_RESET,
                   logs[i].path, (unsigned int)logs[i].allowed);
            issues++;
        } else {
            printf(COLOR_GREEN "  PASSED! %s ownership and permissions are restricted.\n" COLOR_RESET, logs[i].path);
        }
    }
    if (found == 0 && incomplete == 0)
        printf(COLOR_YELLOW "  Notice: no recognized log files were present.\n" COLOR_RESET);
    else if (issues == 0 && incomplete == 0)
        printf(COLOR_GREEN "  PASSED! All %d discovered sensitive log file(s) meet the policy.\n" COLOR_RESET, found);
    if (incomplete != 0)
        printf(COLOR_YELLOW "  Notice: log permission inspection incomplete (%d error(s)).\n" COLOR_RESET, incomplete);
}

static int collect_listeners(char *output, size_t size)
{
    const char *ss_argv[] = {"ss", "-H", "-tulpn", NULL};
    int status = audit_capture_command(ss_argv, output, size);
    if (status == 0)
        return 0;
    const char *netstat_argv[] = {"netstat", "-tulpen", NULL};
    return audit_capture_command(netstat_argv, output, size);
}

static int collect_firewall_rules(char *output, size_t size)
{
    const char *nft_argv[] = {"nft", "list", "ruleset", NULL};
    int status = audit_capture_command(nft_argv, output, size);
    if (status == 0 && audit_firewall_input_protected(output) >= 0)
        return 0;

    char ipv4[32768], ipv6[32768];
    const char *iptables_argv[] = {"iptables-save", NULL};
    const char *ip6tables_argv[] = {"ip6tables-save", NULL};
    int ipv4_status = audit_capture_command(iptables_argv, ipv4, sizeof(ipv4));
    int ipv6_status = audit_capture_command(ip6tables_argv, ipv6, sizeof(ipv6));
    if (ipv4_status != 0)
        return ipv4_status;
    if (ipv6_status != 0)
        return ipv6_status;
    int length = snprintf(output, size, "# IPv4 filter rules\n%s\n# IPv6 filter rules\n%s",
                          ipv4, ipv6);
    return length >= 0 && (size_t)length < size ? 0 : -2;
}

void check_firewall_service_exposure(void)
{
    printf("\n[Slackware] Checking listening services against firewall input policy...\n");
    char listeners[65536], firewall[65536];
    int listener_status = collect_listeners(listeners, sizeof(listeners));
    if (listener_status != 0) {
        printf(COLOR_YELLOW "  Notice: listening service inventory is unavailable or incomplete (exit %d).\n" COLOR_RESET, listener_status);
        return;
    }
    int count = 0;
    char *save = NULL;
    for (char *line = strtok_r(listeners, "\n", &save); line != NULL;
         line = strtok_r(NULL, "\n", &save)) {
        if (*line == '\0')
            continue;
        printf("  Listener: %s\n", line);
        count++;
    }
    int firewall_status = collect_firewall_rules(firewall, sizeof(firewall));
    if (firewall_status != 0) {
        if (count == 0)
            printf(COLOR_YELLOW "  Notice: no listeners were reported, but firewall policy could not be verified.\n" COLOR_RESET);
        else
            printf(COLOR_YELLOW "  Notice: %d listener(s) found; firewall rules are unavailable or incomplete (exit %d).\n" COLOR_RESET, count, firewall_status);
        return;
    }
    int protected_input = audit_firewall_input_protected(firewall);
    if (protected_input == 1) {
        printf(COLOR_GREEN "  PASSED! Firewall input policy defaults to DROP/REJECT; %d listener(s) are subject to explicit firewall rules.\n" COLOR_RESET, count);
    } else if (protected_input == 0) {
        printf(COLOR_RED "  FAILED! Firewall rules do not establish a default DROP/REJECT input policy; %d listener(s) may be exposed.\n" COLOR_RESET, count);
    } else {
        printf(COLOR_YELLOW "  Notice: firewall input policy could not be parsed completely.\n" COLOR_RESET);
    }
}

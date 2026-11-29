#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "system_inventory.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define INVENTORY_LINE_MAX 1024
#define INVENTORY_PATH_MAX 4096
#define INVENTORY_ITEM_MAX 256
#define INVENTORY_SCAN_MAX 4096

/* Read one complete record, draining and rejecting oversized or binary input. */
static int read_inventory_line(FILE *file, char *line, size_t size) {
    if (file == NULL || line == NULL || size < 2) return -1;

    size_t length = 0;
    int saw_data = 0;
    int too_long = 0;
    int invalid = 0;
    int ch;

    while ((ch = fgetc(file)) != EOF && ch != '\n') {
        saw_data = 1;
        if (ch == '\0') invalid = 1;
        if (length < size - 1) {
            line[length++] = (char)ch;
        } else {
            too_long = 1;
        }
    }

    if (ch == EOF && ferror(file)) return -1;
    if (ch == EOF && !saw_data) return 0;
    if (too_long || invalid) return -2;

    if (length > 0 && line[length - 1] == '\r') length--;
    line[length] = '\0';
    return 1;
}

static int parse_unsigned_long_decimal(const char *text, unsigned long *value) {
    if (text == NULL || value == NULL || *text == '\0') return -1;
    for (const unsigned char *cursor = (const unsigned char *)text; *cursor != '\0'; cursor++) {
        if (!isdigit(*cursor)) return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long parsed = strtoul(text, &end, 10);
    if (errno == ERANGE || end == text || *end != '\0') return -1;
    *value = parsed;
    return 0;
}

static int json_string(FILE *stream, const char *value) {
    const unsigned char *p = (const unsigned char *)(value != NULL ? value : "");
    if (fputc('"', stream) == EOF) return -1;
    for (; *p != '\0'; p++) {
        if (*p == '"' || *p == '\\') {
            if (fputc('\\', stream) == EOF || fputc(*p, stream) == EOF) return -1;
        } else if (*p < 0x20) {
            if (fprintf(stream, "\\u%04x", (unsigned int)*p) < 0) return -1;
        } else if (fputc(*p, stream) == EOF) {
            return -1;
        }
    }
    return fputc('"', stream) == EOF ? -1 : 0;
}

static int make_path(char *output, size_t size, const char *root, const char *relative) {
    int length;
    if (root == NULL || strcmp(root, "/") == 0)
        length = snprintf(output, size, "/%s", relative);
    else
        length = snprintf(output, size, "%s/%s", root, relative);
    return length < 0 || (size_t)length >= size ? -1 : 0;
}

static int write_os_release(FILE *stream, const char *root) {
    char path[INVENTORY_PATH_MAX], line[INVENTORY_LINE_MAX];
    char pretty[256] = "", name[128] = "", version[128] = "";
    if (make_path(path, sizeof(path), root, "etc/os-release") == 0) {
        FILE *file = fopen(path, "r");
        if (file != NULL) {
            int line_status;
            size_t examined = 0;
            while (examined++ < INVENTORY_SCAN_MAX && (line_status = read_inventory_line(file, line, sizeof(line))) != 0) {
                if (line_status == -1) break;
                if (line_status == -2) continue;
                char *equals = strchr(line, '=');
                if (equals == NULL) continue;
                *equals++ = '\0';
                char *key = line;
                while (isspace((unsigned char)*key)) key++;
                char *end = key + strlen(key);
                while (end > key && isspace((unsigned char)end[-1])) *--end = '\0';
                char *value = equals;
                while (isspace((unsigned char)*value)) value++;
                end = value + strlen(value);
                while (end > value && isspace((unsigned char)end[-1])) *--end = '\0';
                size_t length = strlen(value);
                if (length >= 2 && ((*value == '"' && value[length - 1] == '"') ||
                                    (*value == '\'' && value[length - 1] == '\''))) {
                    value[length - 1] = '\0';
                    value++;
                }
                if (strcmp(key, "PRETTY_NAME") == 0) snprintf(pretty, sizeof(pretty), "%s", value);
                else if (strcmp(key, "NAME") == 0) snprintf(name, sizeof(name), "%s", value);
                else if (strcmp(key, "VERSION_ID") == 0) snprintf(version, sizeof(version), "%s", value);
            }
            fclose(file);
        }
    }
    if (pretty[0] == '\0') snprintf(pretty, sizeof(pretty), "%s", name);
    if (fputs("{\"pretty_name\":", stream) == EOF || json_string(stream, pretty) != 0 || fputs(",\"name\":", stream) == EOF ||
        json_string(stream, name) != 0 || fputs(",\"version\":", stream) == EOF ||
        json_string(stream, version) != 0 || fputc('}', stream) == EOF)
        return -1;
    return 0;
}

static void read_cpu_info(const char *root, char *model, size_t model_size, unsigned long *cores) {
    char path[INVENTORY_PATH_MAX], line[INVENTORY_LINE_MAX];
    *cores = 0;
    model[0] = '\0';
    if (make_path(path, sizeof(path), root, "proc/cpuinfo") != 0) return;
    FILE *file = fopen(path, "r");
    if (file == NULL) return;
    int line_status;
    size_t examined = 0;
    while (examined++ < INVENTORY_SCAN_MAX && (line_status = read_inventory_line(file, line, sizeof(line))) != 0) {
        if (line_status == -1) break;
        if (line_status == -2) continue;
        if (strncmp(line, "processor", 9) == 0 && strchr(line, ':') != NULL) (*cores)++;
        if (model[0] == '\0' &&
            (strncmp(line, "model name", 10) == 0 || strncmp(line, "Hardware", 8) == 0)) {
            char *value = strchr(line, ':');
            if (value != NULL) {
                value++;
                while (isspace((unsigned char)*value)) value++;
                value[strcspn(value, "\r\n")] = '\0';
                snprintf(model, model_size, "%s", value);
            }
        }
    }
    fclose(file);
}

static unsigned long long read_meminfo_value(const char *root, const char *key) {
    char path[INVENTORY_PATH_MAX], line[INVENTORY_LINE_MAX];
    if (make_path(path, sizeof(path), root, "proc/meminfo") != 0) return 0;
    FILE *file = fopen(path, "r");
    if (file == NULL) return 0;
    unsigned long long value = 0;
    size_t key_length = strlen(key);
    int line_status;
    size_t examined = 0;
    while (examined++ < INVENTORY_SCAN_MAX && (line_status = read_inventory_line(file, line, sizeof(line))) != 0) {
        if (line_status == -1) break;
        if (line_status == -2) continue;
        if (strncmp(line, key, key_length) == 0 && line[key_length] == ':') {
            char *number = line + key_length + 1;
            while (isspace((unsigned char)*number)) number++;
            char *end = NULL;
            errno = 0;
            unsigned long long parsed = strtoull(number, &end, 10);
            if (errno == 0 && end != number && isdigit((unsigned char)number[0]) &&
                (*end == '\0' || isspace((unsigned char)*end)))
                value = parsed;
            break;
        }
    }
    fclose(file);
    return value;
}

static int write_string_array_from_directory(FILE *stream, const char *root,
                                               const char *relative, int executable_only,
                                               int strip_rc_prefix) {
    char path[INVENTORY_PATH_MAX];
    if (make_path(path, sizeof(path), root, relative) != 0) return -1;
    DIR *directory = opendir(path);
    if (directory == NULL) return fputs("[]", stream) == EOF ? -1 : 0;
    struct dirent *entry;
    size_t count = 0;
    size_t examined = 0;
    int first = 1;
    if (fputc('[', stream) == EOF) { closedir(directory); return -1; }
    while ((entry = readdir(directory)) != NULL && count < INVENTORY_ITEM_MAX &&
           examined++ < INVENTORY_SCAN_MAX) {
        if (entry->d_name[0] == '.') continue;
        char item_path[INVENTORY_PATH_MAX];
        int length = snprintf(item_path, sizeof(item_path), "%s/%s", path, entry->d_name);
        if (length < 0 || (size_t)length >= sizeof(item_path)) continue;
        struct stat item_status;
        if (lstat(item_path, &item_status) != 0 || !S_ISREG(item_status.st_mode)) continue;
        if (executable_only && access(item_path, X_OK) != 0) continue;
        const char *name = entry->d_name;
        if (strip_rc_prefix && strncmp(name, "rc.", 3) == 0) name += 3;
        if ((!first && fputc(',', stream) == EOF) || json_string(stream, name) != 0) {
            closedir(directory); return -1;
        }
        first = 0;
        count++;
    }
    int failed = closedir(directory) != 0;
    if (fputc(']', stream) == EOF || failed) return -1;
    return 0;
}

static int write_accounts(FILE *stream, const char *root, int groups) {
    char path[INVENTORY_PATH_MAX], line[INVENTORY_LINE_MAX];
    if (make_path(path, sizeof(path), root, groups ? "etc/group" : "etc/passwd") != 0)
        return -1;
    FILE *file = fopen(path, "r");
    if (file == NULL) return fputs("[]", stream) == EOF ? -1 : 0;
    if (fputc('[', stream) == EOF) { fclose(file); return -1; }
    size_t count = 0;
    int first = 1;
    int line_status;
    int failed = 0;
    size_t examined = 0;
    while (count < INVENTORY_ITEM_MAX && examined++ < INVENTORY_SCAN_MAX &&
           (line_status = read_inventory_line(file, line, sizeof(line))) != 0) {
        if (line_status == -1) { failed = 1; break; }
        if (line_status == -2) continue;
        char *fields[7] = {NULL};
        size_t field_count = groups ? 4 : 7;
        char *cursor = line;
        int malformed = 0;
        for (size_t i = 0; i + 1 < field_count; i++) {
            fields[i] = cursor;
            char *separator = strchr(cursor, ':');
            if (separator == NULL) { malformed = 1; break; }
            *separator = '\0';
            cursor = separator + 1;
        }
        if (!malformed) {
            fields[field_count - 1] = cursor;
            if (strchr(cursor, ':') != NULL) malformed = 1;
        }
        if (malformed || fields[0][0] == '\0') continue;

        unsigned long id = 0;
        unsigned long gid = 0;
        if (parse_unsigned_long_decimal(fields[2], &id) != 0) continue;
        gid = id;
        if (!groups && parse_unsigned_long_decimal(fields[3], &gid) != 0) continue;
        if ((!first && fputc(',', stream) == EOF) ||
            fputs("{\"name\":", stream) == EOF || json_string(stream, name) != 0 ||
            fprintf(stream, ",\"%s\":%lu", groups ? "gid" : "uid", id) < 0) {
            fclose(file); return -1;
        }
        if (!groups) {
            if (fprintf(stream, ",\"gid\":%lu,\"shell\":", gid) < 0 ||
                json_string(stream, fields[6]) != 0) {
                fclose(file); return -1;
            }
            (void)gecos;
            (void)home;
        }
        if (fputc('}', stream) == EOF) { fclose(file); return -1; }
        first = 0;
        count++;
    }
    if (ferror(file)) failed = 1;
    if (fclose(file) != 0) failed = 1;
    if (fputc(']', stream) == EOF || failed) return -1;
    return 0;
}

static int write_mounts(FILE *stream, const char *root) {
    char path[INVENTORY_PATH_MAX], line[INVENTORY_LINE_MAX];
    if (make_path(path, sizeof(path), root, "proc/mounts") != 0) return -1;
    FILE *file = fopen(path, "r");
    if (file == NULL) return fputs("[]", stream) == EOF ? -1 : 0;
    if (fputc('[', stream) == EOF) { fclose(file); return -1; }

    int first = 1;
    int failed = 0;
    int line_status;
    size_t count = 0;
    size_t examined = 0;
    while (count < INVENTORY_ITEM_MAX && examined++ < INVENTORY_SCAN_MAX &&
           (line_status = read_inventory_line(file, line, sizeof(line))) != 0) {
        if (line_status == -1) { failed = 1; break; }
        if (line_status < 0) continue;

        char *fields[7];
        char *save = NULL;
        size_t field_count = 0;
        char *token = strtok_r(line, " \t", &save);
        while (token != NULL && field_count < 7) {
            fields[field_count++] = token;
            token = strtok_r(NULL, " \t", &save);
        }
        if (field_count != 6 || token != NULL ||
            strlen(fields[0]) >= 256 || strlen(fields[1]) >= 256 ||
            strlen(fields[2]) >= 64 || strlen(fields[3]) >= 512)
            continue;

        unsigned long dump_frequency = 0;
        unsigned long pass_number = 0;
        if (parse_unsigned_long_decimal(fields[4], &dump_frequency) != 0 ||
            dump_frequency > UINT_MAX ||
            parse_unsigned_long_decimal(fields[5], &pass_number) != 0 ||
            pass_number > UINT_MAX)
            continue;

        if ((!first && fputc(',', stream) == EOF) ||
            fputs("{\"source\":", stream) == EOF || json_string(stream, fields[0]) != 0 ||
            fputs(",\"target\":", stream) == EOF || json_string(stream, fields[1]) != 0 ||
            fputs(",\"type\":", stream) == EOF || json_string(stream, fields[2]) != 0 ||
            fputs(",\"options\":", stream) == EOF || json_string(stream, fields[3]) != 0 ||
            fputc('}', stream) == EOF) {
            failed = 1;
            break;
        }
        first = 0;
        count++;
    }

    if (ferror(file)) failed = 1;
    if (fclose(file) != 0) failed = 1;
    if (fputc(']', stream) == EOF || failed) return -1;
    return 0;
}

static int write_interfaces(FILE *stream) {
    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses) != 0) return fputs("[]", stream) == EOF ? -1 : 0;
    if (fputc('[', stream) == EOF) { freeifaddrs(addresses); return -1; }
    int first = 1;
    size_t count = 0;
    size_t examined = 0;
    for (struct ifaddrs *item = addresses; item != NULL &&
         count < INVENTORY_ITEM_MAX && examined++ < INVENTORY_SCAN_MAX;
         item = item->ifa_next) {
        if (item->ifa_name == NULL || item->ifa_addr == NULL ||
            (item->ifa_addr->sa_family != AF_INET && item->ifa_addr->sa_family != AF_INET6))
            continue;
        int duplicate = 0;
        size_t prior_examined = 0;
        for (struct ifaddrs *prior = addresses; prior != item &&
             prior_examined++ < INVENTORY_SCAN_MAX; prior = prior->ifa_next) {
            if (prior->ifa_name != NULL && strcmp(prior->ifa_name, item->ifa_name) == 0 &&
                prior->ifa_addr != NULL &&
                (prior->ifa_addr->sa_family == AF_INET || prior->ifa_addr->sa_family == AF_INET6)) {
                duplicate = 1; break;
            }
        }
        if (duplicate) continue;
        if ((!first && fputc(',', stream) == EOF) ||
            fputs("{\"name\":", stream) == EOF || json_string(stream, item->ifa_name) != 0 ||
            fprintf(stream, ",\"up\":%s,\"loopback\":%s,\"addresses\":[",
                    (item->ifa_flags & IFF_UP) ? "true" : "false",
                    (item->ifa_flags & IFF_LOOPBACK) ? "true" : "false") < 0) {
            freeifaddrs(addresses); return -1;
        }
        int first_address = 1;
        size_t address_examined = 0;
        for (struct ifaddrs *address = addresses; address != NULL &&
             address_examined++ < INVENTORY_SCAN_MAX; address = address->ifa_next) {
            if (address->ifa_name == NULL || strcmp(address->ifa_name, item->ifa_name) != 0 ||
                address->ifa_addr == NULL)
                continue;
            int family = address->ifa_addr->sa_family;
            const void *source = NULL;
            if (family == AF_INET)
                source = &((struct sockaddr_in *)address->ifa_addr)->sin_addr;
            else if (family == AF_INET6)
                source = &((struct sockaddr_in6 *)address->ifa_addr)->sin6_addr;
            else
                continue;
            char text[INET6_ADDRSTRLEN];
            if (inet_ntop(family, source, text, sizeof(text)) == NULL) continue;
            if ((!first_address && fputc(',', stream) == EOF) || json_string(stream, text) != 0) {
                freeifaddrs(addresses); return -1;
            }
            first_address = 0;
        }
        if (fputs("]}", stream) == EOF) { freeifaddrs(addresses); return -1; }
        first = 0;
        count++;
    }
    freeifaddrs(addresses);
    return fputc(']', stream) == EOF ? -1 : 0;
}

static int write_socket_file(FILE *stream, const char *root, const char *relative,
                             const char *protocol, const char *family,
                             int tcp_listener_only, int *first, size_t *count) {
    char path[INVENTORY_PATH_MAX], line[INVENTORY_LINE_MAX];
    if (make_path(path, sizeof(path), root, relative) != 0) return -1;
    FILE *file = fopen(path, "r");
    if (file == NULL) return 0;
    int line_status = read_inventory_line(file, line, sizeof(line));
    if (line_status == 0 || line_status == -1) {
        int failed = line_status == -1;
        if (fclose(file) != 0) failed = 1;
        return failed ? -1 : 0;
    } /* Skip the complete procfs table header, even when it is malformed. */

    size_t examined = 0;
    while (*count < INVENTORY_ITEM_MAX && examined++ < INVENTORY_SCAN_MAX &&
           (line_status = read_inventory_line(file, line, sizeof(line))) != 0) {
        if (line_status < 0) { if (line_status == -1) { fclose(file); return -1; } continue; }
        char local[64], remote[64], state[8];
        if (sscanf(line, "%*d: %63s %63s %7s", local, remote, state) != 3) continue;
        if (tcp_listener_only && strcmp(state, "0A") != 0) continue;
        char *separator = strrchr(local, ':');
        if (separator == NULL) continue;
        *separator++ = '\0';
        char *end = NULL;
        unsigned long port = strtoul(separator, &end, 16);
        if (end == separator || *end != '\0' || port > 65535) continue;
        if ((!*first && fputc(',', stream) == EOF) ||
            fputs("{\"protocol\":", stream) == EOF || json_string(stream, protocol) != 0 ||
            fputs(",\"family\":", stream) == EOF || json_string(stream, family) != 0 ||
            fputs(",\"local_address_hex\":", stream) == EOF || json_string(stream, local) != 0 ||
            fprintf(stream, ",\"local_port\":%lu,\"state\":", port) < 0 ||
            json_string(stream, state) != 0 || fputc('}', stream) == EOF) {
            fclose(file); return -1;
        }
        *first = 0;
        (*count)++;
    }
    int failed = ferror(file);
    if (fclose(file) != 0) failed = 1;
    return failed ? -1 : 0;
}

static int write_listening_sockets(FILE *stream, const char *root) {
    int first = 1;
    size_t count = 0;
    if (fputc('[', stream) == EOF) return -1;
    if (write_socket_file(stream, root, "proc/net/tcp", "tcp", "ipv4", 1, &first, &count) != 0 ||
        write_socket_file(stream, root, "proc/net/tcp6", "tcp", "ipv6", 1, &first, &count) != 0 ||
        write_socket_file(stream, root, "proc/net/udp", "udp", "ipv4", 0, &first, &count) != 0 ||
        write_socket_file(stream, root, "proc/net/udp6", "udp", "ipv6", 0, &first, &count) != 0)
        return -1;
    return fputc(']', stream) == EOF ? -1 : 0;
}

int audit_write_inventory_json(FILE *stream, const char *root) {
    if (stream == NULL || root == NULL || root[0] == '\0') return -1;
    struct utsname system;
    char hostname[256] = "";
    char model[256] = "";
    unsigned long cores = 0;
    unsigned long long total_memory, available_memory, uptime = 0;
    char path[INVENTORY_PATH_MAX];
    if (uname(&system) != 0) memset(&system, 0, sizeof(system));
    (void)gethostname(hostname, sizeof(hostname) - 1);
    read_cpu_info(root, model, sizeof(model), &cores);
    total_memory = read_meminfo_value(root, "MemTotal");
    available_memory = read_meminfo_value(root, "MemAvailable");
    if (make_path(path, sizeof(path), root, "proc/uptime") == 0) {
        FILE *file = fopen(path, "r");
        char line[INVENTORY_LINE_MAX];
        if (file != NULL) {
            int line_status = read_inventory_line(file, line, sizeof(line));
            if (line_status == 1) {
                char *end = NULL;
                errno = 0;
                double seconds = strtod(line, &end);
                if (end != line && (*end == '\0' || isspace((unsigned char)*end)) &&
                    errno != ERANGE && isfinite(seconds) &&
                    seconds >= 0.0 && seconds < (double)ULLONG_MAX)
                    uptime = (unsigned long long)seconds;
            }
            fclose(file);
        }
    }

    if (fprintf(stream, "{\"schema_version\":1,\"collected_at\":%lld,\"system\":{\"os\":",
                (long long)time(NULL)) < 0 || write_os_release(stream, root) != 0 ||
        fputs(",\"kernel\":", stream) == EOF || json_string(stream, system.release) != 0 ||
        fputs(",\"kernel_name\":", stream) == EOF || json_string(stream, system.sysname) != 0 ||
        fputs(",\"architecture\":", stream) == EOF || json_string(stream, system.machine) != 0 ||
        fputs(",\"hostname\":", stream) == EOF || json_string(stream, hostname) != 0 ||
        fprintf(stream, ",\"uptime_seconds\":%llu},\"cpu\":{\"model\":", uptime) < 0 ||
        json_string(stream, model) != 0 ||
        fprintf(stream, ",\"logical_processors\":%lu},\"memory\":{\"total_kb\":%llu,\"available_kb\":%llu},",
                cores, total_memory, available_memory) < 0 ||
        fputs("\"packages\":", stream) == EOF ||
        write_string_array_from_directory(stream, root, "var/log/packages", 0, 0) != 0 ||
        fputs(",\"enabled_services\":", stream) == EOF ||
        write_string_array_from_directory(stream, root, "etc/rc.d", 1, 1) != 0 ||
        fputs(",\"users\":", stream) == EOF || write_accounts(stream, root, 0) != 0 ||
        fputs(",\"groups\":", stream) == EOF || write_accounts(stream, root, 1) != 0 ||
        fputs(",\"mounts\":", stream) == EOF || write_mounts(stream, root) != 0 ||
        fputs(",\"network_interfaces\":", stream) == EOF || write_interfaces(stream) != 0 ||
        fputs(",\"listening_sockets\":", stream) == EOF || write_listening_sockets(stream, root) != 0 ||
        fputs("}", stream) == EOF)
        return -1;
    return 0;
}

int audit_write_inventory_document(FILE *stream, const char *version, const char *root) {
    if (stream == NULL || version == NULL || root == NULL) return -1;
    if (fputs("{\"tool\":\"slacksecchk\",\"version\":", stream) == EOF ||
        json_string(stream, version) != 0 || fputs(",\"inventory\":", stream) == EOF ||
        audit_write_inventory_json(stream, root) != 0 || fputs("}\n", stream) == EOF)
        return -1;
    return 0;
}

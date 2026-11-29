#define _POSIX_C_SOURCE 200809L
#include "system_inventory.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures = 0;

#define ASSERT_TRUE(expr) do { if (!(expr)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); failures++; \
} } while (0)

static int make_directory(const char *path) {
    return mkdir(path, 0700) == 0;
}

static int write_file(const char *path, const char *contents, mode_t mode) {
    int descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    if (descriptor < 0) return 0;
    if (fchmod(descriptor, mode) != 0) {
        close(descriptor);
        unlink(path);
        return 0;
    }
    FILE *file = fdopen(descriptor, "w");
    if (file == NULL) {
        close(descriptor);
        unlink(path);
        return 0;
    }
    int ok = fputs(contents, file) != EOF;
    if (fclose(file) != 0) ok = 0;
    if (!ok) unlink(path);
    return ok;
}

static size_t count_occurrences(const char *start, const char *end, const char *needle) {
    size_t count = 0;
    size_t length = strlen(needle);
    const char *cursor = start;
    while (cursor != NULL && cursor < end) {
        const char *match = strstr(cursor, needle);
        if (match == NULL || match >= end) break;
        count++;
        cursor = match + length;
    }
    return count;
}

static size_t read_stream(FILE *stream, char *output, size_t output_size) {
    if (stream == NULL || output == NULL || output_size == 0) return 0;
    if (fflush(stream) != 0 || fseek(stream, 0, SEEK_SET) != 0) return 0;
    size_t count = fread(output, 1, output_size - 1, stream);
    output[count] = '\0';
    return count;
}

static void test_inventory_fixture(void) {
    /* Arrange */
    char root[] = "/tmp/slacksecchk-inventory-XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL);
    char path[512];
    snprintf(path, sizeof(path), "%s/etc", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/etc/rc.d", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/etc/rc.d/rc.directory", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/proc", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/proc/net", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/var", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/var/log", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/var/log/packages", root); ASSERT_TRUE(make_directory(path));

    snprintf(path, sizeof(path), "%s/etc/os-release", root);
    ASSERT_TRUE(write_file(path,
        "NAME=Slackware\nPRETTY_NAME=\"Slackware Fixture\"\nVERSION_ID=15.0\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/cpuinfo", root);
    ASSERT_TRUE(write_file(path,
        "processor : 0\nmodel name : Fixture CPU\n\nprocessor : 1\nmodel name : Fixture CPU\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/meminfo", root);
    ASSERT_TRUE(write_file(path, "MemTotal: 2048 kB\nMemAvailable: 1024 kB\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/uptime", root);
    ASSERT_TRUE(write_file(path, "1234.50 900.00\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/mounts", root);
    ASSERT_TRUE(write_file(path,
        "/dev/root / ext4 rw,relatime 0 0\n/dev/data /srv ext4 ro,nodev 0 0\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/net/tcp", root);
    ASSERT_TRUE(write_file(path,
        "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 12345\n"
        "1: 0100007F:0051 00000000:0000 01 00000000:00000000 00:00000000 00000000 0 0 12346\n"
        "2: 0100007F:10000 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 12347\n"
        "malformed socket row\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/net/tcp6", root);
    ASSERT_TRUE(write_file(path,
        "sl local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0 0 0 0 0 0 0\n",
        0600));
    snprintf(path, sizeof(path), "%s/proc/net/udp", root);
    ASSERT_TRUE(write_file(path,
        "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "0: 00000000:0035 00000000:0000 07 0 0 0 0 0 0 0\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/net/udp6", root);
    ASSERT_TRUE(write_file(path,
        "sl local_address remote_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        "0: 00000000000000000000000000000000:0036 00000000000000000000000000000000:0000 07 0 0 0 0 0 0 0\n",
        0600));
    snprintf(path, sizeof(path), "%s/etc/passwd", root);
    ASSERT_TRUE(write_file(path,
        "root:private-password-hash:0:0:root:/root:/bin/bash\n"
        "alice:x:1000:100:Alice:/home/alice:/bin/sh\n"
        "empty::2001:2001:Empty:/home/empty:/bin/sh\n"
        "broken:x::100:Broken:/home/broken:/bin/false\n"
        "invalid:x:not-a-number:100:Invalid:/home/invalid:/bin/false\n", 0600));
    snprintf(path, sizeof(path), "%s/etc/group", root);
    ASSERT_TRUE(write_file(path, "root:x:0:\nusers:x:100:alice\ninvalid:x:nope:alice\n", 0600));
    snprintf(path, sizeof(path), "%s/etc/rc.d/rc.sshd", root);
    ASSERT_TRUE(write_file(path, "#!/bin/sh\nexit 0\n", 0755));
    snprintf(path, sizeof(path), "%s/etc/rc.d/rc.disabled", root);
    ASSERT_TRUE(write_file(path, "#!/bin/sh\nexit 0\n", 0644));
    snprintf(path, sizeof(path), "%s/etc/rc.d/rc.alias", root);
    char target[512];
    snprintf(target, sizeof(target), "%s/etc/rc.d/rc.sshd", root);
    ASSERT_TRUE(symlink(target, path) == 0);
    snprintf(path, sizeof(path), "%s/var/log/packages/bash-5.2-x86_64-1", root);
    ASSERT_TRUE(write_file(path, "fixture package record\n", 0600));
    snprintf(path, sizeof(path), "%s/var/log/packages/package-directory", root);
    ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/var/log/packages/package-link", root);
    snprintf(target, sizeof(target), "%s/var/log/packages/bash-5.2-x86_64-1", root);
    ASSERT_TRUE(symlink(target, path) == 0);

    FILE *stream = tmpfile();
    ASSERT_TRUE(stream != NULL);
    if (stream == NULL) return;

    /* Act */
    ASSERT_TRUE(audit_write_inventory_document(stream, "1.1.0.0", root) == 0);
    char output[32768];
    ASSERT_TRUE(read_stream(stream, output, sizeof(output)) > 0);

    /* Assert: system metadata and source parsing. */
    ASSERT_TRUE(strstr(output, "\"schema_version\":1") != NULL);
    ASSERT_TRUE(strstr(output, "\"pretty_name\":\"Slackware Fixture\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"version\":\"15.0\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"model\":\"Fixture CPU\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"logical_processors\":2") != NULL);
    ASSERT_TRUE(strstr(output, "\"total_kb\":2048") != NULL);
    ASSERT_TRUE(strstr(output, "\"available_kb\":1024") != NULL);
    ASSERT_TRUE(strstr(output, "\"uptime_seconds\":1234") != NULL);

    /* Assert: regular files only, and rc. prefix is removed. */
    ASSERT_TRUE(strstr(output, "bash-5.2-x86_64-1") != NULL);
    ASSERT_TRUE(strstr(output, "package-directory") == NULL);
    ASSERT_TRUE(strstr(output, "package-link") == NULL);
    ASSERT_TRUE(strstr(output, "\"sshd\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"disabled\"") == NULL);
    ASSERT_TRUE(strstr(output, "\"alias\"") == NULL);
    ASSERT_TRUE(strstr(output, "\"directory\"") == NULL);

    /* Assert: account credentials and home paths are not disclosed. */
    ASSERT_TRUE(strstr(output, "\"name\":\"alice\",\"uid\":1000") != NULL);
    ASSERT_TRUE(strstr(output, "\"name\":\"empty\",\"uid\":2001") != NULL);
    ASSERT_TRUE(strstr(output, "\"name\":\"broken\"") == NULL);
    ASSERT_TRUE(strstr(output, "\"name\":\"users\",\"gid\":100") != NULL);
    ASSERT_TRUE(strstr(output, "\"shell\":\"/bin/bash\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"shell\":\"/bin/sh\"") != NULL);
    ASSERT_TRUE(strstr(output, "private-password-hash") == NULL);
    ASSERT_TRUE(strstr(output, "/home/alice") == NULL);
    ASSERT_TRUE(strstr(output, "\"/root\"") == NULL);
    ASSERT_TRUE(strstr(output, "invalid") == NULL);

    /* Assert: mounts and socket family/protocol parsing. */
    ASSERT_TRUE(strstr(output, "\"target\":\"/\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"target\":\"/srv\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"protocol\":\"tcp\",\"family\":\"ipv4\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"protocol\":\"tcp\",\"family\":\"ipv6\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"protocol\":\"udp\",\"family\":\"ipv4\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"protocol\":\"udp\",\"family\":\"ipv6\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":80") != NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":443") != NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":53") != NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":54") != NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":81") == NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":65536") == NULL);
    ASSERT_TRUE(strstr(output, "root:private-password-hash") == NULL);
    ASSERT_TRUE(strstr(output, "\"addresses\":[") != NULL);
    fclose(stream);

    /* Cleanup */
    const char *files[] = {
        "etc/os-release", "proc/cpuinfo", "proc/meminfo", "proc/uptime",
        "proc/mounts", "proc/net/tcp", "proc/net/tcp6", "proc/net/udp", "proc/net/udp6",
        "etc/passwd", "etc/group", "etc/rc.d/rc.sshd", "etc/rc.d/rc.disabled",
        "etc/rc.d/rc.alias", "var/log/packages/bash-5.2-x86_64-1", "var/log/packages/package-link"
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", root, files[i]);
        unlink(path);
    }
    const char *directories[] = {
        "etc/rc.d/rc.directory", "etc/rc.d", "etc", "proc/net", "proc",
        "var/log/packages/package-directory", "var/log/packages", "var/log", "var"
    };
    for (size_t i = 0; i < sizeof(directories) / sizeof(directories[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", root, directories[i]);
        rmdir(path);
    }
    rmdir(root);
}

static void test_missing_and_malformed_sources(void) {
    /* Arrange */
    char root[] = "/tmp/slacksecchk-inventory-minimal-XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL);
    char path[512];
    snprintf(path, sizeof(path), "%s/etc", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/proc", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/etc/os-release", root);
    ASSERT_TRUE(write_file(path, "NAME='Fallback OS'\nVERSION_ID=rolling\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/cpuinfo", root);
    ASSERT_TRUE(write_file(path, "Hardware : ARM fixture\nprocessor : 0\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/meminfo", root);
    ASSERT_TRUE(write_file(path, "MemTotal: -1 kB\nMemAvailable: 999999999999999999999999999999 kB\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/uptime", root);
    ASSERT_TRUE(write_file(path, "-1.0 0.0\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/mounts", root);
    FILE *mount_file = fopen(path, "w");
    ASSERT_TRUE(mount_file != NULL);
    if (mount_file != NULL) {
        char oversized_mount[1200];
        memset(oversized_mount, 'X', sizeof(oversized_mount));
        ASSERT_TRUE(fwrite(oversized_mount, 1, sizeof(oversized_mount), mount_file) == sizeof(oversized_mount));
        ASSERT_TRUE(fputc('\n', mount_file) != EOF);
        ASSERT_TRUE(fputs("/dev/crlf /crlf ext4 rw 0 0\r\n", mount_file) >= 0);
        ASSERT_TRUE(fputs("/dev/bad /bad ext4 rw -1 0\n", mount_file) >= 0);
        const char *valid_mount = "/dev/safe /safe ext4 rw 0 0";
        size_t valid_length = strlen(valid_mount);
        char boundary_mount[1023];
        memcpy(boundary_mount, valid_mount, valid_length);
        memset(boundary_mount + valid_length, ' ', sizeof(boundary_mount) - valid_length);
        ASSERT_TRUE(fwrite(boundary_mount, 1, sizeof(boundary_mount), mount_file) == sizeof(boundary_mount));
        ASSERT_TRUE(fclose(mount_file) == 0);
    }
    snprintf(path, sizeof(path), "%s/etc/passwd", root);
    char oversized[1200]; memset(oversized, 'X', sizeof(oversized) - 1); oversized[sizeof(oversized) - 1] = '\0';
    FILE *account_file = fopen(path, "w"); ASSERT_TRUE(account_file != NULL);
    if (account_file != NULL) { fputs(oversized, account_file); fputs("\nvalid:x:1001:100:Valid:/home/valid:/bin/sh\n", account_file); fclose(account_file); }
    snprintf(path, sizeof(path), "%s/proc/net", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/proc/net/tcp", root);
    FILE *socket_file = fopen(path, "w");
    ASSERT_TRUE(socket_file != NULL);
    if (socket_file != NULL) {
        ASSERT_TRUE(fputs("header\n", socket_file) >= 0);
        char oversized_socket[1200];
        memset(oversized_socket, 'S', sizeof(oversized_socket));
        ASSERT_TRUE(fwrite(oversized_socket, 1, sizeof(oversized_socket), socket_file) == sizeof(oversized_socket));
        ASSERT_TRUE(fputc('\n', socket_file) != EOF);
        ASSERT_TRUE(fputs("0: 0100007F:1F90 00000000:0000 0A 0 0 0 0 0 0 0", socket_file) >= 0);
        ASSERT_TRUE(fclose(socket_file) == 0);
    }

    FILE *stream = tmpfile();
    ASSERT_TRUE(stream != NULL);
    if (stream == NULL) return;

    /* Act */
    ASSERT_TRUE(audit_write_inventory_json(stream, root) == 0);
    char output[16384];
    ASSERT_TRUE(read_stream(stream, output, sizeof(output)) > 0);

    /* Assert */
    ASSERT_TRUE(strstr(output, "\"pretty_name\":\"Fallback OS\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"name\":\"Fallback OS\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"version\":\"rolling\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"model\":\"ARM fixture\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"logical_processors\":1") != NULL);
    ASSERT_TRUE(strstr(output, "\"total_kb\":0") != NULL);
    ASSERT_TRUE(strstr(output, "\"available_kb\":0") != NULL);
    ASSERT_TRUE(strstr(output, "\"uptime_seconds\":0") != NULL);
    ASSERT_TRUE(strstr(output, "\"packages\":[]") != NULL);
    ASSERT_TRUE(strstr(output, "\"enabled_services\":[]") != NULL);
    ASSERT_TRUE(strstr(output, "\"users\":[{\"name\":\"valid\",\"uid\":1001") != NULL);
    ASSERT_TRUE(strstr(output, "XXXXXXXXXXXXXXXX") == NULL);
    ASSERT_TRUE(strstr(output, "\"groups\":[]") != NULL);
    ASSERT_TRUE(strstr(output, "\"target\":\"/safe\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"target\":\"/crlf\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"target\":\"/bad\"") == NULL);
    ASSERT_TRUE(strstr(output, "XXXXXXXXXXXXXXXX") == NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":8080") != NULL);
    fclose(stream);

    /* Cleanup */
    snprintf(path, sizeof(path), "%s/etc/os-release", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/cpuinfo", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/meminfo", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/uptime", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/mounts", root); unlink(path);
    snprintf(path, sizeof(path), "%s/etc/passwd", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/net/tcp", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/net", root); rmdir(path);
    snprintf(path, sizeof(path), "%s/etc", root); rmdir(path);
    snprintf(path, sizeof(path), "%s/proc", root); rmdir(path);
    rmdir(root);
}

static void test_package_list_limit(void) {
    /* Arrange */
    char root[] = "/tmp/slacksecchk-inventory-limit-XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL);
    char path[512];
    snprintf(path, sizeof(path), "%s/var", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/var/log", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/var/log/packages", root); ASSERT_TRUE(make_directory(path));
    for (unsigned int i = 0; i < 260; i++) {
        snprintf(path, sizeof(path), "%s/var/log/packages/pkg-%03u", root, i);
        ASSERT_TRUE(write_file(path, "", 0600));
    }

    FILE *stream = tmpfile();
    ASSERT_TRUE(stream != NULL);
    if (stream == NULL) return;

    /* Act */
    ASSERT_TRUE(audit_write_inventory_json(stream, root) == 0);
    char output[65536];
    ASSERT_TRUE(read_stream(stream, output, sizeof(output)) > 0);

    /* Assert */
    const char *packages = strstr(output, "\"packages\":[");
    const char *services = strstr(output, "],\"enabled_services\"");
    ASSERT_TRUE(packages != NULL);
    ASSERT_TRUE(services != NULL);
    if (packages != NULL && services != NULL)
        ASSERT_TRUE(count_occurrences(packages, services, "pkg-") == 256);
    fclose(stream);

    /* Cleanup */
    for (unsigned int i = 0; i < 260; i++) {
        snprintf(path, sizeof(path), "%s/var/log/packages/pkg-%03u", root, i);
        unlink(path);
    }
    snprintf(path, sizeof(path), "%s/var/log/packages", root); rmdir(path);
    snprintf(path, sizeof(path), "%s/var/log", root); rmdir(path);
    snprintf(path, sizeof(path), "%s/var", root); rmdir(path);
    rmdir(root);
}

static void test_source_scan_limits(void) {
    /* Arrange */
    char root[] = "/tmp/slacksecchk-inventory-scan-XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL);
    char path[512];
    snprintf(path, sizeof(path), "%s/etc", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/proc", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/proc/net", root); ASSERT_TRUE(make_directory(path));

    snprintf(path, sizeof(path), "%s/etc/passwd", root);
    FILE *account_file = fopen(path, "w");
    ASSERT_TRUE(account_file != NULL);
    if (account_file != NULL) {
        for (size_t i = 0; i < 4096; i++) ASSERT_TRUE(fputs("malformed-account-record\n", account_file) >= 0);
        ASSERT_TRUE(fputs("late-user:x:2000:2000:Late:/home/late:/bin/sh\n", account_file) >= 0);
        ASSERT_TRUE(fclose(account_file) == 0);
    }

    snprintf(path, sizeof(path), "%s/proc/net/tcp", root);
    FILE *socket_file = fopen(path, "w");
    ASSERT_TRUE(socket_file != NULL);
    if (socket_file != NULL) {
        ASSERT_TRUE(fputs("header\n", socket_file) >= 0);
        for (size_t i = 0; i < 4096; i++) ASSERT_TRUE(fputs("malformed-socket-record\n", socket_file) >= 0);
        ASSERT_TRUE(fputs("0: 0100007F:1F90 00000000:0000 0A 0 0 0 0 0 0 0\n", socket_file) >= 0);
        ASSERT_TRUE(fclose(socket_file) == 0);
    }

    FILE *stream = tmpfile();
    ASSERT_TRUE(stream != NULL);
    if (stream == NULL) return;

    /* Act */
    ASSERT_TRUE(audit_write_inventory_json(stream, root) == 0);
    char output[16384];
    ASSERT_TRUE(read_stream(stream, output, sizeof(output)) > 0);

    /* Assert */
    ASSERT_TRUE(strstr(output, "late-user") == NULL);
    ASSERT_TRUE(strstr(output, "\"listening_sockets\":[]") != NULL);

    fclose(stream);

    /* Cleanup */
    snprintf(path, sizeof(path), "%s/etc/passwd", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/net/tcp", root); unlink(path);
    snprintf(path, sizeof(path), "%s/proc/net", root); rmdir(path);
    snprintf(path, sizeof(path), "%s/etc", root); rmdir(path);
    snprintf(path, sizeof(path), "%s/proc", root); rmdir(path);
    rmdir(root);
}

static void test_invalid_arguments(void) {
    /* Arrange */
    FILE *stream = tmpfile();
    ASSERT_TRUE(stream != NULL);
    if (stream == NULL) return;

    /* Act and Assert */
    ASSERT_TRUE(audit_write_inventory_json(NULL, "/") == -1);
    ASSERT_TRUE(audit_write_inventory_json(stream, NULL) == -1);
    ASSERT_TRUE(audit_write_inventory_json(stream, "") == -1);
    ASSERT_TRUE(audit_write_inventory_document(NULL, "1.0", "/") == -1);
    ASSERT_TRUE(audit_write_inventory_document(stream, NULL, "/") == -1);
    ASSERT_TRUE(audit_write_inventory_document(stream, "1.0", NULL) == -1);
    fclose(stream);
}

int main(void) {
    test_inventory_fixture();
    test_missing_and_malformed_sources();
    test_package_list_limit();
    test_source_scan_limits();
    test_invalid_arguments();

    if (failures != 0) {
        fprintf(stderr, "%d assertion(s) failed.\n", failures);
        return EXIT_FAILURE;
    }
    puts("All system inventory tests passed.");
    return EXIT_SUCCESS;
}

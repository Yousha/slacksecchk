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

static void test_inventory_fixture(void) {
    /* Arrange */
    char root[] = "/tmp/slacksecchk-inventory-XXXXXX";
    ASSERT_TRUE(mkdtemp(root) != NULL);
    char path[512];
    snprintf(path, sizeof(path), "%s/etc", root); ASSERT_TRUE(make_directory(path));
    snprintf(path, sizeof(path), "%s/etc/rc.d", root); ASSERT_TRUE(make_directory(path));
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
    ASSERT_TRUE(write_file(path, "/dev/root / ext4 rw,relatime 0 0\n", 0600));
    snprintf(path, sizeof(path), "%s/proc/net/tcp", root);
    ASSERT_TRUE(write_file(path, "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 12345\n", 0600));
    snprintf(path, sizeof(path), "%s/etc/passwd", root);
    ASSERT_TRUE(write_file(path, "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:100:Alice:/home/alice:/bin/sh\n", 0600));
    snprintf(path, sizeof(path), "%s/etc/group", root);
    ASSERT_TRUE(write_file(path, "root:x:0:\nusers:x:100:alice\n", 0600));
    snprintf(path, sizeof(path), "%s/etc/rc.d/rc.sshd", root);
    ASSERT_TRUE(write_file(path, "#!/bin/sh\nexit 0\n", 0755));
    snprintf(path, sizeof(path), "%s/var/log/packages/bash-5.2-x86_64-1", root);
    ASSERT_TRUE(write_file(path, "fixture package record\n", 0600));

    FILE *stream = tmpfile();
    ASSERT_TRUE(stream != NULL);
    if (stream == NULL) return;

    /* Act */
    ASSERT_TRUE(audit_write_inventory_document(stream, "1.1.0.0", root) == 0);
    ASSERT_TRUE(fflush(stream) == 0);
    ASSERT_TRUE(fseek(stream, 0, SEEK_SET) == 0);
    char output[16384];
    size_t count = fread(output, 1, sizeof(output) - 1, stream);
    output[count] = '\0';

    /* Assert */
    ASSERT_TRUE(strstr(output, "\"schema_version\":1") != NULL);
    ASSERT_TRUE(strstr(output, "\"PRETTY_NAME\"") == NULL);
    ASSERT_TRUE(strstr(output, "Slackware Fixture") != NULL);
    ASSERT_TRUE(strstr(output, "\"version\":\"15.0\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"model\":\"Fixture CPU\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"logical_processors\":2") != NULL);
    ASSERT_TRUE(strstr(output, "\"total_kb\":2048") != NULL);
    ASSERT_TRUE(strstr(output, "bash-5.2-x86_64-1") != NULL);
    ASSERT_TRUE(strstr(output, "\"sshd\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"name\":\"alice\",\"uid\":1000") != NULL);
    ASSERT_TRUE(strstr(output, "\"name\":\"users\",\"gid\":100") != NULL);
    ASSERT_TRUE(strstr(output, "\"target\":\"/\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"protocol\":\"tcp\"") != NULL);
    ASSERT_TRUE(strstr(output, "\"local_port\":80") != NULL);
    ASSERT_TRUE(strstr(output, "\"addresses\":[") != NULL);
    ASSERT_TRUE(strstr(output, "root:x:0:0") == NULL);
    fclose(stream);

    /* Cleanup */
    const char *files[] = {
        "etc/os-release", "proc/cpuinfo", "proc/meminfo", "proc/uptime",
        "proc/mounts", "proc/net/tcp", "etc/passwd", "etc/group", "etc/rc.d/rc.sshd",
        "var/log/packages/bash-5.2-x86_64-1"
    };
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", root, files[i]);
        unlink(path);
    }
    const char *directories[] = {
        "etc/rc.d", "etc", "proc/net", "proc", "var/log/packages", "var/log", "var"
    };
    for (size_t i = 0; i < sizeof(directories) / sizeof(directories[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", root, directories[i]);
        rmdir(path);
    }
    rmdir(root);
}

int main(void) {
    test_inventory_fixture();
    if (failures != 0) {
        fprintf(stderr, "%d assertion(s) failed.\n", failures);
        return EXIT_FAILURE;
    }
    puts("All system inventory tests passed.");
    return EXIT_SUCCESS;
}

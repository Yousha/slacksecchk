#define _POSIX_C_SOURCE 200809L
#include "cli_output.h"
#include "audit_utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define ASSERT_TRUE(expr) do { if (!(expr)) { \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); failures++; \
} } while (0)

static void add_finding(const char *rule_id, const char *status) {
    audit_finding_t finding;
    memset(&finding, 0, sizeof(finding));
    snprintf(finding.rule_id, sizeof(finding.rule_id), "%s", rule_id);
    snprintf(finding.title, sizeof(finding.title), "%s result", rule_id);
    snprintf(finding.description, sizeof(finding.description), "%s result", rule_id);
    snprintf(finding.severity, sizeof(finding.severity), "%s",
             strcmp(status, AUDIT_STATUS_FAIL) == 0 ? AUDIT_SEVERITY_HIGH : AUDIT_SEVERITY_INFO);
    snprintf(finding.category, sizeof(finding.category), "test");
    snprintf(finding.status, sizeof(finding.status), "%s", status);
    ASSERT_TRUE(audit_finding_add(&finding) == 0);
}

static size_t read_stream(FILE *stream, char *buffer, size_t capacity) {
    if (stream == NULL || buffer == NULL || capacity == 0)
        return 0;
    rewind(stream);
    size_t count = fread(buffer, 1, capacity - 1, stream);
    buffer[count] = '\0';
    return count;
}

static void test_system_information_output(void) {
    FILE *stream = tmpfile();
    char output[1024];

    ASSERT_TRUE(stream != NULL);
    ASSERT_TRUE(audit_cli_write_system_information(stream, "host01", "Slackware 15.0",
                "6.1.XX", "x86_64", "2026-12-01 00:30:00") == 0);
    read_stream(stream, output, sizeof(output));

    ASSERT_TRUE(strstr(output, "System Information\n") != NULL);
    ASSERT_TRUE(strstr(output, "------------------\n") != NULL);
    ASSERT_TRUE(strstr(output, "Hostname:      host01\n") != NULL);
    ASSERT_TRUE(strstr(output, "Distribution:  Slackware 15.0\n") != NULL);
    ASSERT_TRUE(strstr(output, "Kernel:        6.1.XX\n") != NULL);
    ASSERT_TRUE(strstr(output, "Architecture:  x86_64\n") != NULL);
    ASSERT_TRUE(strstr(output, "Scan started:  2026-12-01 00:30:00\n") != NULL);
    ASSERT_TRUE(audit_cli_write_system_information(NULL, NULL, NULL, NULL, NULL, NULL) == -1);

    if (stream != NULL)
        fclose(stream);
}

static void test_summary_counts_and_status(void) {
    audit_cli_summary_t summary;
    audit_reset_summary();

    add_finding("SSC-TEST-PASS", AUDIT_STATUS_PASS);
    add_finding("SSC-TEST-INFO", AUDIT_STATUS_INFO);
    add_finding("SSC-TEST-WARN", AUDIT_STATUS_WARN);
    add_finding("SSC-TEST-FAIL", AUDIT_STATUS_FAIL);
    add_finding("SSC-TEST-SKIP", AUDIT_STATUS_NOT_APPLICABLE);
    add_finding("SSC-TEST-ERROR", AUDIT_STATUS_ERROR);

    audit_cli_collect_summary(&summary);
    ASSERT_TRUE(summary.total_checks == 6);
    ASSERT_TRUE(summary.passed == 2);
    ASSERT_TRUE(summary.warnings == 1);
    ASSERT_TRUE(summary.failures == 1);
    ASSERT_TRUE(summary.skipped == 1);
    ASSERT_TRUE(summary.execution_errors == 1);
    ASSERT_TRUE(strcmp(audit_cli_final_status(&summary), "FAILURE") == 0);

    audit_reset_summary();
    add_finding("SSC-TEST-ERROR", AUDIT_STATUS_ERROR);
    audit_cli_collect_summary(&summary);
    ASSERT_TRUE(strcmp(audit_cli_final_status(&summary), "ERROR") == 0);

    audit_reset_summary();
    add_finding("SSC-TEST-WARN", AUDIT_STATUS_WARN);
    audit_cli_collect_summary(&summary);
    ASSERT_TRUE(strcmp(audit_cli_final_status(&summary), "WARNING") == 0);

    audit_reset_summary();
    add_finding("SSC-TEST-PASS", AUDIT_STATUS_PASS);
    audit_cli_collect_summary(&summary);
    ASSERT_TRUE(strcmp(audit_cli_final_status(&summary), "SUCCESS") == 0);
    ASSERT_TRUE(audit_cli_final_status(NULL) != NULL);
    audit_reset_summary();
}

static void test_summary_output(void) {
    audit_cli_summary_t summary = {6, 2, 1, 1, 1, 1};
    FILE *stream = tmpfile();
    char output[2048];

    ASSERT_TRUE(stream != NULL);
    ASSERT_TRUE(audit_cli_write_summary(stream, &summary, 1.25,
                "./slacksecchk-report.json") == 0);
    read_stream(stream, output, sizeof(output));

    ASSERT_TRUE(strstr(output, "Audit Summary\n") != NULL);
    ASSERT_TRUE(strstr(output, "Total checks:       6\n") != NULL);
    ASSERT_TRUE(strstr(output, "Passed:              2\n") != NULL);
    ASSERT_TRUE(strstr(output, "Warnings:            1\n") != NULL);
    ASSERT_TRUE(strstr(output, "Failures:            1\n") != NULL);
    ASSERT_TRUE(strstr(output, "Skipped:             1\n") != NULL);
    ASSERT_TRUE(strstr(output, "Execution errors:    1\n") != NULL);
    ASSERT_TRUE(strstr(output, "Audit duration:      1.25 seconds\n") != NULL);
    ASSERT_TRUE(strstr(output, "Final status:        FAILURE\n") != NULL);
    ASSERT_TRUE(strstr(output, "JSON: ./slacksecchk-report.json\n") != NULL);
    ASSERT_TRUE(audit_cli_write_summary(NULL, &summary, 1.0, "report.json") == -1);
    ASSERT_TRUE(audit_cli_write_summary(stream, NULL, 1.0, "report.json") == -1);

    if (stream != NULL)
        fclose(stream);
}

int main(void) {
    test_system_information_output();
    test_summary_counts_and_status();
    test_summary_output();

    if (failures != 0) {
        fprintf(stderr, "%d assertion(s) failed.\n", failures);
        return EXIT_FAILURE;
    }
    puts("All CLI output tests passed.");
    return EXIT_SUCCESS;
}

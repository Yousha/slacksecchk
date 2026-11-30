#include "cli_output.h"
#include "audit_utils.h"

#include <string.h>

void audit_cli_collect_summary(audit_cli_summary_t *summary) {
    if (summary == NULL)
        return;

    memset(summary, 0, sizeof(*summary));
    summary->total_checks = (unsigned long)audit_finding_count();

    for (size_t i = 0; i < audit_finding_count(); i++) {
        const audit_finding_t *finding = audit_finding_get(i);
        if (finding == NULL)
            continue;

        if (strcmp(finding->status, AUDIT_STATUS_PASS) == 0 ||
            strcmp(finding->status, AUDIT_STATUS_INFO) == 0) {
            /* Informational results are non-adverse and count as passed. */
            summary->passed++;
        } else if (strcmp(finding->status, AUDIT_STATUS_WARN) == 0) {
            summary->warnings++;
        } else if (strcmp(finding->status, AUDIT_STATUS_FAIL) == 0) {
            summary->failures++;
        } else if (strcmp(finding->status, AUDIT_STATUS_NOT_APPLICABLE) == 0) {
            summary->skipped++;
        } else if (strcmp(finding->status, AUDIT_STATUS_ERROR) == 0) {
            summary->execution_errors++;
        }
    }
}

const char *audit_cli_final_status(const audit_cli_summary_t *summary) {
    if (summary == NULL)
        return "ERROR";
    if (summary->failures > 0)
        return "FAILURE";
    if (summary->execution_errors > 0)
        return "ERROR";
    if (summary->warnings > 0)
        return "WARNING";
    return "SUCCESS";
}

int audit_cli_write_system_information(FILE *stream, const char *hostname,
                                       const char *distribution, const char *kernel,
                                       const char *architecture, const char *scan_started) {
    if (stream == NULL)
        return -1;

    if (fprintf(stream,
                "System Information\n"
                "------------------\n"
                "Hostname:      %s\n"
                "Distribution:  %s\n"
                "Kernel:        %s\n"
                "Architecture:  %s\n"
                "Scan started:  %s\n",
                hostname != NULL ? hostname : "Unknown",
                distribution != NULL ? distribution : "Unknown",
                kernel != NULL ? kernel : "Unknown",
                architecture != NULL ? architecture : "Unknown",
                scan_started != NULL ? scan_started : "Unknown") < 0)
        return -1;
    return 0;
}

int audit_cli_write_summary(FILE *stream, const audit_cli_summary_t *summary,
                            double duration_seconds, const char *report_path) {
    if (stream == NULL || summary == NULL)
        return -1;
    if (duration_seconds < 0.0)
        duration_seconds = 0.0;

    if (fprintf(stream,
                "Audit Summary\n"
                "------------------\n"
                "\n"
                "Total checks:       %lu\n"
                "Passed:              %lu\n"
                "Warnings:            %lu\n"
                "Failures:            %lu\n"
                "Skipped:             %lu\n"
                "Execution errors:    %lu\n"
                "\n"
                "Audit duration:      %.2f seconds\n"
                "Final status:        %s\n"
                "\n"
                "Report files:\n"
                "  JSON: %s\n",
                summary->total_checks, summary->passed, summary->warnings,
                summary->failures, summary->skipped, summary->execution_errors,
                duration_seconds, audit_cli_final_status(summary),
                report_path != NULL ? report_path : "Unavailable") < 0)
        return -1;
    return 0;
}

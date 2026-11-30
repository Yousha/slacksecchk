#ifndef CLI_OUTPUT_H
#define CLI_OUTPUT_H

#include <stdio.h>

typedef struct {
    unsigned long total_checks;
    unsigned long passed;
    unsigned long warnings;
    unsigned long failures;
    unsigned long skipped;
    unsigned long execution_errors;
} audit_cli_summary_t;

/* Collect text-summary counters from the structured findings. */
void audit_cli_collect_summary(audit_cli_summary_t *summary);

/* Return SUCCESS, WARNING, ERROR, or FAILURE according to summary severity. */
const char *audit_cli_final_status(const audit_cli_summary_t *summary);

/* Write the human-readable system-information header. */
int audit_cli_write_system_information(FILE *stream, const char *hostname,
                                       const char *distribution, const char *kernel,
                                       const char *architecture, const char *scan_started);

/* Write the human-readable audit summary footer. */
int audit_cli_write_summary(FILE *stream, const audit_cli_summary_t *summary,
                            double duration_seconds, const char *report_path);

#endif

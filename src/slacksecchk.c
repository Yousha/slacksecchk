/**
 * Name: SlackSecChk
 * Description: A C tool to audit Slackware Linux(>=14) security against CIS, NSA, and DISA benchmarks
 * Version: VERSION.txt
 * Locale: en_International
 * Last update: 2026
 * Architecture: x86 / x86_64
 * Compiler: GCC
 * Builder: GNU Make
 * License: GPL-3.0
 * Copyright: Copyright 2025-2026 Yousha Aleayoub.
 * Producer: Yousha Aleayoub
 * Maintainer: Yousha Aleayoub
 * Contact: yousha.a@hotmail.com
 * Link: http://yousha.blog.ir
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "cli_output.h"
#include "rules.h"
#include "audit_utils.h"
#include "system_inventory.h"
#define printf audit_printf

#define RUN_RULE(rule_id, category, check_call) do { \
   audit_set_current_rule(rule_id, category); \
   check_call; \
} while (0)

#ifndef SLACKSECCHK_VERSION
#error "SLACKSECCHK_VERSION must be supplied by the Makefile from VERSION.txt"
#endif

#define SLACKSECCHK_JSON_REPORT "./slacksecchk-report.json"

static void collect_system_information(char *hostname, size_t hostname_size,
                                        char *distribution, size_t distribution_size,
                                        char *kernel, size_t kernel_size,
                                        char *architecture, size_t architecture_size,
                                        char *scan_started, size_t scan_started_size,
                                        time_t scan_start) {
   struct utsname system_info;
   if (gethostname(hostname, hostname_size) != 0)
      snprintf(hostname, hostname_size, "Unknown");
   hostname[hostname_size - 1] = '\0';

   FILE *version_file = fopen("/etc/slackware-version", "r");
   if (version_file != NULL) {
      if (fgets(distribution, (int)distribution_size, version_file) == NULL)
         snprintf(distribution, distribution_size, "Unknown");
      fclose(version_file);
      distribution[strcspn(distribution, "\r\n")] = '\0';
      if (distribution[0] == '\0')
         snprintf(distribution, distribution_size, "Unknown");
   } else {
      snprintf(distribution, distribution_size, "Unknown");
   }

   if (uname(&system_info) == 0) {
      snprintf(kernel, kernel_size, "%s", system_info.release);
      snprintf(architecture, architecture_size, "%s", system_info.machine);
   } else {
      snprintf(kernel, kernel_size, "Unknown");
      snprintf(architecture, architecture_size, "Unknown");
   }

   struct tm local_start;
   if (localtime_r(&scan_start, &local_start) == NULL ||
       strftime(scan_started, scan_started_size, "%Y-%m-%d %H:%M:%S", &local_start) == 0)
      snprintf(scan_started, scan_started_size, "Unknown");
}

static double scan_elapsed_seconds(const struct timespec *start, int start_valid,
                                   time_t wall_start) {
   struct timespec finish;
   if (start_valid && clock_gettime(CLOCK_MONOTONIC, &finish) == 0) {
      double seconds = (double)(finish.tv_sec - start->tv_sec);
      seconds += (double)(finish.tv_nsec - start->tv_nsec) / 1000000000.0;
      return seconds >= 0.0 ? seconds : 0.0;
   }
   double elapsed = difftime(time(NULL), wall_start);
   return elapsed >= 0.0 ? elapsed : 0.0;
}

static int write_json_report_file(const char *path) {
   if (path == NULL || path[0] == '\0')
      return -1;

   int descriptor = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0600);
   if (descriptor < 0)
      return -1;

   struct stat status;
   if (fstat(descriptor, &status) != 0 || !S_ISREG(status.st_mode) || status.st_nlink != 1 ||
       fchmod(descriptor, 0600) != 0 || ftruncate(descriptor, 0) != 0 ||
       lseek(descriptor, 0, SEEK_SET) < 0) {
      close(descriptor);
      return -1;
   }

   FILE *stream = fdopen(descriptor, "w");
   if (stream == NULL) {
      close(descriptor);
      return -1;
   }

   int result = audit_write_json_summary(stream, SLACKSECCHK_VERSION);
   if (fclose(stream) != 0)
      result = -1;
   return result;
}

static void print_usage(FILE *stream) {
   fprintf(stream,
      "Usage: slacksecchk [OPTIONS]\n"
      "Run the configured Slackware security audit.\n\n"
      "Options:\n"
      "  -h, --help           Show this help and exit.\n"
      "  -V, --version        Show version information and exit.\n"
      "      --color=MODE     Color mode: auto, always, or never.\n"
      "      --no-color       Disable colored output.\n"
      "      --format=text    Human-readable output (default).\n"
      "      --format=json    Emit a machine-readable JSON summary.\n"
      "      --format=sarif   Emit a SARIF 2.1.0 report.\n"
      "      --inventory      Emit system inventory only (JSON).\n"
      "                       Combine with --format=json to include inventory in an audit report.\n"
      "      --remediation-plan Emit manual remediation recommendations (dry-run JSON).\n");
}

/**
 * @brief Entry point for slacksecchk program.
 *
 * @return 0 when the audit completes, 2 for invalid command-line arguments.
 */
int main(int argc, char *argv[]) {
   int show_help = 0;
   int show_version = 0;
   int color_mode = AUDIT_COLOR_AUTO;
   int output_format = 0; /* 0=text, 1=JSON, 2=SARIF */
   int inventory_requested = 0;
   int remediation_plan_requested = 0;

   for (int i = 1; i < argc; i++) {
      if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
         show_help = 1;
      } else if (strcmp(argv[i], "-V") == 0 || strcmp(argv[i], "--version") == 0) {
         show_version = 1;
      } else if (strcmp(argv[i], "--no-color") == 0 || strcmp(argv[i], "--color=never") == 0) {
         color_mode = AUDIT_COLOR_NEVER;
      } else if (strcmp(argv[i], "--color=always") == 0) {
         color_mode = AUDIT_COLOR_ALWAYS;
      } else if (strcmp(argv[i], "--color=auto") == 0) {
         color_mode = AUDIT_COLOR_AUTO;
      } else if (strcmp(argv[i], "--format=json") == 0) {
         output_format = 1;
      } else if (strcmp(argv[i], "--format=sarif") == 0) {
         output_format = 2;
      } else if (strcmp(argv[i], "--format=text") == 0) {
         output_format = 0;
      } else if (strcmp(argv[i], "--remediation-plan") == 0) {
         remediation_plan_requested = 1;
      } else if (strcmp(argv[i], "--inventory") == 0) {
         inventory_requested = 1;
      } else {
         fprintf(stderr, "slacksecchk: unknown option: %s\n", argv[i]);
         print_usage(stderr);
         return 2;
      }
   }

   if (show_help) {
      print_usage(stdout);
      return 0;
   }
   if (show_version) {
      printf("slacksecchk %s\n", SLACKSECCHK_VERSION);
      return 0;
   }
   if (remediation_plan_requested && output_format == 2) {
      fprintf(stderr, "slacksecchk: --remediation-plan cannot be combined with --format=sarif\\n");
      return 2;
   }
   if (remediation_plan_requested && inventory_requested) {
      fprintf(stderr, "slacksecchk: --remediation-plan cannot be combined with --inventory\\n");
      return 2;
   }
   if (inventory_requested && output_format == 2) {
      fprintf(stderr, "slacksecchk: --inventory cannot be combined with --format=sarif\n");
      return 2;
   }
   if (inventory_requested && output_format != 1) {
      return audit_write_inventory_document(stdout, SLACKSECCHK_VERSION, "/") == 0 ? 0 : 2;
   }
   audit_reset_summary();
   audit_set_json_output(output_format != 0 || remediation_plan_requested);
   audit_set_inventory_output(inventory_requested);
   audit_set_color_mode(color_mode);

   time_t scan_start_wall = time(NULL);
   struct timespec scan_start_monotonic;
   int monotonic_start_valid = clock_gettime(CLOCK_MONOTONIC, &scan_start_monotonic) == 0;

   if (output_format == 0 && !remediation_plan_requested) {
      char hostname[256];
      char distribution[256];
      char kernel[128];
      char architecture[64];
      char scan_started[32];
      collect_system_information(hostname, sizeof(hostname), distribution, sizeof(distribution),
                                 kernel, sizeof(kernel), architecture, sizeof(architecture),
                                 scan_started, sizeof(scan_started), scan_start_wall);
      printf("\n");
      printf("slacksecchk %s\n", SLACKSECCHK_VERSION);
      printf("Slackware Security Configuration Checker\n\n");
      if (audit_cli_write_system_information(stdout, hostname, distribution, kernel,
                                             architecture, scan_started) != 0)
         return 2;
      printf("\n");
   }
   printf("slacksecchk: Auditing system security...\n");

   /* Classic CIS-style checks */
   RUN_RULE("SSC-FILE-PERMISSIONS-PASSWD", "filesystem", check_file_permissions("/etc/passwd", 0644));
   RUN_RULE("SSC-FILE-PERMISSIONS-SHADOW", "filesystem", check_file_permissions("/etc/shadow", 0600));
   RUN_RULE("SSC-PASSWORD-POLICY", "accounts", check_password_policy());
   RUN_RULE("SSC-SERVICE-SSH", "services", check_service("ssh"));
   RUN_RULE("SSC-DISABLED-SERVICE-TELNET", "services", check_disabled_service("telnet"));
   RUN_RULE("SSC-DISABLED-SERVICE-VSFTPD", "services", check_disabled_service("vsftpd"));
   RUN_RULE("SSC-USER-PASSWORD-EXPIRATION", "accounts", check_user_password_expiration());
   RUN_RULE("SSC-ACCESS-CONTROL", "general", check_access_control());
   RUN_RULE("SSC-SERVICES", "services", check_services());
   RUN_RULE("SSC-UNNECESSARY-PACKAGES", "packages", check_unnecessary_packages());
   RUN_RULE("SSC-UMASK-SETTINGS", "system", check_umask_settings());
   RUN_RULE("SSC-CORE-DUMPS", "system", check_core_dumps());
   RUN_RULE("SSC-EMPTY-PASSWORDS", "accounts", check_empty_passwords());
   RUN_RULE("SSC-UNUSED-KERNEL-MODULES", "kernel", check_unused_kernel_modules());
   RUN_RULE("SSC-SENSITIVE-COMMANDS", "system", check_sensitive_commands());
   RUN_RULE("SSC-CRON-JOBS", "system", check_cron_jobs());
   RUN_RULE("SSC-CRON-AT-PERMISSIONS", "system", check_cron_at_permissions());
   RUN_RULE("SSC-TIME-SYNCHRONIZATION", "system", check_time_synchronization());
   RUN_RULE("SSC-SELINUX-APPARMOR", "system", check_selinux_apparmor());
   RUN_RULE("SSC-BOOTLOADER-PASSWORD", "boot", check_bootloader_password());
   RUN_RULE("SSC-SECURE-MOUNT-OPTIONS", "filesystem", check_secure_mount_options());
   RUN_RULE("SSC-ELILO-PASSWORD", "boot", check_elilo_password());
   /* DISA STIG checks */
   RUN_RULE("SSC-CORE-DUMP-RESTRICTION", "system", check_core_dump_restriction());
   RUN_RULE("SSC-CRYPTO-POLICY", "system", check_crypto_policy());
   /* NSA Hardening Guide checks */
   RUN_RULE("SSC-IP-FORWARDING", "kernel", check_ip_forwarding());
   RUN_RULE("SSC-PACKET-REDIRECTION", "kernel", check_packet_redirection());
   RUN_RULE("SSC-SOURCE-ROUTED-PACKETS", "kernel", check_source_routed_packets());
   RUN_RULE("SSC-ICMP-REDIRECTS", "kernel", check_icmp_redirects());
   RUN_RULE("SSC-IPV6-ROUTER-ADVERTISEMENTS", "kernel", check_ipv6_router_advertisements());
   /* === Expanded Slackware-focused audits (v1.1.0.0) === */

   /* 1. Package & update surface */
   RUN_RULE("SSC-SLACKPKG-INSTALLED", "general", check_slackpkg_installed());
   RUN_RULE("SSC-PACKAGE-UPDATE-AGE", "packages", check_package_update_age());
   RUN_RULE("SSC-PACKAGES-DIR-PERMISSIONS", "packages", check_packages_dir_permissions());
   /* 2. rc.d service model */
   RUN_RULE("SSC-RC-D-ENABLED-SERVICES", "services", check_rc_d_enabled_services());
   RUN_RULE("SSC-RC-SCRIPT-PERMISSIONS", "services", check_rc_script_permissions());
   RUN_RULE("SSC-RC-LOCAL-AND-M", "services", check_rc_local_and_M());
   /* 3. Bootloader expansions */
   RUN_RULE("SSC-GRUB-PASSWORD-ENHANCED", "boot", check_grub_password_enhanced());
   RUN_RULE("SSC-BOOTLOADER-CONFIG-PERMISSIONS", "boot", check_bootloader_config_permissions());
   /* 4. Kernel & sysctl expansions */
   RUN_RULE("SSC-KERNEL-HARDENING-SYSCTLS", "kernel", check_kernel_hardening_sysctls());
   RUN_RULE("SSC-UNWANTED-KERNEL-MODULES", "kernel", check_unwanted_kernel_modules());
   /* 5. Authentication & accounts */
   RUN_RULE("SSC-SECURETTY", "accounts", check_securetty());
   RUN_RULE("SSC-PAM-PASSWORD-QUALITY", "accounts", check_pam_password_quality());
   RUN_RULE("SSC-EMPTY-OR-LOCKED-SHELL-ACCOUNTS", "accounts", check_empty_or_locked_shell_accounts());
   RUN_RULE("SSC-SUDO-CONFIG", "accounts", check_sudo_config());
   RUN_RULE("SSC-SSH-EFFECTIVE-CONFIG", "accounts", check_ssh_effective_config());
   RUN_RULE("SSC-SSH-HOST-KEY-PERMISSIONS", "accounts", check_ssh_host_key_permissions());
   RUN_RULE("SSC-USER-HOME-SECURITY", "accounts", check_user_home_security());
   RUN_RULE("SSC-ACCOUNT-AGING-SHELL-POLICY", "accounts", check_account_aging_shell_policy());
   /* 6. Filesystem & mounts */
   RUN_RULE("SSC-FSTAB-SECURE-OPTIONS", "filesystem", check_fstab_secure_options());
   RUN_RULE("SSC-TMP-SEPARATION", "filesystem", check_tmp_separation());
   RUN_RULE("SSC-PROC-HIDEPID", "filesystem", check_proc_hidepid());
   RUN_RULE("SSC-UNEXPECTED-WORLD-WRITABLE-DIRS", "filesystem", check_unexpected_world_writable_dirs());
   /* 7. Network & listening services */
   RUN_RULE("SSC-FIREWALL-SERVICE-EXPOSURE", "network", check_firewall_service_exposure());
   RUN_RULE("SSC-INETD-XINETD", "services", check_inetd_xinetd());
   /* 8. Logging & integrity */
   RUN_RULE("SSC-SYSLOG-REMOTE", "logging", check_syslog_remote());
   RUN_RULE("SSC-SENSITIVE-LOG-PERMISSIONS", "logging", check_sensitive_log_permissions());
   /* 9. Misc high-signal */
   RUN_RULE("SSC-X11-NOLISTEN", "general", check_x11_nolisten());
   RUN_RULE("SSC-ISSUE-FILES", "system", check_issue_files());
   if (remediation_plan_requested) {
      if (audit_write_remediation_plan(stdout, SLACKSECCHK_VERSION) != 0)
         return 2;
      return audit_summary_exit_code();
   }
   if (output_format == 1) {
      if (audit_write_json_summary(stdout, SLACKSECCHK_VERSION) != 0)
         return 2;
      return audit_summary_exit_code();
   }
   if (output_format == 2) {
      if (audit_write_sarif_report(stdout, SLACKSECCHK_VERSION) != 0)
         return 2;
      return audit_summary_exit_code();
   }

   printf("\n");
   printf("slacksecchk: Audit has finished.\n");
   printf("\n");

   if (output_format == 0 && !remediation_plan_requested) {
      audit_cli_summary_t cli_summary;
      audit_cli_collect_summary(&cli_summary);
      double duration = scan_elapsed_seconds(&scan_start_monotonic,
                                             monotonic_start_valid, scan_start_wall);
      const char *report_path = SLACKSECCHK_JSON_REPORT;
      if (write_json_report_file(SLACKSECCHK_JSON_REPORT) != 0) {
         fprintf(stderr, "slacksecchk: unable to write JSON report: %s\n",
                 SLACKSECCHK_JSON_REPORT);
         report_path = "Unavailable";
      }
      if (audit_cli_write_summary(stdout, &cli_summary, duration, report_path) != 0)
         return 2;
   }
   return 0;
}

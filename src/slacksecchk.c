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

#include <stdio.h>
#include <string.h>
#include "rules.h"
#include "audit_utils.h"
#include "system_inventory.h"
#define printf audit_printf

#define RUN_RULE(rule_id, category, check_call) do { \
   if (audit_rule_is_enabled(rule_id)) { \
      audit_set_current_rule(rule_id, category); \
      check_call; \
   } \
} while (0)

#ifndef SLACKSECCHK_VERSION
#error "SLACKSECCHK_VERSION must be supplied by the Makefile from VERSION.txt"
#endif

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
      "      --remediation-plan Emit manual remediation recommendations (dry-run JSON).\n"
      "      --config=FILE    Load rule settings from FILE.\n"
      "      --enable-rule=ID Enable one audit rule.\n"
      "      --disable-rule=ID Disable one audit rule.\n"
      "      --min-severity=LEVEL Filter findings below INFO, LOW, MEDIUM, HIGH, or CRITICAL.\n");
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
   const char *config_path = NULL;
   const char *minimum_severity = NULL;
   const char *override_ids[AUDIT_RULE_OVERRIDE_MAX];
   int override_enabled[AUDIT_RULE_OVERRIDE_MAX];
   size_t override_count = 0;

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
      } else if (strncmp(argv[i], "--config=", 9) == 0 && argv[i][9] != '\0') {
         config_path = argv[i] + 9;
      } else if ((strncmp(argv[i], "--enable-rule=", 14) == 0 && argv[i][14] != '\0') ||
                 (strncmp(argv[i], "--disable-rule=", 15) == 0 && argv[i][15] != '\0')) {
         int enabled = strncmp(argv[i], "--enable-rule=", 14) == 0;
         const char *rule_id = argv[i] + (enabled ? 14 : 15);
         if (override_count >= AUDIT_RULE_OVERRIDE_MAX) {
            fprintf(stderr, "slacksecchk: too many rule overrides\n");
            return 2;
         }
         override_ids[override_count] = rule_id;
         override_enabled[override_count++] = enabled;
      } else if (strncmp(argv[i], "--min-severity=", 15) == 0 && argv[i][15] != '\0') {
         minimum_severity = argv[i] + 15;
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
   if (config_path != NULL) {
      FILE *config = fopen(config_path, "r");
      if (config == NULL || audit_rule_load_config(config) != 0) {
         fprintf(stderr, "slacksecchk: cannot read valid rule configuration: %s\n", config_path);
         if (config != NULL) fclose(config);
         return 2;
      }
      fclose(config);
   }
   for (size_t i = 0; i < override_count; i++) {
      if (audit_rule_set_enabled(override_ids[i], override_enabled[i]) != 0) {
         fprintf(stderr, "slacksecchk: invalid rule ID: %s\n", override_ids[i]);
         return 2;
      }
   }
   if (minimum_severity != NULL && audit_rule_set_minimum_severity(minimum_severity) != 0) {
      fprintf(stderr, "slacksecchk: invalid minimum severity: %s\n", minimum_severity);
      return 2;
   }
   audit_set_json_output(output_format != 0 || remediation_plan_requested);
   audit_set_inventory_output(inventory_requested);
   audit_set_color_mode(color_mode);
   printf("\n");
   printf("slacksecchk %s\n", SLACKSECCHK_VERSION);
   printf("slacksecchk: Auditing system security...\n");

   /* Classic CIS-style checks */
   RUN_RULE("SSC-FILE-PERMISSIONS-PASSWD", "filesystem", check_file_permissions("/etc/passwd", 0644));
   RUN_RULE("SSC-FILE-PERMISSIONS-SHADOW", "filesystem", check_file_permissions("/etc/shadow", 0600));
   RUN_RULE("SSC-LOG-FILES", "filesystem", check_log_files());
   RUN_RULE("SSC-PASSWORD-POLICY", "accounts", check_password_policy());
   RUN_RULE("SSC-SERVICE-SSH", "services", check_service("ssh"));
   RUN_RULE("SSC-SERVICE-FIREWALLD", "services", check_service("firewalld"));
   RUN_RULE("SSC-DISABLED-SERVICE-TELNET", "services", check_disabled_service("telnet"));
   RUN_RULE("SSC-DISABLED-SERVICE-VSFTPD", "services", check_disabled_service("vsftpd"));
   RUN_RULE("SSC-USER-PASSWORD-EXPIRATION", "accounts", check_user_password_expiration());
   RUN_RULE("SSC-FIREWALL-RULES", "network", check_firewall_rules());
   RUN_RULE("SSC-AUDITD", "logging", check_auditd());
   RUN_RULE("SSC-ACCESS-CONTROL", "general", check_access_control());
   RUN_RULE("SSC-LOGGING", "logging", check_logging());
   RUN_RULE("SSC-SERVICES", "services", check_services());
   RUN_RULE("SSC-UNNECESSARY-PACKAGES", "packages", check_unnecessary_packages());
   RUN_RULE("SSC-UMASK-SETTINGS", "system", check_umask_settings());
   RUN_RULE("SSC-CORE-DUMPS", "system", check_core_dumps());
   RUN_RULE("SSC-SSH-CONFIG", "accounts", check_ssh_config());
   RUN_RULE("SSC-WORLD-WRITABLE-FILES", "filesystem", check_world_writable_files());
   RUN_RULE("SSC-SUID-SGID-FILES", "filesystem", check_suid_sgid_files());
   RUN_RULE("SSC-EMPTY-PASSWORDS", "accounts", check_empty_passwords());
   RUN_RULE("SSC-UNUSED-KERNEL-MODULES", "kernel", check_unused_kernel_modules());
   RUN_RULE("SSC-SENSITIVE-COMMANDS", "system", check_sensitive_commands());
   RUN_RULE("SSC-PASSWORD-REUSE-POLICY", "accounts", check_password_reuse_policy());
   RUN_RULE("SSC-CRON-JOBS", "system", check_cron_jobs());
   RUN_RULE("SSC-TIME-SYNCHRONIZATION", "system", check_time_synchronization());
   RUN_RULE("SSC-SELINUX-APPARMOR", "system", check_selinux_apparmor());
   RUN_RULE("SSC-USB-STORAGE", "system", check_usb_storage());
   RUN_RULE("SSC-OPEN-PORTS", "network", check_open_ports());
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
   RUN_RULE("SSC-HIGH-RISK-RC-SERVICES", "services", check_high_risk_rc_services());
   RUN_RULE("SSC-RC-SCRIPT-PERMISSIONS", "services", check_rc_script_permissions());
   RUN_RULE("SSC-RC-LOCAL-AND-M", "services", check_rc_local_and_M());
   /* 3. Bootloader expansions */
   RUN_RULE("SSC-LILO-PASSWORD", "boot", check_lilo_password());
   RUN_RULE("SSC-GRUB-PASSWORD-ENHANCED", "boot", check_grub_password_enhanced());
   RUN_RULE("SSC-BOOTLOADER-CONFIG-PERMISSIONS", "boot", check_bootloader_config_permissions());
   /* 4. Kernel & sysctl expansions */
   RUN_RULE("SSC-KERNEL-HARDENING-SYSCTLS", "kernel", check_kernel_hardening_sysctls());
   RUN_RULE("SSC-UNWANTED-KERNEL-MODULES", "kernel", check_unwanted_kernel_modules());
   /* 5. Authentication & accounts */
   RUN_RULE("SSC-SECURETTY", "accounts", check_securetty());
   RUN_RULE("SSC-LOGIN-DEFS", "accounts", check_login_defs());
   RUN_RULE("SSC-PAM-PASSWORD-QUALITY", "accounts", check_pam_password_quality());
   RUN_RULE("SSC-UID0-USERS", "accounts", check_uid0_users());
   RUN_RULE("SSC-EMPTY-OR-LOCKED-SHELL-ACCOUNTS", "accounts", check_empty_or_locked_shell_accounts());
   RUN_RULE("SSC-SHELLS-FILE", "accounts", check_shells_file());
   RUN_RULE("SSC-SUDO-CONFIG", "accounts", check_sudo_config());
   RUN_RULE("SSC-SSH-EFFECTIVE-CONFIG", "accounts", check_ssh_effective_config());
   RUN_RULE("SSC-SSH-HOST-KEY-PERMISSIONS", "accounts", check_ssh_host_key_permissions());
   /* 6. Filesystem & mounts */
   RUN_RULE("SSC-FSTAB-SECURE-OPTIONS", "filesystem", check_fstab_secure_options());
   RUN_RULE("SSC-TMP-SEPARATION", "filesystem", check_tmp_separation());
   RUN_RULE("SSC-PROC-HIDEPID", "filesystem", check_proc_hidepid());
   RUN_RULE("SSC-UNEXPECTED-WORLD-WRITABLE-DIRS", "filesystem", check_unexpected_world_writable_dirs());
   /* 7. Network & listening services */
   RUN_RULE("SSC-LISTENING-SERVICES", "services", check_listening_services());
   RUN_RULE("SSC-TCP-WRAPPERS", "network", check_tcp_wrappers());
   RUN_RULE("SSC-INETD-XINETD", "services", check_inetd_xinetd());
   /* 8. Logging & integrity */
   RUN_RULE("SSC-SYSLOG-REMOTE", "logging", check_syslog_remote());
   RUN_RULE("SSC-VAR-LOG-PERMISSIONS", "logging", check_var_log_permissions());
   /* 9. Misc high-signal */
   RUN_RULE("SSC-X11-NOLISTEN", "general", check_x11_nolisten());
   RUN_RULE("SSC-COMPILER-TOOLCHAINS", "system", check_compiler_toolchains());
   RUN_RULE("SSC-ISSUE-FILES", "system", check_issue_files());
   RUN_RULE("SSC-LEGACY-TRUST-FILES", "system", check_legacy_trust_files());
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
   return 0;
}

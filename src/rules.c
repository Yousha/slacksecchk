#define _XOPEN_SOURCE 700
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <ctype.h>
#include "rules.h"
#include "audit_utils.h"
#define printf audit_printf

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

// ANSI color codes for terminal output.
#define COLOR_GREEN "\033[1;32m"
#define COLOR_YELLOW "\033[1;33m"
#define COLOR_RED "\033[1;31m"
#define COLOR_RESET "\033[0m"

void check_file_permissions(const char *filename, mode_t expected_mode) {
   printf("\n[CIS] Checking if file permission '%s' is secure... ", filename);
   struct stat file_stat;
   if (stat(filename, &file_stat) == 0) {
      if ((file_stat.st_mode & 0777) != expected_mode) {
         printf(COLOR_RED "FAILED! %s permissions are %o (should be %o)\n" COLOR_RESET, filename, file_stat.st_mode & 0777, expected_mode);
      } else {
         printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
      }
   } else {
      printf(COLOR_YELLOW "Error: Unable to access %s\n" COLOR_RESET, filename);
   }
}

void check_log_files(void) {
   check_file_permissions("/var/log/messages", 0600);
   check_file_permissions("/var/log/secure", 0600);
   check_file_permissions("/var/log/maillog", 0600);
   check_file_permissions("/var/log/syslog", 0640);
}

void check_password_policy() {
   printf("\n[CIS] Checking if password policy is enforced... ");
   FILE *file = fopen("/etc/security/pwquality.conf", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Notice: Password quality configuration file not found.\n" COLOR_RESET);
      return;
   }
   char line[256];
   int minlen_found = 0;
   while (fgets(line, sizeof(line), file)) {
      if (strstr(line, "minlen=")) {
         minlen_found = 1;
         printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
         break;
      }
   }
   if (!minlen_found) {
      printf(COLOR_RED "FAILED! Password policy (minlen) is not configured.\n" COLOR_RESET);
   }
   fclose(file);
}

void check_service(const char *service_name) {
   printf("\n[CIS] Checking if service '%s' is running... ", service_name);
   if (service_name == NULL || service_name[0] == '\0') {
      printf(COLOR_YELLOW "Notice: invalid service name; status is unverified.\n" COLOR_RESET);
      return;
   }
   /* Slackware's SSH daemon process is sshd, not the service label "ssh". */
   const char *process_name = strcmp(service_name, "ssh") == 0 ? "sshd" : service_name;
   const char *argv[] = {"pgrep", "-x", "--", process_name, NULL};
   int status = audit_run_command(argv, 1);
   if (status == 0)
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else if (status == 1)
      printf(COLOR_RED "FAILED! Service '%s' is not running.\n" COLOR_RESET, service_name);
   else
      printf(COLOR_YELLOW "Notice: unable to query service '%s' (exit %d).\n" COLOR_RESET, service_name, status);
}

void check_disabled_service(const char *service_name) {
   printf("\n[CIS] Checking if unnecessary service '%s' is disabled... ", service_name);
   if (service_name == NULL || service_name[0] == '\0') {
      printf(COLOR_YELLOW "Notice: invalid service name; status is unverified.\n" COLOR_RESET);
      return;
   }
   char script_path[256];
   int length = snprintf(script_path, sizeof(script_path), "/etc/rc.d/rc.%s", service_name);
   if (length < 0 || (size_t)length >= sizeof(script_path)) {
      printf(COLOR_YELLOW "Notice: service script path is too long; status is unverified.\n" COLOR_RESET);
      return;
   }
   struct stat st;
   if (stat(script_path, &st) != 0) {
      if (errno == ENOENT || errno == ENOTDIR)
         printf(COLOR_GREEN "PASSED! Service script is not installed.\n" COLOR_RESET);
      else
         printf(COLOR_YELLOW "Notice: cannot inspect %s (errno %d).\n" COLOR_RESET, script_path, errno);
      return;
   }
   if (!S_ISREG(st.st_mode)) {
      printf(COLOR_YELLOW "Notice: %s is not a regular service script.\n" COLOR_RESET, script_path);
   } else if (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) {
      printf(COLOR_RED "FAILED! Unnecessary service '%s' is enabled.\n" COLOR_RESET, service_name);
   } else {
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   }
}

void check_user_password_expiration() {
   printf("\n[CIS] Checking password expiration for user accounts... ");
   const char *argv[] = {"chage", "-l", "root", NULL};
   char output[8192];
   int status = audit_capture_command(argv, output, sizeof(output));
   if (status != 0) {
      printf(COLOR_YELLOW "Notice: unable to query root password expiration (exit %d).\n" COLOR_RESET, status);
      return;
   }
   int found = 0;
   char *save = NULL;
   for (char *line = strtok_r(output, "\n", &save); line != NULL;
        line = strtok_r(NULL, "\n", &save)) {
      if (strstr(line, "Password expires") || strstr(line, "Account expires")) {
         printf("%s\n", line);
         found = 1;
      }
   }
   if (!found)
      printf(COLOR_YELLOW "Notice: password expiration fields were not returned.\n" COLOR_RESET);
}

void check_firewall_rules(void) {
   printf("\n[CIS] Checking firewall configuration... ");
   const char *argv[] = {"iptables-save", NULL};
   char output[65536];
   int status = audit_capture_command(argv, output, sizeof(output));
   if (status != 0) {
      printf(COLOR_YELLOW "Notice: iptables query failed or output was incomplete (exit %d).\n" COLOR_RESET, status);
      return;
   }
   int has_filter = 0, has_input_rule = 0;
   char *save = NULL;
   for (char *line = strtok_r(output, "\n", &save); line != NULL;
        line = strtok_r(NULL, "\n", &save)) {
      if (!strncmp(line, "*filter", 7)) has_filter = 1;
      if (!strncmp(line, "-A INPUT ", 9) || !strncmp(line, "-A FORWARD ", 11))
         has_input_rule = 1;
   }
   if (!has_filter)
      printf(COLOR_YELLOW "Notice: no filter table was returned.\n" COLOR_RESET);
   else if (has_input_rule)
      printf(COLOR_GREEN "PASSED! Input/forward filter rules are present.\n" COLOR_RESET);
   else
      printf(COLOR_RED "FAILED! No INPUT or FORWARD rules were found.\n" COLOR_RESET);
}

void check_access_control() {
   check_file_permissions("/etc", 0755);
   check_file_permissions("/root", 0700);
   check_file_permissions("/home", 0755);
}

void check_services() {
   check_disabled_service("rpcbind");
   check_disabled_service("avahi-daemon");
   check_disabled_service("cups");
}

void check_unnecessary_packages() {
   const char *packages[] = {"nmap", "telnet", "vsftpd"};
   int failed = 0;
   for (int i = 0; i < (int)(sizeof(packages) / sizeof(packages[0])); i++) {
      printf("\n[CIS] Checking for unnecessary package '%s'... ", packages[i]);
      DIR *dir = opendir("/var/log/packages");
      if (dir == NULL) {
         printf(COLOR_YELLOW "Notice: package database cannot be read.\n" COLOR_RESET);
         failed = 1;
         continue;
      }
      char prefix[64];
      int length = snprintf(prefix, sizeof(prefix), "%s-", packages[i]);
      int installed = 0;
      struct dirent *entry;
      while (length > 0 && (size_t)length < sizeof(prefix) &&
             (entry = readdir(dir)) != NULL) {
         if (strncmp(entry->d_name, prefix, (size_t)length) == 0) {
            installed = 1;
            break;
         }
      }
      if (closedir(dir) != 0) {
         printf(COLOR_YELLOW "Notice: package database read was incomplete.\n" COLOR_RESET);
         failed = 1;
      } else if (installed) {
         printf(COLOR_RED "FAILED! Unnecessary package '%s' is installed.\n" COLOR_RESET, packages[i]);
         failed = 1;
      }
   }
   if (!failed) {
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   }
}

void check_umask_settings() {
   printf("\n[CIS] Checking umask settings... ");
   FILE *file = fopen("/etc/profile", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /etc/profile\n" COLOR_RESET);
      return;
   }
   char line[256];
   int umask_found = 0;
   while (fgets(line, sizeof(line), file)) {
      if (strstr(line, "umask 027")) {
         umask_found = 1;
         printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
         break;
      }
   }
   fclose(file);
   if (!umask_found) {
      printf(COLOR_RED "FAILED! Secure umask (027) is not configured in /etc/profile.\n" COLOR_RESET);
   }
}

void check_core_dumps() {
   printf("\n[CIS] Checking core dump settings... ");
   FILE *file = fopen("/etc/security/limits.conf", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /etc/security/limits.conf\n" COLOR_RESET);
      return;
   }
   char line[256];
   int core_dump_disabled = 0;
   while (fgets(line, sizeof(line), file)) {
      if (strstr(line, "* hard core 0")) {
         core_dump_disabled = 1;
         printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
         break;
      }
   }
   fclose(file);
   if (!core_dump_disabled) {
      printf(COLOR_RED "FAILED! Core dumps are not disabled in /etc/security/limits.conf.\n" COLOR_RESET);
   }
}

void check_empty_passwords(void) {
   printf("\n[CIS] Checking for empty account password fields... ");
   FILE *fp = fopen("/etc/shadow", "r");
   if (!fp) {
      printf(COLOR_YELLOW "Notice: cannot read /etc/shadow; result is unverified.\n" COLOR_RESET);
      return;
   }
   int result = audit_shadow_has_empty_password(fp);
   fclose(fp);
   if (result == 1)
      printf(COLOR_RED "FAILED! Empty password field(s) found.\n" COLOR_RESET);
   else if (result == 0)
      printf(COLOR_GREEN "PASSED! No empty password fields found.\n" COLOR_RESET);
   else
      printf(COLOR_YELLOW "Notice: shadow audit incomplete or malformed.\n" COLOR_RESET);
}

void check_unused_kernel_modules() {
   printf("\n[CIS] Checking for unused kernel modules for servers... ");
   FILE *modules = fopen("/proc/modules", "r");
   if (modules == NULL) {
      printf(COLOR_YELLOW "Notice: kernel module inventory is unavailable.\n" COLOR_RESET);
      return;
   }
   int usb = audit_module_is_loaded(modules, "usb_storage");
   rewind(modules);
   int firewire = audit_module_is_loaded(modules, "firewire_core");
   fclose(modules);
   if (usb < 0 || firewire < 0)
      printf(COLOR_YELLOW "Notice: kernel module inventory is incomplete.\n" COLOR_RESET);
   else if (usb || firewire)
      printf(COLOR_RED "FAILED! Unused kernel modules (usb_storage, firewire_core) are loaded.\n" COLOR_RESET);
   else
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
}

void check_sensitive_commands() {
   printf("\n[CIS] Checking access to sensitive commands... ");
   if (access("/etc/sudoers", F_OK) != 0) {
      printf(COLOR_YELLOW "Notice: /etc/sudoers file not found.\n" COLOR_RESET);
      return;
   }
   FILE *sudoers = fopen("/etc/sudoers", "r");
   if (sudoers == NULL) {
      printf(COLOR_YELLOW "Notice: sudoers cannot be read; access policy is unverified.\n" COLOR_RESET);
      return;
   }
   char line[1024];
   int wheel_rule = 0;
   while (fgets(line, sizeof(line), sudoers) != NULL) {
      char *active = audit_trim(line);
      if (*active == '\0' || *active == '#') continue;
      if (strncmp(active, "%wheel", 6) == 0 &&
          (active[6] == '\0' || isspace((unsigned char)active[6]))) {
         wheel_rule = 1;
         break;
      }
   }
   int read_error = ferror(sudoers);
   fclose(sudoers);
   if (read_error)
      printf(COLOR_YELLOW "Notice: sudoers read was incomplete.\n" COLOR_RESET);
   else if (wheel_rule)
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else
      printf(COLOR_RED "FAILED! Sensitive commands (sudo) are not properly restricted.\n" COLOR_RESET);
}

void check_cron_jobs(void) {
   const char *dirs[] = {"/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
                         "/etc/cron.monthly", "/etc/cron.weekly", NULL};
   int found = 0, errors = 0;
   printf("\n[CIS] Reviewing scheduled cron jobs...\n");
   for (int i = 0; dirs[i]; i++) {
      DIR *dir = opendir(dirs[i]);
      if (!dir) { if (errno != ENOENT) errors++; continue; }
      struct dirent *entry;
      while ((entry = readdir(dir)) != NULL) {
         if (entry->d_name[0] == '.') continue;
         char path[PATH_MAX];
         int n = snprintf(path, sizeof(path), "%s/%s", dirs[i], entry->d_name);
         struct stat st;
         if (n < 0 || (size_t)n >= sizeof(path) || lstat(path, &st) != 0) { errors++; continue; }
         if (S_ISREG(st.st_mode) && (st.st_mode & 0111)) {
            printf("  Review scheduled executable: %s\n", path);
            found++;
         }
      }
      if (closedir(dir) != 0) errors++;
   }
   if (errors)
      printf(COLOR_YELLOW "Notice: cron inventory incomplete (%d error(s)).\n" COLOR_RESET, errors);
   else if (found)
      printf(COLOR_YELLOW "Notice: %d scheduled executable(s) require policy review.\n" COLOR_RESET, found);
   else
      printf(COLOR_GREEN "PASSED! No executable cron files found in standard directories.\n" COLOR_RESET);
}

void check_time_synchronization() {
   printf("\n[CIS] Checking system time synchronization... ");
   const char *ntp_argv[] = {"service", "ntp", "status", NULL};
   const char *chrony_argv[] = {"service", "chronyd", "status", NULL};
   int ntp_status = audit_run_command(ntp_argv, 1);
   int chrony_status = ntp_status == 0 ? 0 : audit_run_command(chrony_argv, 1);
   if ((ntp_status == 126 || ntp_status == 127 || ntp_status < 0) &&
       (chrony_status == 126 || chrony_status == 127 || chrony_status < 0)) {
      printf(COLOR_YELLOW "Notice: NTP/Chrony status could not be queried.\n" COLOR_RESET);
   } else if (ntp_status != 0 && chrony_status != 0) {
      printf(COLOR_RED "FAILED! System time synchronization (NTP/Chrony) is not running.\n" COLOR_RESET);
   } else {
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   }
}

void check_selinux_apparmor() {
   printf("\n[CIS] Checking SELinux/AppArmor... ");
   FILE *file = fopen("/etc/selinux/config", "r");
   if (file != NULL) {
      char line[256];
      int enforcing_found = 0;
      while (fgets(line, sizeof(line), file)) {
         if (strstr(line, "SELINUX=enforcing")) {
            enforcing_found = 1;
            printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
            break;
         }
      }
      fclose(file);
      if (!enforcing_found) {
         printf(COLOR_RED "FAILED! SELinux is not enforcing.\n" COLOR_RESET);
      }
   } else if (access("/etc/apparmor.d", F_OK) == 0) {
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   } else {
      printf(COLOR_RED "FAILED! Neither SELinux nor AppArmor is enabled.\n" COLOR_RESET);
   }
}

void check_open_ports(void) {
   printf("\n[CIS] Reviewing listening network sockets... ");
   const char *ss_argv[] = {"ss", "-H", "-tuln", NULL};
   char output[65536];
   int status = audit_capture_command(ss_argv, output, sizeof(output));
   if (status != 0) {
      const char *netstat_argv[] = {"netstat", "-tuln", NULL};
      status = audit_capture_command(netstat_argv, output, sizeof(output));
   }
   if (status != 0) {
      printf(COLOR_YELLOW "Notice: socket query failed or output was incomplete (exit %d).\n" COLOR_RESET, status);
      return;
   }
   char *save = NULL;
   int count = 0;
   for (char *line = strtok_r(output, "\n", &save); line != NULL;
        line = strtok_r(NULL, "\n", &save)) {
      if (strstr(line, "0.0.0.0:") || strstr(line, "[::]:") || strstr(line, ":::") || strstr(line, "*:")) {
         printf("Review listener: %s\n", line);
         count++;
      }
   }
   if (!count)
      printf(COLOR_GREEN "PASSED! No wildcard-bound listeners were reported.\n" COLOR_RESET);
   else
      printf(COLOR_YELLOW "Notice: %d wildcard-bound listener(s) require policy review.\n" COLOR_RESET, count);
}

void check_bootloader_password() {
   printf("\n[CIS] Checking GRUB bootloader password... ");
   FILE *file = fopen("/boot/grub/grub.cfg", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Notice: GRUB bootloader configuration file not found.\n" COLOR_RESET);
      return;
   }
   char line[256];
   int password_found = 0;
   while (fgets(line, sizeof(line), file)) {
      if (strstr(line, "password")) {
         password_found = 1;
         printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
         break;
      }
   }
   fclose(file);
   if (!password_found) {
      printf(COLOR_RED "FAILED! GRUB bootloader password is not set.\n" COLOR_RESET);
   }
}

void check_secure_mount_options() {
   printf("\n[CIS] Checking secure mount options... ");
   FILE *file = fopen("/etc/fstab", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /etc/fstab\n" COLOR_RESET);
      return;
   }
   char line[256];
   int noexec_found = 0, nosuid_found = 0;
   while (fgets(line, sizeof(line), file)) {
      if (strstr(line, "noexec")) noexec_found = 1;
      if (strstr(line, "nosuid")) nosuid_found = 1;
   }
   fclose(file);
   if (noexec_found && nosuid_found) {
      printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   } else {
      printf(COLOR_RED "FAILED! Secure mount options (noexec, nosuid) are not fully configured.\n" COLOR_RESET);
   }
}

void check_elilo_password() {
   printf("\n[CIS]: Checking if ELiLo bootloader has a password set... ");
   if (access("/boot/efi/EFI/elilo.efi", F_OK) != 0) {
      printf(COLOR_GREEN "PASSED! ELiLo bootloader not found.\n" COLOR_RESET);
      return;
   }
   FILE *file = fopen("/etc/elilo.conf", "r");
   if (file == NULL) {
      printf(COLOR_RED "FAILED! ELiLo bootloader is installed but config is missing.\n" COLOR_RESET);
      return;
   }
   char line[256];
   int password_found = 0;
   while (fgets(line, sizeof(line), file)) {
      if (strstr(line, "password")) { password_found = 1; break; }
   }
   fclose(file);
   if (password_found) printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else printf(COLOR_RED "FAILED! ELiLo bootloader does not have a password set.\n" COLOR_RESET);
}

void check_core_dump_restriction() {
   printf("\n[DISA STIG] Checking core dump restrictions... ");
   FILE *file = fopen("/etc/security/limits.conf", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /etc/security/limits.conf.\n" COLOR_RESET);
      return;
   }
   char line[256];
   int core_dump_disabled = 0;
   while (fgets(line, sizeof(line), file)) {
      if (strstr(line, "* hard core 0")) { core_dump_disabled = 1; break; }
   }
   fclose(file);
   if (core_dump_disabled) printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else printf(COLOR_RED "FAILED! Core dumps are not restricted in /etc/security/limits.conf.\n" COLOR_RESET);
}

void check_crypto_policy() {
   printf("\n[DISA STIG] Checking system-wide crypto policy enabled... ");
   FILE *file = fopen("/etc/crypto-policies/config", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /etc/crypto-policies/config.\n" COLOR_RESET);
      return;
   }
   fclose(file);
   printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
}

void check_ip_forwarding() {
   printf("\n[NSA] Checking if IP forwarding is disabled... ");
   FILE *file = fopen("/proc/sys/net/ipv4/ip_forward", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /proc/sys/net/ipv4/ip_forward.\n" COLOR_RESET);
      return;
   }
   char value[16];
   if (fgets(value, sizeof(value), file) == NULL) { fclose(file); printf(COLOR_YELLOW "Error reading value.\n" COLOR_RESET); return; }
   fclose(file);
   if (strcmp(value, "0\n") == 0) printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else printf(COLOR_RED "FAILED! IP forwarding is enabled.\n" COLOR_RESET);
}

void check_packet_redirection() {
   printf("\n[NSA] Checking if packet redirection is disabled... ");
   FILE *file = fopen("/proc/sys/net/ipv4/conf/all/send_redirects", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /proc/sys/net/ipv4/conf/all/send_redirects.\n" COLOR_RESET);
      return;
   }
   char value[16];
   if (fgets(value, sizeof(value), file) == NULL) { fclose(file); return; }
   fclose(file);
   if (strcmp(value, "0\n") == 0) printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else printf(COLOR_RED "FAILED! Packet redirection is enabled.\n" COLOR_RESET);
}

void check_source_routed_packets() {
   printf("\n[NSA] Checking if source routed packets are not accepted... ");
   FILE *file = fopen("/proc/sys/net/ipv4/conf/all/accept_source_route", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /proc/sys/net/ipv4/conf/all/accept_source_route.\n" COLOR_RESET);
      return;
   }
   char value[16];
   if (fgets(value, sizeof(value), file) == NULL) { fclose(file); return; }
   fclose(file);
   if (strcmp(value, "0\n") == 0) printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else printf(COLOR_RED "FAILED! Source routed packets are accepted.\n" COLOR_RESET);
}

void check_icmp_redirects() {
   printf("\n[NSA] Checking if ICMP redirects are not accepted... ");
   FILE *file = fopen("/proc/sys/net/ipv4/conf/all/accept_redirects", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /proc/sys/net/ipv4/conf/all/accept_redirects.\n" COLOR_RESET);
      return;
   }
   char value[16];
   if (fgets(value, sizeof(value), file) == NULL) { fclose(file); return; }
   fclose(file);
   if (strcmp(value, "0\n") == 0) printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else printf(COLOR_RED "FAILED! ICMP redirects are accepted.\n" COLOR_RESET);
}

void check_ipv6_router_advertisements() {
   printf("\n[NSA] Checking if IPv6 router advertisements are not accepted... ");
   FILE *file = fopen("/proc/sys/net/ipv6/conf/all/accept_ra", "r");
   if (file == NULL) {
      printf(COLOR_YELLOW "Error: Unable to access /proc/sys/net/ipv6/conf/all/accept_ra.\n" COLOR_RESET);
      return;
   }
   char value[16];
   if (fgets(value, sizeof(value), file) == NULL) { fclose(file); return; }
   fclose(file);
   if (strcmp(value, "0\n") == 0) printf(COLOR_GREEN "PASSED!\n" COLOR_RESET);
   else printf(COLOR_RED "FAILED! IPv6 router advertisements are accepted.\n" COLOR_RESET);
}

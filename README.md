Source: https://raw.githubusercontent.com/opours/CustomRBLIntegrator/main/README.md

---

---
meta:
    author(s): Mickaël DUBARD (www.opours.net) - AI assisted
    topic: CustomRBLIntegrator - Ipfire
---

## Overview

[![CustomRBLIntegrator CI](https://github.com/opours/CustomRBLIntegrator/actions/workflows/ci.yml/badge.svg)](https://github.com/opours/CustomRBLIntegrator/actions/workflows/ci.yml)

CustomRBLIntegrator is a script developed by Mickaël DUBARD (www.opours.net) for Linux Firewalls (originally built for IPFire).
The aim is to add the possibility of including Iptables rules for custom  real-time blackhole lists (RBLs) stored locally or imported via API, http or https. 
This script automate the process of downloading, updating, and enforcing network security policies based on RBLs and other IP blacklist sources. 
Its primary function is to ensure that firewall rules are continually updated to reflect the latest security intelligence, thereby protecting the network from potential threats identified by various blacklist providers.

## Features
- **Automated RBL Updates**: Download and process IP addresses and subnets from various RBL sources, including standard URLs, API URLs (e.g. AbuseIPDB), and local files.

- **IPSET Management**: Integrate the updated blacklists into IPSET (`hash:net`) and ensure that the firewall rules are always up to date.

- **Whitelist & Native IPFire Ipblocklist Purge (`v0.4`)**: Exclude trusted IPs and CIDR subnets via `whitelist.txt` (with inline `#` / `;` comments), and optionally purge those whitelisted entries from IPFire's native `ipblocklist` ipsets (`APPLY_WHITELIST_TO_NATIVE_IPBLOCKLIST=1`) to eliminate false positives on critical cloud/CDN services.

- **Outbound LAN → RBL Supervision & Audit Mode (`-a`, `v0.4`)**: Monitor outbound connections from LAN hosts toward blacklisted IPs (custom RBL and/or native IPFire ipblocklists) in either non-blocking audit mode (`BLOCK_OUTBOUND=0`) or strict drop mode (`BLOCK_OUTBOUND=1`), with a 12-hour per-pair anti-storm cooldown.

- **Daily 24h HTML Security & Investigation Report (`-d`, `v0.4`)**: Generate and email a 24-hour security summary combining inbound attacks blocked by RBL, Top 15 attacking IPs/ports, and automatic outbound LAN diagnostic verdicts (isolated PC vs. probable Cloud/CDN false positive).

- **Mobile-Responsive HTML Emails (`v0.4`)**: All execution summaries, outbound RBL alerts, and daily investigation reports use responsive HTML/CSS that automatically stacks tables into readable cards on smartphones (iPhone Mail, Gmail, Outlook) with zero horizontal scrolling.

- **Duplicate IP Detection**: Detect and log duplicate IP addresses and subnets across different RBLs.

- **Error Handling**: Log errors and send email notifications if issues occur during execution.

- **IPTABLES Integration**: Ensure that IPTABLES rules are correctly set up to use the updated IPSET lists.

- **Concurrency Control**: Prevent multiple instances of the script from running simultaneously by using a PID file.

- **Detailed Logging**: Maintain a comprehensive log of all actions performed by the script.

## Prerequisites
- Bash (version 4.0 or higher)
- `ipset` tool
- `iptables` tool
- `Sendmail` tool

## Installation
**1.** Clone the repository:

__Example:__
Use Git command line
```bash
git clone https://github.com/opours/CustomRBLIntegrator.git
```
or Wget and Unzip command line
``` bash
wget https://github.com/opours/CustomRBLIntegrator/archive/refs/heads/main.zip && unzip main.zip
```

**2.** Navigate to the script directory:
```bash
mv CustomRBLIntegrator-main /usr/local/bin/CustomRBLIntegrator
```

**3.** Ensure the script is executable:
```bash
chmod +x /usr/local/bin/CustomRBLIntegrator/CustomRBLIntegrator.sh
```

**4.** Rename the configuration template:
```bash
cp /usr/local/bin/CustomRBLIntegrator/CustomRBLIntegrator.conf.example /usr/local/bin/CustomRBLIntegrator/CustomRBLIntegrator.conf
```
Then, **edit file CustomRBLIntegrator.conf** to enter the path(s) to your RBLs and your API keys. See the configuration section below.

## Configuration
The script uses a configuration file (CustomRBLIntegrator.conf) to manage the various parameters. This file must be located in the same directory as the script. 
One or more slots must be configured.

  * STANDARD_URLS: http or https URLs type for RBL files path

or/and

  * API_URLS: Path to APIs for RBL files

or/and

  * LOCAL_RBL_FILES: Local path to RBL files



  * ADMIN_MAIL: Email address to receive a summary of the script execution (errors, processed counts, verification commands, and execution time). Leave blank if you do not wish to be notified.

  * BOOT_DELAY_THRESHOLD: Set the boot delay threshold in seconds for the '-b' option. (Default is 300s / 5 minutes).

  * IPBLOCKLIST_CTRL: Enable/disable IPFire native Ipblocklist cross-verification. Set to 0 on non-IPFire distributions (0 or 1... 1 by default)

  * FILL_GLOBAL_INFO_FILE: Enable/disable creation of global RBL information file (0 or 1...1 by default)

  * WHITELIST_FILE: Path to the whitelist file (`whitelist.txt`, see `whitelist.txt.example`) listing IPs/CIDRs that must never be blocked.

  * APPLY_WHITELIST_TO_NATIVE_IPBLOCKLIST: Set to `1` to automatically purge whitelisted IPs from IPFire's native `ipblocklist` ipsets during `-i`.

  * BLOCK_OUTBOUND: Set to `0` (default) to log/audit outbound LAN → RBL traffic without breaking legitimate users on false positives, or `1` to enforce `DROP` on outbound matches.

  * OUTBOUND_ALERT_CUSTOM_RBL / OUTBOUND_ALERT_NATIVE_IPBLOCKLIST: Enable (`1`) or disable (`0`) outbound LAN → RBL alert monitoring for custom RBLs and/or native IPFire ipblocklists.

  * OUTBOUND_ALERT_COOLDOWN / OUTBOUND_ALERT_MIN_INTERVAL: Anti-storm cooldown per `(RBL, LAN IP, Target IP)` pair in seconds (default `43200` = 12h) and minimum interval between alert emails (default `900` = 15 min).

  * REPORTS_RETENTION_DAYS: Number of days to retain generated daily HTML reports in `reports/` (default `30`).


The script's other variables can be left as they are, or customized to suit your needs.

<u> **For IPFIRE environment**: 

**1)** So that the ipset list and iptables rules don't disappear when the firewall is modified by a third-party service, **you need to add the script with the "-c" option as below to /etc/sysconfig/firewall.local**.
Here's an example of a configured firewall.local file
</u>
``` bash
#!/bin/sh
#
# Log file path
LOG_FILE="/var/log/firewall_local.log"
USER=$(whoami)
#
# Log the user information
: > "${LOG_FILE}"
echo "+++++ firewall.local executed by user: $USER (UID: $UID) +++++" >> "$LOG_FILE"
date >> "$LOG_FILE"
echo ""

# See how we were called.
case "$1" in
  start)
        ## add your 'start' rules here
	# Starting the CustomRBLIntegrator script
	echo "   > Starting the CustomRBLIntegrator script. It may take a few minutes to complete..."
	echo "   > Starting the CustomRBLIntegrator script. It may take a few minutes to complete..." >> "$LOG_FILE"
	/bin/bash /usr/local/bin/CustomRBLIntegrator/CustomRBLIntegrator.sh -c >>"${LOG_FILE}" 2>&1
	;;
  stop)
        ## add your 'stop' rules here
        ;;
  reload)
        $0 stop
        $0 start
        ## add your 'reload' rules here
        ;;
  *)
        echo "Usage: $0 {start|stop|reload}"
        ;;
esac
```
**2)**
If you wish to receive an e-mail, **the /var/ipfire/dma/auth.conf file must be set to 644**, otherwise the script executed from /etc/sysconfig/firewall.local will have a problem sending mail via Sendmail.
``` bash
chmod 644 /var/ipfire/dma/auth.conf
```

## Usage
**5.** Run the script with the following options:

-c : Check for the presence of the customized ipset list. If the list does not exist, the -i option will be automatically applied.

-u : Update the RBLs list only.

-i : Implement IPs and subnetworks according to the existing referent list

-v : Verbose mode. Displays real-time detailed execution logs on the console (ideal for manual execution). If omitted, the console output will be minimized (ideal for Cron jobs).

-b : Boot mode. Checks the system uptime. If it's less than 5 minutes (system is booting), it exits gracefully without making changes, ensuring the firewall boot sequence is not slowed down.

-a : Outbound LAN → RBL alert check. Scans firewall logs for new LAN-to-RBL connections and sends a mobile-responsive HTML digest email with 12h anti-storm cooldown.

-d : Daily 24h HTML investigation report. Generates and emails a complete 24-hour inbound & outbound RBL security summary (also archived under `reports/`).

-h : Display the help message.

<u>Example of a command line just to update the RBL list :</u>
```bash
    ./CustomRBLIntegrator.sh -u
```
<u> If you want to use Cron (`fcrontab` on IPFire) to automate updates, outbound alerts, and daily reports, here is a recommended schedule: </u>

```cron
# Check custom RBLs, update reference file (-u) and update custom ipset list (-i)
45 20 * * *	/usr/local/bin/CustomRBLIntegrator/CustomRBLIntegrator.sh -ui >/dev/null 2>&1
# Check outbound LAN -> RBL connections & send anti-storm digest alert (-a)
*/15 * * * *	/usr/local/bin/CustomRBLIntegrator/CustomRBLIntegrator.sh -a >/dev/null 2>&1
# Send daily 24h HTML security & RBL investigation report (-d)
05 6 * * *	/usr/local/bin/CustomRBLIntegrator/CustomRBLIntegrator.sh -d >/dev/null 2>&1
```

After execution, you can view the contents of Iptables to check that the rules have been added.
here are the rules that should be present into Iptables:

``` bash
iptables -L -n --line-numbers > /tmp/newiptables.save && cat /tmp/newiptables.save

...
...
...
Chain BLOCKLISTIN (2 references)
num  target     prot opt source               destination         
1    RETURN     0    --  10.0.0.0/8           0.0.0.0/0           
2    RETURN     0    --  172.16.0.0/12        0.0.0.0/0           
3    RETURN     0    --  192.168.0.0/16       0.0.0.0/0           
4    RETURN     0    --  100.64.0.0/10        0.0.0.0/0           
5    RETURN     0    --  224.0.0.0/4          0.0.0.0/0           
...
17   CUSTOMRBLIN  0    --  0.0.0.0/0            0.0.0.0/0            match-set CustomRBLIntegrator_V4 src

Chain BLOCKLISTOUT (2 references)
num  target     prot opt source               destination         
1    RETURN     0    --  0.0.0.0/0            10.0.0.0/8          
2    RETURN     0    --  0.0.0.0/0            172.16.0.0/12       
3    RETURN     0    --  0.0.0.0/0            192.168.0.0/16      
4    RETURN     0    --  0.0.0.0/0            100.64.0.0/10       
5    RETURN     0    --  0.0.0.0/0            224.0.0.0/4         
...
17   CUSTOMRBLOUT  0    --  0.0.0.0/0            0.0.0.0/0            match-set CustomRBLIntegrator_V4 dst
...
...
...
Chain CUSTOMRBLIN (1 references)
num  target     prot opt source               destination         
1    LOG        0    --  0.0.0.0/0            0.0.0.0/0            limit: avg 10/sec burst 5 LOG flags 0 level 4 prefix "CUSTRBLINTEGR_BLOCK: "
2    DROP       0    --  0.0.0.0/0            0.0.0.0/0           

Chain CUSTOMRBLOUT (1 references)
num  target     prot opt source               destination         
1    LOG        0    --  0.0.0.0/0            0.0.0.0/0            limit: avg 10/sec burst 5 LOG flags 0 level 4 prefix "CUSTRBLINTEGR_BLOCK: "
2    DROP       0    --  0.0.0.0/0            0.0.0.0/0           


```

and check also into Ipset:

``` bash
ipset list CustomRBLIntegrator_V4 > /tmp/customipsetlist.view
cat /tmp/customipsetlist.view | more

Name: CustomRBLIntegrator_V4
Type: hash:net
Revision: 7
Header: family inet hashsize 32768 maxelem 65536 bucketsize 12 initval 0xe25f8c5e
Size in memory: 1767504
References: 2
Number of entries: 57904
Members:
...
...
...
```
When a packet is intercepted by the custom RBL, it will appear in the firewall logs (/var/log/messages) as **"CUSTRBLINTEGR_BLOCK:"**.

## Main functions
`log_action`

    Logs an action message with a timestamp to the specified log file.

`log_error`

    Logs errors with a timestamp to the specified log file and sets an error flag.

`cleanup`

    Removes the PID file.

`send_mail`

    Sends an email notification if errors occurred during execution.

`count_ips_and_subnets`

    Counts the number of IP addresses and subnets in a given file.

`is_valid_ipv4`

    Checks if a given string is a valid IPv4 address.

`is_valid_ipv4_subnet`

    Checks if a given string is a valid IPv4 subnet.

`is_valid_ipv6`

    Checks if a given string is a valid IPv6 address.

`is_valid_ipv6_subnet`

    Checks if a given string is a valid IPv6 subnet.

`filter_erroneous_ips_subnets`

    Filters and saves erroneous IP addresses and subnets, logging errors and merging valid entries.

`update_rbl_list`

    Downloads and processes RBL data, updating the reference file and logging actions.

`add_iptables_child_rule`

    Ensures the existence of IPTABLES child chains and adds rules to them.

`add_iptables_parent_rule`

    Ensures the existence of IPTABLES parent chains and adds rules to them.

`check_update_iptables_rules`

    Checks and updates IPTABLES rules for inbound and outbound traffic.

`update_ipset`

    Updates the IPSET rules based on the reference file.

`implement_ips_from_file`

    Implements IPs from the reference file into the IPSET.

## Logging
All actions and errors are logged to the specified log file. You can configure the path to the log file in the configuration file (default in "/var/log/CustomRBLIntegrator_update.log")

## Concurrency Control
The script uses a PID file to prevent multiple instances from running simultaneously. If the PID file is older than 4 hours (configurable), it is deleted, and a new one is created.

## License
This script is provided under the GPL v3 license WITHOUT ANY WARRANTY. It is free to use, modify, and redistribute as long as you mention the original author and adhere to the terms of the GPL v3 license. For more details, visit: GPL v3 License.

## Author(s)
Mickaël DUBARD (www.opours.net) - AI assisted

For any questions or support, please contact Mickaël.


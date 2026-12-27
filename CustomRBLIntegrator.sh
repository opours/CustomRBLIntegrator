#!/bin/bash
#
##########################################################################################################################
##                                                                                                                      ##
##                  CustomRBLIntegrator                                                                                 ##
##                                                                                                                      ##
## Autor(s) : Mickaël DUBARD (www.opours.net) & AI assisted - https://github.com/opours/CustomRBLIntegrator  ##
## Version  : 0.4                                                                                                       ##
## Created on   : 22.05.2024                                                                                            ##
## Last update  : 09.11.2026                                                                                            ##
## Description  :                                                                                                       ##
##          Add the possibility of including Iptables rules for custom real-time blackhole lists                        ##
##          (RBLs) stored locally or imported via API, http or https. This script automate the                          ##
##          process of downloading, updating, and enforcing network security policies based on                          ##
##          RBLs and other IP blacklist sources.                                                                        ##
##          Its primary function is to ensure that the firewall rules are continually updated                           ##
##          to reflect the latest security intelligence, thereby protecting the network from                            ##
##          potential threats identified by various blacklist providers.                                                 ##
##                                                                                                                      ##
## License  : GPL v3                                                                                                    ##
##          This script is provided as is by its author, WITHOUT ANY WARRANTY.                                          ##
##          It is free to use, modify, and redistribute as long as you mention the original and                         ##
##          adhere to the terms of the GPL v3 license. For more details on this license,                                ##
##          please visit: https://www.gnu.org/licenses/gpl-3.0.en.html                                                  ##
##                                                                                                                      ##
##                                                                                                                      ##
##########################################################################################################################
#
# Determines the script path
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
#
# Configuration file path
CONFIG_FILE="$SCRIPT_DIR/CustomRBLIntegrator.conf"
#
# Load script configuration file
if ! source "$CONFIG_FILE"
	then
		echo "[ERROR]: Configuration file [$CONFIG_FILE] could not be loaded." >&2
		exit 1
fi
#
# Initialize the error tracking
error_occurred=false
#
# Help function to display usage
usage() {
	echo "Usage: $0 [-c] [-u] [-i] [-a] [-d] [-v] [-b] [-h]"
	echo "  -c  Check for the presence of the customized ipset list. If the list does not exist, the -i option will be automatically applied" 
	echo "  -u  Update RBL list only"
	echo "  -i  Implement IPs and subnetworks according to the existing referent list"
	echo "  -a  Check outbound LAN -> RBL hits (Custom + Native IPFire RBLs) and send Anti-Storm Digest Alert email"
	echo "  -d  Generate and send the 24h Daily HTML Security & RBL Investigation Report"
	echo "  -v  Verbose mode (detailed output on screen)"
	echo "  -b  Boot mode: Exit gracefully without doing anything if the system uptime is less than 5 minutes"
	echo "  -h  Display this help message"
	exit 1
}
#
# Initialize flags
check_presence_custom_RBL=false
update_only=false
implement_ips=false
alert_check_mode=false
daily_report_mode=false
error_occurred=false
valid_option=false
email_to_send=false
boot_mode=false
attempt_update=0
verbose=false
START_TIME=$SECONDS
#
# Process command-line options
while getopts "cuiafdvbh" opt; do
	case $opt in
		c) check_presence_custom_RBL=true ; valid_option=true ;;
		u) update_only=true ; valid_option=true ;;
		i) implement_ips=true; valid_option=true ;;
		a) alert_check_mode=true; valid_option=true ;;
		d) daily_report_mode=true; valid_option=true ;;
		v) verbose=true ;;
		b) boot_mode=true ;;
		h) usage ;;
		\?) usage ;;
	esac
done
#
# Exit if no valid option is provided
if ! $valid_option
	then
		echo "[ERROR] : No valid options provided !"
		usage
fi
#
#
#
#
#
#
#
# -----------------
# Useful functions
# -----------------
#
# Log info to console and file
log_info() {
	if $verbose; then
		echo -e "\x1b[32m[INFO]\x1b[0m $1"
	fi
	echo "$(date '+%Y-%m-%d %H:%M:%S') - [INFO] $1" | sed -e 's/\x1b\[[0-9;]*m//g' >> "${LOG_FILE}"
}
# Log warnings
log_warn() {
	echo -e "\x1b[33m[WARNING]\x1b[0m $1"
	echo "$(date '+%Y-%m-%d %H:%M:%S') - [WARNING] $1" | sed -e 's/\x1b\[[0-9;]*m//g' >> "${LOG_FILE}"
}
# Log errors to console and file, set error flag
log_error() {
	echo -e "\x1b[31m[ERROR]\x1b[0m $1"
	echo "$(date '+%Y-%m-%d %H:%M:%S') - [ERROR] $1" | sed -e 's/\x1b\[[0-9;]*m//g' >> "${LOG_FILE}"
	error_occurred=true
}
# Log results of actions
log_result() {
	echo -e "\x1b[32m[RESULT]\x1b[0m $1"
	echo "$(date '+%Y-%m-%d %H:%M:%S') - [RESULT] $1" | sed -e 's/\x1b\[[0-9;]*m//g' >> "${LOG_FILE}"
}
# Log steps (major actions)
log_step() {
	echo -e "\x1b[34m=== $1 ===\x1b[0m"
	echo "$(date '+%Y-%m-%d %H:%M:%S') - [STEP] $1" | sed -e 's/\x1b\[[0-9;]*m//g' >> "${LOG_FILE}"
}
#
# Function to delete the PID file
cleanup() {
	rm -f "${PIDFILE}"
}
#
# Function to send email
send_mail() {
	if [ -z "$ADMIN_MAIL" ]; then
		log_info "> ADMIN_MAIL variable is not set. Skipping email notification."
		return 0
	fi

	local host_name=$(hostname)
	local run_date=$(date '+%d/%m/%Y à %H:%M:%S')
	local elapsed_sec=${ELAPSED_TIME:-$(( SECONDS - START_TIME ))}
	local elapsed_fmt="$((elapsed_sec / 60)) min $((elapsed_sec % 60)) sec"

	# Get active set statistics
	local entries_v4=$(ipset list "$IPV4_IPSET_NAME" 2>/dev/null | grep '^Number of entries:' | awk '{print $4}')
	entries_v4=${entries_v4:-0}
	local mem_v4_bytes=$(ipset list "$IPV4_IPSET_NAME" 2>/dev/null | grep '^Size in memory:' | awk '{print $4}')
	local mem_v4="N/A"
	if [ -n "$mem_v4_bytes" ]; then
		local mem_kb=$((mem_v4_bytes / 1024))
		if [ "$mem_kb" -gt 1024 ]; then
			mem_v4="$((mem_kb / 1024)) Mo"
		else
			mem_v4="${mem_kb} Ko"
		fi
	fi

	local wl_stat="0 IP"
	if [ -f "${WHITELIST_FILE}" ]; then
		local wl_items=$(sed -e 's/[#;].*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "${WHITELIST_FILE}" | grep -v '^$' | wc -l)
		wl_stat="Active (${wl_items} cibles)"
	fi

	local out_stat="Désactivé (LAN sécurisé)"
	local out_badge_color="#10b981"
	if [ "${BLOCK_OUTBOUND:-0}" -eq 1 ]; then
		out_stat="Activé (Filtrage sortant)"
		out_badge_color="#f59e0b"
	fi

	# Determine status banner and subject
	local banner_color="#059669"
	local status_badge="✅ MISE À JOUR RÉUSSIE"
	local subject="🛡️ [RBL-OK] $(hostname -s) — ${entries_v4} IPs actives (${elapsed_fmt})"
	if $error_occurred; then
		banner_color="#dc2626"
		status_badge="❌ ÉCHEC / ERREUR DÉTECTÉE"
		subject="🚨 [RBL-ERREUR] Problème d'intégration RBL sur $(hostname)"
	fi

	# Generate table rows for processed sources
	local sources_rows=""
	while IFS= read -r line; do
		local s_name=$(echo "$line" | sed -n 's/.*Successfully processed \[ \([^]]*\) \] : \([0-9]*\) IPv4 IPs, \([0-9]*\) IPv4 subnets.*/\1/p')
		local s_ips=$(echo "$line" | sed -n 's/.*Successfully processed \[ \([^]]*\) \] : \([0-9]*\) IPv4 IPs, \([0-9]*\) IPv4 subnets.*/\2/p')
		local s_sub=$(echo "$line" | sed -n 's/.*Successfully processed \[ \([^]]*\) \] : \([0-9]*\) IPv4 IPs, \([0-9]*\) IPv4 subnets.*/\3/p')
		if [ -n "$s_name" ]; then
			local badge="<span style='background:#dcfce7;color:#166534;padding:3px 8px;border-radius:12px;font-size:11px;font-weight:bold;'>Synchronisé</span>"
			if [ "$s_ips" -eq 0 ] && [ "$s_sub" -eq 0 ]; then
				badge="<span style='background:#f1f5f9;color:#64748b;padding:3px 8px;border-radius:12px;font-size:11px;'>Vide</span>"
			fi
			sources_rows+="<tr>
				<td style='padding:9px 12px;border-bottom:1px solid #e2e8f0;font-weight:600;color:#1e293b;'>${s_name}</td>
				<td style='padding:9px 12px;border-bottom:1px solid #e2e8f0;text-align:right;color:#0f172a;font-family:monospace;'>${s_ips}</td>
				<td style='padding:9px 12px;border-bottom:1px solid #e2e8f0;text-align:right;color:#0f172a;font-family:monospace;'>${s_sub}</td>
				<td style='padding:9px 12px;border-bottom:1px solid #e2e8f0;text-align:center;'>${badge}</td>
			</tr>"
		fi
	done < <(grep "Successfully processed" "${LOG_FILE}" 2>/dev/null)

	# Format detailed raw log summary for collapsible section
	local raw_logs=$(grep -E "\[STEP\]|\[RESULT\]|\[ERROR\]|\[WARNING\]" "${LOG_FILE}" | tail -n 35 | sed 's/</\&lt;/g; s/>/\&gt;/g')

	log_step "Generating modern responsive HTML email report for [ $ADMIN_MAIL ]..."

	{
		echo "From: ${FROM_MAIL:-$ADMIN_MAIL}"
		echo "To: $ADMIN_MAIL"
		echo "Subject: $subject"
		echo "MIME-Version: 1.0"
		echo "Content-Type: text/html; charset=UTF-8"
		echo ""
		cat << EOF
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>$subject</title>
</head>
<body style="margin:0;padding:20px;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#334155;">

<div style="max-width:650px;margin:0 auto;background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 4px 6px -1px rgba(0,0,0,0.1),0 2px 4px -2px rgba(0,0,0,0.1);border:1px solid #e2e8f0;">

  <!-- Header Banner -->
  <div style="background:${banner_color};padding:24px;color:#ffffff;text-align:left;">
    <div style="display:inline-block;background:rgba(255,255,255,0.2);padding:4px 10px;border-radius:20px;font-size:12px;font-weight:bold;margin-bottom:8px;letter-spacing:0.5px;">
      ${status_badge}
    </div>
    <h1 style="margin:0;font-size:22px;font-weight:700;letter-spacing:-0.5px;">CustomRBLIntegrator v0.4</h1>
    <p style="margin:6px 0 0 0;font-size:14px;opacity:0.9;">Pare-feu : <strong>${host_name}</strong> &bull; Exécution du ${run_date}</p>
  </div>

  <!-- KPI Cards Grid -->
  <div style="padding:20px 24px 10px 24px;">
    <table style="width:100%;border-collapse:collapse;">
      <tr>
        <td style="width:50%;padding:6px;">
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;font-weight:bold;margin-bottom:4px;">IPs Bloquées en RAM</div>
            <div style="font-size:24px;font-weight:800;color:#0f172a;">${entries_v4}</div>
            <div style="font-size:11px;color:#059669;margin-top:2px;">Type hash:net (${mem_v4})</div>
          </div>
        </td>
        <td style="width:50%;padding:6px;">
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;font-weight:bold;margin-bottom:4px;">Durée de traitement</div>
            <div style="font-size:24px;font-weight:800;color:#0f172a;">${elapsed_fmt}</div>
            <div style="font-size:11px;color:#64748b;margin-top:2px;">Swap atomique 0 coupure</div>
          </div>
        </td>
      </tr>
      <tr>
        <td style="width:50%;padding:6px;">
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;font-weight:bold;margin-bottom:4px;">Protection Whitelist</div>
            <div style="font-size:16px;font-weight:700;color:#059669;margin-top:4px;">🛡️ Sanctuarisée</div>
            <div style="font-size:11px;color:#64748b;margin-top:2px;">${wl_stat}</div>
          </div>
        </td>
        <td style="width:50%;padding:6px;">
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px;text-align:center;">
            <div style="font-size:11px;text-transform:uppercase;color:#64748b;font-weight:bold;margin-bottom:4px;">Trafic LAN Sortant</div>
            <div style="font-size:15px;font-weight:700;color:${out_badge_color};margin-top:4px;">${out_stat}</div>
            <div style="font-size:11px;color:#64748b;margin-top:2px;">Chaîne BLOCKLISTOUT</div>
          </div>
        </td>
      </tr>
    </table>
  </div>

  <!-- Sources Table -->
  <div style="padding:10px 24px 20px 24px;">
    <h3 style="margin:0 0 12px 0;font-size:15px;color:#0f172a;font-weight:700;">📋 Détail des listes RBL intégrées</h3>
    <table style="width:100%;border-collapse:collapse;font-size:13px;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
      <thead>
        <tr style="background:#f1f5f9;color:#475569;text-align:left;">
          <th style="padding:10px 12px;font-weight:600;border-bottom:2px solid #cbd5e1;">Source RBL</th>
          <th style="padding:10px 12px;font-weight:600;text-align:right;border-bottom:2px solid #cbd5e1;">Adresses IPv4</th>
          <th style="padding:10px 12px;font-weight:600;text-align:right;border-bottom:2px solid #cbd5e1;">Sous-réseaux</th>
          <th style="padding:10px 12px;font-weight:600;text-align:center;border-bottom:2px solid #cbd5e1;">Statut</th>
        </tr>
      </thead>
      <tbody>
        ${sources_rows}
      </tbody>
    </table>
  </div>

  <!-- SSH Quick Commands -->
  <div style="margin:0 24px 20px 24px;padding:14px;background:#f8fafc;border-left:4px solid #3b82f6;border-radius:4px;font-size:12px;">
    <div style="font-weight:bold;color:#1e40af;margin-bottom:6px;">🛠️ Vérification rapide en console SSH :</div>
    <code style="color:#0f172a;display:block;margin-bottom:3px;">ipset list ${IPV4_IPSET_NAME} | head -n 15</code>
    <code style="color:#0f172a;display:block;">iptables -L BLOCKLISTIN -n -v</code>
  </div>

  <!-- Collapsible Technical Logs -->
  <div style="padding:0 24px 24px 24px;">
    <details style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px 14px;">
      <summary style="cursor:pointer;font-weight:600;font-size:12px;color:#64748b;">🔍 Consulter les extraits de logs d'exécution...</summary>
      <pre style="margin-top:10px;padding:12px;background:#0f172a;color:#f8fafc;border-radius:6px;font-size:11px;line-height:1.5;overflow-x:auto;white-space:pre-wrap;max-height:260px;">${raw_logs}</pre>
    </details>
  </div>

  <!-- Footer -->
  <div style="background:#f8fafc;padding:14px 24px;border-top:1px solid #e2e8f0;font-size:11px;color:#94a3b8;text-align:center;">
    CustomRBLIntegrator v0.4 &bull; Par Mickaël DUBARD &bull; Déployé sur IPFire (${host_name})
  </div>

</div>

</body>
</html>
EOF
	} > "${TMPMAILFILE}"

	sendmail -f "${FROM_MAIL:-$ADMIN_MAIL}" -t < "${TMPMAILFILE}"
	[ -f "${TMPMAILFILE}" ] && rm "${TMPMAILFILE}"
}
#
# Function to count ips and subnets
count_ips_and_subnets() {
	local file=$1
	local count_ips_v4=$(grep -oP '^([0-9]{1,3}\.){3}[0-9]{1,3}$' "$file" | wc -l)
	local count_subnets_v4=$(grep -oP '^([0-9]{1,3}\.){3}[0-9]{1,3}/([1-9]|[1-2][0-9]|3[0-2])$' "$file" | wc -l)
	local count_ips_v6=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}:?|:)((:[0-9a-fA-F]{1,4}){1,7}|:)$' "$file" | wc -l)
	local count_subnets_v6=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}:?|:)((:[0-9a-fA-F]{1,4}){1,7}|:)/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$' "$file" | wc -l)
	echo "IPv4 Addresses: $count_ips_v4, IPv4 Subnets: $count_subnets_v4 || IPv6 Addresses: $count_ips_v6, IPv6 Subnets: $count_subnets_v6"
}
#
# Function for checking the validity of an IPv4 address
is_valid_ipv4() {
	local ip=$1
	IFS='.' read -r -a octets <<< "$ip"
	for octet in "${octets[@]}"
		do
			if ! [[ "$octet" =~ ^[0-9]+$ ]] || (( octet < 0 || octet > 255 ))
				then
					return 1
			fi
	done
	return 0
}
#
# Function for checking the validity of an IPv4 subnetwork
is_valid_ipv4_subnet() {
	local subnet=$1
	local ip="${subnet%/*}"
	local mask="${subnet#*/}"
	if is_valid_ipv4 "$ip" && (( mask >= 1 && mask <= 32 ))
		then
			return 0
		else
			return 1
	fi
}
#
# Function for checking the validity of an IPv6 address
is_valid_ipv6() {
	local ip=$1
	if [[ "$ip" =~ $valid_ipv6_regex ]]
		then
			return 0
		else
			return 1
	fi
}
#
# Function for checking the validity of an IPv6 subnetwork
is_valid_ipv6_subnet() {
	local subnet=$1
	local ip="${subnet%/*}"
	local mask="${subnet#*/}"
	if is_valid_ipv6 "$ip" && (( mask >= 0 && mask <= 128 ))
		then
			return 0
		else
			return 1
	fi
}
#
# Function for filtering and saving erroneous subnets
filter_erroneous_ips_subnets() {
	local file=$1
	local rbl_name=$2
	local VALID_IPV4_FILE=$3
	local ERRONEOUS_IPV4_FILE=$4
	local VALID_IPV6_FILE=$5
	local ERRONEOUS_IPV6_FILE=$6
	erroneous_count=0
	#
	: > "${TEMP_RBL_DIR}/ips-or-subnets_discarded.tmp"
	#
	# Count the total number of lines to be processed (IP addresses or subnets only)
	total_lines=$(grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?|([0-9a-fA-F]{1,4}:){1,7}[0-9a-fA-F]{1,4}(/[0-9]{1,3})?' "$file" | wc -l)
	current_line=0
	#
	# Create a temporary file for erroneous lines
	local temp_erroneous_file=$(mktemp)
	#
	# Extract and verify IPv4 addresses and IPv4 and IPv6 subnets
	echo "   > Processing to create a single global personalised list of all customised RBLs loaded: total entries found for RBL [ $rbl_name ]: [ $total_lines ]..." >&2
	log_info "> Processing to create a single global personalised list of all customised RBLs loaded: total entries found for RBL [ $rbl_name ]: [ $total_lines ]..." 
	log_info "> Extract and verify IPv4/IPv6 addresses and subnets..."
	#
	# Extract and verify IPv4 addresses and IPv4 and IPv6 subnets
	grep -vP '^(#|$)' "${file}" | while read -r line
		do
			((current_line++))
			printf "\r\033[K     > Processing - Extract and verify IPv4/IPv6 addresses and subnets for custom RBL [ %s ]: (%d/%d)" "$rbl_name" "$current_line" "$total_lines" >&2
			# Force immediate display
			echo -n "" >&2
			#
			#
			if [[ "$line" =~ $valid_ipv6_subnet_regex ]]
				then
					if is_valid_ipv6_subnet "$line"
						then
							echo "$line $rbl_name" >> "${VALID_IPV6_FILE}"
						else
							echo "[SYNTAX ERROR IPV4 subnet] $line $rbl_name" >> "${ERRONEOUS_IPV6_FILE}"
					fi
				elif [[ "$line" =~ $valid_ipv6_regex ]]
					then
						if is_valid_ipv6 "$line"
							then
								echo "$line $rbl_name" >> "${VALID_IPV6_FILE}"
							else
								echo "[SYNTAX ERROR IPV6 IP] $line $rbl_name" >> "${ERRONEOUS_IPV6_FILE}"
						fi
				elif [[ "$line" =~ $valid_ipv4_subnet_regex ]]
					then
						if is_valid_ipv4_subnet "$line"
							then
								echo "$line $rbl_name" >> "${VALID_IPV4_FILE}"
							else
								echo "[SYNTAX ERROR IPV4 subnet] $line $rbl_name" >> "${ERRONEOUS_IPV4_FILE}"
						fi
				elif [[ "$line" =~ $valid_ipv4_regex ]]
						then
							if is_valid_ipv4 "$line" && ! [[ "$line" =~ $ipv4_without_mask_regex ]]
								then
									echo "$line $rbl_name" >> "${VALID_IPV4_FILE}"
								else
									echo "[SYNTAX ERROR IPV4 IP] $line $rbl_name" >> "${ERRONEOUS_IPV4_FILE}"
							fi
				else
					# If it is neither a valid IPv4 address nor a valid IPv6 address, we add it to the erroneous ones
					echo "[UNSPECIFIED SYNTAX ERROR] $line $rbl_name" >> "${temp_erroneous_file}"
			fi
	done
	#
	echo "" >&2 # Add a new line after the final printf display in the console
	echo "----------" >&2
	echo "" >&2
	echo "" >&2
	# Merge erroneous files
	log_info "> Merge erroneous files ..."
	cat "${ERRONEOUS_IPV4_FILE}" "${ERRONEOUS_IPV6_FILE}" "${temp_erroneous_file}" >> "${REPORTS_DIR}/ips-or-subnets_discarded.error"
	#
	# Count erroneous lines if files exist, otherwise set to zero
	if [ -f "${REPORTS_DIR}/ips-or-subnets_discarded.error" ]
		then
			# Compter les lignes erronées pour ce fichier spécifique
			erroneous_count=$(wc -l < "$temp_erroneous_file")
			#
		else
			erroneous_count=0
	fi
	#
	# Clean up temporary file
	[ -f "${temp_erroneous_file}" ] && rm "${temp_erroneous_file}"
	#
	echo "$erroneous_count"
}
#
# Update the RBL list in the reference file
update_rbl_list() {
	#
	# Clear temporary file for new data
	: > "${TMP_FILE}"
	: > "${TMP_FILE_WITH_RBLS}"
	if [ "$FILL_GLOBAL_INFO_FILE" -eq 1 ]
		then
			: > "${GLOBAL_INFO_FILE}"
	fi
	#
	# Initialise output files
	: > "${ERRONEOUS_IPV4_FILE}"
	: > "${VALID_IPV4_FILE}"
	: > "${ERRONEOUS_IPV6_FILE}"
	: > "${VALID_IPV6_FILE}"
	: > "${REPORTS_DIR}/ips-or-subnets_discarded.error"
	#
	# Regular expressions for validating IPv4 addresses and subnets
	valid_ipv4_regex='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
	valid_ipv4_subnet_regex='^([0-9]{1,3}\.){3}[0-9]{1,3}/([1-9]|[1-2][0-9]|3[0-2])$'
	ipv4_without_mask_regex='^([0-9]{1,3}\.){3}0$'
	#
	# Regular expressions for validating IPv6 addresses and subnets
	valid_ipv6_regex='^(([0-9a-fA-F]{1,4}:){1,7}:?|:)((:[0-9a-fA-F]{1,4}){1,7}|:)$'
	valid_ipv6_subnet_regex='^(([0-9a-fA-F]{1,4}:){1,7}:?|:)((:[0-9a-fA-F]{1,4}){1,7}|:)/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$'
	#
	# Declaration of associative tables
	declare -A ipv4_valid_set
	declare -A ipv4_erroneous_set
	declare -A ipv6_valid_set
	declare -A ipv6_erroneous_set
	declare -A ip_counts
	declare -A network_counts
	declare -A ipv6_counts
	declare -A ipv6_network_counts
	#
	declare -a valid_rbls
	#
	local error_in_download=false
	#
	# Downloading and processing RBLs
		echo "> Downloading and processing custom RBLs..."
		log_info "> Update the RBL list in the reference file..."
	for url_info in "${STANDARD_URLS[@]}" "${LOCAL_RBL_FILES[@]}"
		do
			IFS=' ' read -r url name <<< "$url_info"
			temp_file="$TEMP_RBL_DIR/${name// /_}.txt"
			#
			if [[ "$url" =~ ^https?:// ]]
				then
					log_info "> __For Standard URLs:__ Checking availability of URL [ $url ] for name [ $name ]"
					if ! curl -Is --connect-timeout 5 "$url" >/dev/null 2>&1
						then
							log_warn "- URL [ $url ] is not reachable. Skipping..."
							continue
					fi
					log_info "- URL [ $url ] is reachable. Proceeding with download."
					#
					# It's a URL, use curl to download
					log_info "> __For Standard URLs:__ Downloading and processing URL [ $url ] from name [ $name ]"
					rbl_data=$(curl -s "$url" | grep -vP '^(#|$)')
					rbl_type="standard URL"
				else
					log_info "> __For Local RBL Files:__ Checking availability of file [ $url ] for name [ $name ]"
					if [ ! -f "$url" ]
						then
							log_warn "- File [ $url ] does not exist. Skipping..."
							continue
					fi
					log_info "- File [ $url ] is accessible. Proceeding with processing."

					# It's a local file, use cat to read
					log_info "> __For Local RBL Files:__ Downloading and processing file [ $url ] from name [ $name ]"
					rbl_data=$(cat "$url" | grep -vP '^(#|$)')
					rbl_type="local file"
			fi
			#
			if [[ -n "$rbl_data" ]]
				then
					echo "$rbl_data" > "$temp_file"
					#
					# Filter only IP addresses and subnets
					grep -vP '^(#|$)' "$temp_file" > "${temp_file}.filtered"
					#
					# Log erroneous subnets
					log_info "Log erroneous IPs and/or subnets in [ $name ] RBL..."
					erroneous_count=$(filter_erroneous_ips_subnets "${temp_file}.filtered" "$name" "${VALID_IPV4_FILE}" "${ERRONEOUS_IPV4_FILE}" "${VALID_IPV6_FILE}" "${ERRONEOUS_IPV6_FILE}")
					log_info "Found [ $erroneous_count ] erroneous IPs and/or subnets in [ $name ] RBL"
					#
					# Count the number of occurrences in the resulting file for IPs and subnets
					ip_counts[$name]=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}(?=\s|$)' "${temp_file}.filtered" | wc -l)
					network_counts[$name]=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}/([1-9]|[1-2][0-9]|3[0-2])(?=\s|$)' "${temp_file}.filtered" | wc -l)
					ipv6_counts[$name]=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)$' "${temp_file}.filtered" | wc -l)
					ipv6_network_counts[$name]=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$' "${temp_file}.filtered" | wc -l)
					#
					valid_rbls+=("$name")
					log_result "Successfully processed [ $name ] : ${ip_counts[$name]} IPv4 IPs, ${network_counts[$name]} IPv4 subnets, ${ipv6_counts[$name]} IPv6 IPs, and ${ipv6_network_counts[$name]} IPv6 subnets"
					#
				else
					log_warn "- Failed to download or process $url from [ $name ]"
					error_in_download=true
					continue
			fi
							done
	#
	# Handling API URLs separately
	for api_info in "${API_URLS[@]}"
		do
			IFS='|' read -r url args name <<< "$api_info"
			log_info "> __For API URLs:__ Checking availability of URL [ $url ] for name [ $name ]"

			# Check if the URL is reachable
			if curl -Is --connect-timeout 5 "$url" >/dev/null 2>&1
				then
					log_info "URL [ $url ] is reachable. Proceeding with download..."
					temp_file="$TEMP_RBL_DIR/${name// /_}.txt"

					# Split args into an array
					read -r -a curl_args <<< "$args"

					# Log the command for debugging purposes
					log_info "Executing curl: curl -s -G ${curl_args[*]} \"$url\" -o \"$temp_file\""

					# Execute the command securely using arrays
					curl -s -G "${curl_args[@]}" "$url" -o "$temp_file" 

					if [[ -s "$temp_file" ]]
						then
							rbl_data=$(cat "$temp_file")
							#
							# Filter only IP addresses and subnets
							grep -vP '^(#|$)' "$temp_file" > "${temp_file}.filtered"
							#
							# Log erroneous subnets
							log_info "Log erroneous IPs and/or subnets in [ $name ] RBL..."
							erroneous_count=$(filter_erroneous_ips_subnets "${temp_file}.filtered" "$name" "${VALID_IPV4_FILE}" "${ERRONEOUS_IPV4_FILE}" "${VALID_IPV6_FILE}" "${ERRONEOUS_IPV6_FILE}")
							log_info "Found [ $erroneous_count ] erroneous subnets in [ $name ] RBL"
							#
							# Count the number of occurrences in the resulting file for IPs and subnets
							ip_counts[$name]=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}(?=\s|$)' "${temp_file}.filtered" | wc -l)
							network_counts[$name]=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}/([1-9]|[1-2][0-9]|3[0-2])(?=\s|$)' "${temp_file}.filtered" | wc -l)
							ipv6_counts[$name]=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)$' "${temp_file}.filtered" | wc -l)
							ipv6_network_counts[$name]=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$' "${temp_file}.filtered" | wc -l)
							#
							valid_rbls+=("$name")
							log_result "Successfully processed [ $name ] : ${ip_counts[$name]} IPv4 IPs, ${network_counts[$name]} IPv4 subnets, ${ipv6_counts[$name]} IPv6 IPs, and ${ipv6_network_counts[$name]} IPv6 subnets"
							#
						else
							log_warn "- Failed to download or process $url from [ $name ]"
							error_in_download=true
							continue
					fi
				else
					log_warn "- URL [ $url ] is not reachable. Skipping..."
					continue
			fi
							done

	# Check if any valid RBLs were processed
	if [ ${#valid_rbls[@]} -eq 0 ]; then
		log_info "> [ABORTING] No valid RBLs processed successfully!"
		trap cleanup EXIT
		exit 1 # Return with error
	fi

	#
	#
	# Merge the IPV4 and IPV6 lists into a single custom RBL list, keeping only the IPs and subnets without the RBL name 
	#
	# Initialise a temporary file for the merged list ${SORTED_NEW_IPS}
	merged_rbl_valid_file="${SORTED_NEW_IPS}"
	# Initialise output files
	: > "${merged_rbl_valid_file}"
	# Concatenate valid IPv4 and IPv6 files in a temporary file with RBL names
	cat "${VALID_IPV4_FILE}" "${VALID_IPV6_FILE}" > "${TEMP_RBL_DIR}/merged_rbl_valid_file.tmp"
	#
	# Find and save duplicates in a separate file, keeping the RBL names.
	awk '
	{
		ip = $1;
		rbl = ($2 ? $2 : "UNKNOWN");
		if (ip in ips) {
			if (index(ips[ip], rbl) == 0) {
				ips[ip] = ips[ip] "," rbl;
				count[ip]++;
			}
		} else {
			ips[ip] = rbl;
			count[ip] = 1;
		}
	}
	END {
		for (ip in ips) {
			if (count[ip] > 1) {
				print ip, ips[ip];
			}
		}
	}' "${TEMP_RBL_DIR}/merged_rbl_valid_file.tmp" > "${REPORTS_DIR}/duplicate_custom_rbl.txt"
	#
	# Create the final file without duplicates (using: awk ‘!seen[$1]++’) and only IP addresses and subnets (using: awk ‘{print $1}’).
	awk '{print $1}' "${TEMP_RBL_DIR}/merged_rbl_valid_file.tmp" | awk '!seen[$0]++' > "$merged_rbl_valid_file"
	#
	# Delete the temporary intermediate file
	[ -f "${TEMP_RBL_DIR}/merged_rbl_valid_file.tmp" ] && rm "${TEMP_RBL_DIR}/merged_rbl_valid_file.tmp"
	#
	#
	# Concatenate IPv4 and IPv6 error files in the same file
	cat "${ERRONEOUS_IPV4_FILE}" "${ERRONEOUS_IPV6_FILE}" > "${TEMP_RBL_DIR}/merged_custom-rbl_erroneous.tmp"
	#
	# Find and save duplicates in a separate file, keeping the RBL names.
	awk '
	{
		ip = $1;
		rbl = ($2 ? $2 : "UNKNOWN");
		if (ip in ips) {
			if (index(ips[ip], rbl) == 0) {
				ips[ip] = ips[ip] "," rbl;
				count[ip]++;
			}
		} else {
			ips[ip] = rbl;
			count[ip] = 1;
		}
	}
	END {
		for (ip in ips) {
			if (count[ip] > 1) {
				print ip, ips[ip];
			}
		}
	}' "${TEMP_RBL_DIR}/merged_custom-rbl_erroneous.tmp" > "${REPORTS_DIR}/merged_custom-rbl_erroneous.txt" 
	#
	# Delete the temporary intermediate file for incorrect IP addresses or subnets
	[ -f "${TEMP_RBL_DIR}/merged_custom-rbl_erroneous.tmp" ] && rm "${TEMP_RBL_DIR}/merged_custom-rbl_erroneous.tmp"
	#
	# Global summary file generation
	if [ "$FILL_GLOBAL_INFO_FILE" -eq 1 ]
		then
			echo "Global RBL Information" > "${GLOBAL_INFO_FILE}"
			echo "----------------------" >> "${GLOBAL_INFO_FILE}"
	fi
	#
	rbl_custom_merged_count=$(cat "${REPORTS_DIR}/merged_custom-rbl_erroneous.txt" 2>/dev/null | wc -l)
	#
	if [ "$FILL_GLOBAL_INFO_FILE" -eq 1 ]
		then
			echo "" >> "${GLOBAL_INFO_FILE}"
			echo "Erroneous IPs and subnets count for custom RBLs [ $rbl_custom_merged_count ]" >> "${GLOBAL_INFO_FILE}"
	fi
	# Retrieving the names of active Ipblocklist sets
		active_ipblocklist_sets=($(ipset list 2>/dev/null | grep '^Name:' | cut -d' ' -f2- | grep -v -E "^($IPV4_IPSET_NAME|$IPV6_IPSET_NAME)$"))
	#
	# Calculation of the total number of lines for active Ipblocklist sets
	log_info "> Calculation of the total number of lines for active Ipblocklist sets"
	total_active_lines=0
	for rbl_name in "${active_ipblocklist_sets[@]}"; do
	file="$IPBLOCKLIST_CONF_DIR/$rbl_name.conf"
	if [ -f "$file" ]; then
		# Create a temporary file to store grep results
		temp_file=$(mktemp)
		grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?|([0-9a-fA-F]{1,4}:){1,7}[0-9a-fA-F]{1,4}(/[0-9]{1,3})?' "$file" > "$temp_file"
		#
		active_lines=$(wc -l < "$temp_file")
		total_active_lines=$((total_active_lines + active_lines))
		initial_counts=$(count_ips_and_subnets "$temp_file")
		log_info "RBL name [ $rbl_name ]:  $initial_counts"
		#
		# Delete temporary file
		rm -f "$temp_file"
	fi
			done	
	#
	log_result "Total collected from external blocklists (with possible duplicates): $total_active_lines"
	#
	##########################################################################################
	#
	# Ipfire Ipblocklist file verification
	#
	##########################################################################################
	#
	# Loading and checking for duplicates ONLY in active Ipblocklist configuration files
	#
	if [ "$IPBLOCKLIST_CTRL" -eq 1 ]
		then
			if [ -d "$IPBLOCKLIST_CONF_DIR" ]
				then
										echo "> Consultation and completion of the report concerning the RBL lists managed by the local third-party RBL management service..."
					log_info "> Consultation and completion of the report concerning the RBL lists managed by the local third-party RBL management service..."
					current_active_line=0
					#
					# Initialise output files
					: > "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp"
					: > "${DUPLICATES_RBL_FILE}"
					#
					if [ "$FILL_GLOBAL_INFO_FILE" -eq 1 ]
						then
							echo "" >> "${GLOBAL_INFO_FILE}"
					fi
					for rbl_name in "${active_ipblocklist_sets[@]}"
						do
							if [[ ! "$rbl_name" =~ ^[a-zA-Z0-9_-]+$ ]]
								then
									log_error "Invalid RBL name: $rbl_name. Skipping."
									echo "[ERROR] Invalid RBL name: $rbl_name. Skipping."
									continue
							fi
																					log_info "Processing RBL name: $rbl_name."
																					echo "[INFO] Processing RBL name: $rbl_name."
							file="$IPBLOCKLIST_CONF_DIR/$rbl_name.conf"
							if [ -f "$file" ]
								then
									# Initialise output files
									: > "${ERRONEOUS_TIERCE_IPV4_FILE}"
									: > "${VALID_TIERCE_IPV4_FILE}"
									: > "${ERRONEOUS_TIERCE_IPV6_FILE}"
									: > "${VALID_TIERCE_IPV6_FILE}"
									#
									# Filter only IP addresses and subnets
									grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?|([0-9a-fA-F]{1,4}:){1,7}[0-9a-fA-F]{1,4}(/[0-9]{1,3})?' "$file" > "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp"
									#
									# Log erroneous subnets
									log_info "Log erroneous IPs and/or subnets in [ $rbl_name ] RBL..."
									erroneous_count=$(filter_erroneous_ips_subnets "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp" "$rbl_name" "${VALID_TIERCE_IPV4_FILE}" "${ERRONEOUS_TIERCE_IPV4_FILE}" "${VALID_TIERCE_IPV6_FILE}" "${ERRONEOUS_TIERCE_IPV6_FILE}")
									log_info "Found [ $erroneous_count ] erroneous IPs and/or subnets in [ $rbl_name ] RBL"
									
									#
									# Concatenate valid IPv4 and IPv6 files in a temporary file with RBL names
									cat "${VALID_TIERCE_IPV4_FILE}" "${VALID_TIERCE_IPV6_FILE}" >> "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp"
									#
									# Initialize counts for the RBL name
									ip_counts["$rbl_name"]=0
									network_counts["$rbl_name"]=0
									ipv6_counts["$rbl_name"]=0
									ipv6_network_counts["$rbl_name"]=0

									# Count the occurrences in the resulting file for IPs and subnets
									ip_counts["$rbl_name"]=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}(?=\s|$)' "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp" | wc -l)
									network_counts["$rbl_name"]=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}/([1-9]|[1-2][0-9]|3[0-2])(?=\s|$)' "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp" | wc -l)
									ipv6_counts["$rbl_name"]=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)$' "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp" | wc -l)
									ipv6_network_counts["$rbl_name"]=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$' "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp" | wc -l)

									# Log the results
									log_result "Successfully processed [ $rbl_name ] : ${ip_counts[$rbl_name]} IPv4 IPs, ${network_counts[$rbl_name]} IPv4 subnets, ${ipv6_counts[$rbl_name]} IPv6 IPs, and ${ipv6_network_counts[$rbl_name]} IPv6 subnets"
									rbl_tierce_merged_count=$(cat "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp" 2>/dev/null | wc -l)
									#
									if [ "$FILL_GLOBAL_INFO_FILE" -eq 1 ]
										then
											echo "IPs and subnets count for tierce RBL [ $rbl_name ]: ${ip_counts[$rbl_name]} IPv4 IPs, ${network_counts[$rbl_name]} IPv4 networks, ${ipv6_counts[$rbl_name]} IPv6 IPs, and ${ipv6_network_counts[$rbl_name]} IPv6 networks" >> "${GLOBAL_INFO_FILE}"
									fi
									#
									# Reset counts for the current RBL name
									ip_counts["$rbl_name"]=0
									network_counts["$rbl_name"]=0
									ipv6_counts["$rbl_name"]=0
									ipv6_network_counts["$rbl_name"]=0
									#
									# Delete the temporary intermediate file
									if [ -f "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp" ]; then
										log_info "> Delete the temporary intermediate file: ${TEMP_RBL_DIR}/$rbl_name-filtered.tmp..."
										echo "   > Delete the temporary intermediate file: ${TEMP_RBL_DIR}/$rbl_name-filtered.tmp..."
										rm "${TEMP_RBL_DIR}/$rbl_name-filtered.tmp"
									else
										log_info "> No temporary file found to delete: ${TEMP_RBL_DIR}/$rbl_name-filtered.tmp"
										echo "   > No temporary file found to delete: ${TEMP_RBL_DIR}/$rbl_name-filtered.tmp"
									fi
								else
									log_info "[ WARNING] Configuration file for Ipblocklist service [ $file ] not found for active ipset rule [ $rbl_name ]"
							fi
					done
					#
															log_step "Aggregating and counting unique external IPs and subnets..."
					echo "> Count the number of occurrences in the resulting file (${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp)for IPs and subnets..."
					# Count the number of occurrences in the resulting file for IPs and subnets
					ip_counts_global_tierce_RBL=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}(?=\s|$)' "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp" | wc -l)
					network_counts_global_tierce_RBL=$(grep -oP '^[0-9]{1,3}(\.[0-9]{1,3}){3}/([1-9]|[1-2][0-9]|3[0-2])(?=\s|$)' "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp" | wc -l)
					ipv6_counts_global_tierce_RBL=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)$' "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp" | wc -l)
					ipv6_network_counts_global_tierce_RBL=$(grep -oP '^(([0-9a-fA-F]{1,4}:){1,7}|:)((:[0-9a-fA-F]{1,4}){1,7}|:)/([1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])$' "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp" | wc -l)
					#	
					log_result "Unique entries after deduplication: ${ip_counts_global_tierce_RBL} IPv4 IPs, ${network_counts_global_tierce_RBL} IPv4 subnets, ${ipv6_counts_global_tierce_RBL} IPv6 IPs, and ${ipv6_network_counts_global_tierce_RBL} IPv6 subnets"
					#
					echo # Add a new line after the final printf display in the console. This prevents the command line prompt from appearing directly after the last progress message.
					#
					# Write the duplicate file for alls RBls...
					log_info "> Write the duplicate file for alls RBls..."
					# Import custom duplicate RBL file list... 
					cat "${REPORTS_DIR}/duplicate_custom_rbl.txt" > "${DUPLICATES_RBL_FILE}"
					# Check duplicate IPs and subnets for tierce RBL file...
					awk '
					{
						ip = $1;
						rbl = ($2 ? $2 : "UNKNOWN");
						if (ip in ips) {
							if (index(ips[ip], rbl) == 0) {
								ips[ip] = ips[ip] "," rbl;
								count[ip]++;
							}
						} else {
							ips[ip] = rbl;
							count[ip] = 1;
						}
					}
					END {
						for (ip in ips) {
							if (count[ip] > 1) {
								print ip, ips[ip];
							}
						}
					}' "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp" >> "${DUPLICATES_RBL_FILE}"
					#
					duplicate_rbl_tierce_merged_count=$(cat "${DUPLICATES_RBL_FILE}" 2>/dev/null | wc -l)
					#
					if [ "$FILL_GLOBAL_INFO_FILE" -eq 1 ]
						then
							echo "" >> "${GLOBAL_INFO_FILE}"
							echo "Duplicate IPs and subnets count for tierce RBLs: [ $duplicate_rbl_tierce_merged_count ]" >> "${GLOBAL_INFO_FILE}"
					fi
					#
					# Delete the temporary intermediate file
					[ -f "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp" ] && rm "${TEMP_RBL_DIR}/merged_rbl_valid_tierce.tmp"
				else
					log_error "IPBLOCKLIST_CONF_DIR [ $IPBLOCKLIST_CONF_DIR ] does not exist. Skipping Ipblocklist verification."
			fi
		else
			log_info "Ipblocklist verification [ variable IPBLOCKLIST_CTRL ] is disabled [ $IPBLOCKLIST_CTRL ]. Skipping."
	fi
	#
	##########################################################################################
	#
	#
	# Filter collected IPs against local Whitelist (supports full-line and inline # or ; comments)
	if [ -f "${WHITELIST_FILE}" ]; then
		log_step "Filtering collected IPs against Whitelist [ ${WHITELIST_FILE} ]..."
		wl_patterns=$(sed -e 's/[#;].*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "${WHITELIST_FILE}" | grep -v '^$')
		if [ -n "$wl_patterns" ]; then
			wl_tmp=$(mktemp)
			echo "$wl_patterns" > "$wl_tmp"
			filtered_tmp=$(mktemp)
			grep -v -F -x -f "$wl_tmp" "${SORTED_NEW_IPS}" > "$filtered_tmp"
			excluded_count=$(grep -F -x -f "$wl_tmp" "${SORTED_NEW_IPS}" | wc -l)
			log_result "Whitelist filter applied: [ $excluded_count ] critical IPs/subnets excluded from blocklist."
			mv "$filtered_tmp" "${SORTED_NEW_IPS}"
			rm -f "$wl_tmp"
		fi
	fi
	#
	log_info "> Check reference file and modify if necessary"
	if [ ! -s "${REFERENCE_FILE}" ]
		then
			log_info "Reference file [ ${REFERENCE_FILE} ] is missing or empty. Recreating from new filtered IPs list [ ${SORTED_NEW_IPS} ]."
			#
			# Attempt to recreate the reference file from new filtered IPs list $SORTED_NEW_IPS
			if cp "${SORTED_NEW_IPS}" "${REFERENCE_FILE}"
				then
					log_info "Reference file [ ${REFERENCE_FILE} ] recreated or populated successfully."
				else
					log_error "         - [ABORDING] Failed to recreate reference file [ ${REFERENCE_FILE} ]"
					log_error "         from new filtered IPs list [ ${SORTED_NEW_IPS} ]. Check permissions or disk space."
					return 1  # Return with error
			fi
		else
			log_info "Reference file [ ${REFERENCE_FILE} ] already exists and is not empty."
			if ! diff "${SORTED_NEW_IPS}" "${REFERENCE_FILE}" > /dev/null
				then
					log_info "Differences found between new filtered ips list [ ${SORTED_NEW_IPS} ] and reference file [ ${REFERENCE_FILE} ]"
					if cp "${SORTED_NEW_IPS}" "${REFERENCE_FILE}"
						then
							log_info "Move new filtered ips list [ ${SORTED_NEW_IPS} ] to reference file [ ${REFERENCE_FILE} ]. Updated the RBL reference file successfully."
							email_to_send=true
						else
							log_error "         - [ABORTING] Failed to move new filtered IPs list [ ${SORTED_NEW_IPS} ] to reference file [ ${REFERENCE_FILE} ]. Check permissions or disk space."
							return 1 # Return with error
					fi
				else
					log_info "No differences found between new filtered ips list [ ${SORTED_NEW_IPS} ] and reference file [ ${REFERENCE_FILE} ]"
			fi
	fi
	#
	[ -f "${TMP_FILE}" ] && rm "${TMP_FILE}" 
	[ -f "${TMP_FILE_WITH_RBLS}" ] && rm "${TMP_FILE_WITH_RBLS}"
	[ -f "${SORTED_NEW_IPS}" ] && rm "${SORTED_NEW_IPS}"
	#
}
#
clean_iptables_rules() {
	local ipset_name=$1
	local mode=${2:-all}

	# Checking the ipset_name parameter
	if [ -z "$ipset_name" ]; then
		log_error "IPSET name is empty. Aborting clean_iptables_rules."
		return 1
	fi

	log_info "> Cleaning iptables rules for IPSET $ipset_name (mode: $mode)"

	# Determine the correct iptables command based on the protocol family
	local iptables_cmd="iptables"
	if [[ "$ipset_name" == *"_V6"* ]]
		then
			iptables_cmd="ip6tables"
	fi

	# List of parent channels to check based on ipv4 or ipv6
	local parent_chains=()
	if [[ "$ipset_name" == *"_V6"* ]]
		then
			if [ "$mode" == "outbound_only" ]; then
				parent_chains=("$IPV6_IPTABLES_PARENT_CUSTOM_OUT_CHAIN")
			else
				parent_chains=(
					"$IPV6_IPTABLES_PARENT_CUSTOM_IN_CHAIN"
					"$IPV6_IPTABLES_PARENT_CUSTOM_OUT_CHAIN"
				)
			fi
		else
			if [ "$mode" == "outbound_only" ]; then
				parent_chains=("$IPV4_IPTABLES_PARENT_CUSTOM_OUT_CHAIN")
			else
				parent_chains=(
					"$IPV4_IPTABLES_PARENT_CUSTOM_IN_CHAIN"
					"$IPV4_IPTABLES_PARENT_CUSTOM_OUT_CHAIN"
				)
			fi
	fi

	for chain in "${parent_chains[@]}"; do
		# Check if the chain exists
		if ! $iptables_cmd -L "$chain" &>/dev/null; then
			log_info "Parent chain $chain does not exist. Skipping."
			continue
		fi

		log_info "Inspecting parent chain: $chain"

		# Retrieve line numbers for rules referencing $ipset_name
		local rules=$($iptables_cmd -L "$chain" -n --line-numbers | grep -E "match-set $ipset_name (src|dst)" | awk '{print $1}' | sort -r)

		# Delete the corresponding rules starting from the end
		for rule in $rules; do
			log_info "Deleting rule $rule in parent chain $chain"
			$iptables_cmd -D "$chain" "$rule" || {
				log_error "       - Failed to delete rule $rule in parent chain $chain"
			}
		done
	done

	log_info "> Completed cleaning iptables rules for IPSET $ipset_name"
}
#
# Function to ensure iptables child chain exists and add rules to it
add_iptables_child_rule() {
	local parent_chain=$1
	local child_chain=$2
	local ipset_name=$3
	local log_prefix=$4
	local log_rate=$5
	local log_burst=$6
	local action=$7
	#
	# Determine the correct iptables command based on the protocol family
	local iptables_cmd="iptables"
	if [[ "$ipset_name" == *"_V6"* ]]
		then
			iptables_cmd="ip6tables"
	fi
	#
	# Check if the correct protocol family is configured
	if [[ "$iptables_cmd" == "ip6tables" && ("$network_type" == "ipv4" || "$network_type" == "") ]]
		then
			log_info "> IPv6 is not configured. Skipping IPv6 rule."
			return 0
	elif [[ "$iptables_cmd" == "iptables" && ("$network_type" == "ipv6" || "$network_type" == "") ]]
		then
			log_info "> IPv4 is not configured. Skipping IPv4 rule."
			return 0
	fi
	#
	# Ensure the parent chain exists
	log_info "> Checking existence of parent chain: $parent_chain"
	if ! $iptables_cmd -L $parent_chain > /dev/null 2>&1
		then
			log_error "     [ABORDING] Parent chain $parent_chain does not exist. Exiting..."
			return 1
	fi
	#
	# Ensure the child chain exists, create if it does not
	log_info "> Checking and potentially creating child chain: $child_chain"
	if ! $iptables_cmd -L $child_chain > /dev/null 2>&1
		then
			$iptables_cmd -N $child_chain >> "${LOG_FILE}" 2>&1
			log_info "Child chain $child_chain created"
	fi
	#
	# Add rules to child chain
	if [[ "$log_prefix" != "" ]]
		then
			local log_rule=("$child_chain" "-m" "limit" "--limit" "$log_rate" "--limit-burst" "$log_burst" "-j" "LOG" "--log-prefix" "${log_prefix} ")
			log_info "> Adding log rule to $child_chain"
			if ! $iptables_cmd -C "${log_rule[@]}" 2>/dev/null
				then
					$iptables_cmd -A "${log_rule[@]}" >> "${LOG_FILE}" 2>&1
					log_info "Log rule added: ${log_rule[*]}"
				else
					log_info "Log rule already exists: ${log_rule[*]}"
			fi
			#"${log_rule[@]}" expands each element of the array as a separate word, which is perfect for command execution as it preserves the exact arguments.
			#"${log_rule[*]}" expands all elements as a single word, with spaces between them, which makes it better for logging as a single string.
	fi
	#
	# Only add the action rule if a log prefix is NOT provided
	if [[ -z "$log_prefix" ]]
		then
			local action_rule=("$child_chain" "-j" "$action")
			log_info "> Adding action rule to child chain: $child_chain"
			if ! $iptables_cmd -C "${action_rule[@]}" 2>/dev/null
				then
					$iptables_cmd -A "${action_rule[@]}" >> "${LOG_FILE}" 2>&1
					log_info "Action rule added: ${action_rule[*]}"
				else
					log_info "Action rule already exists: ${action_rule[*]}"
			fi
	fi
	log_info "> Configuration complete for CHILD chain: $child_chain."
		}
#
# Function to ensure iptables parent chain exists and add rules to it
add_iptables_parent_rule() {
	local parent_chain=$1
	local child_chain=$2
	local ipset_name=$3
	local direction=$4
	local ctstate_filter=${5:-""}
	#
	# Determine the correct iptables command based on the protocol family
	local iptables_cmd="iptables"
	if [[ "$ipset_name" == *"_V6"* ]]
		then
			iptables_cmd="ip6tables"
	fi
	#
	# Check if the correct protocol family is configured
	if [[ "$iptables_cmd" == "ip6tables" && ("$network_type" == "ipv4" || "$network_type" == "") ]]
		then
			log_info "> IPv6 is not configured. Skipping IPv6 rule."
			return 0
	elif [[ "$iptables_cmd" == "iptables" && ("$network_type" == "ipv6" || "$network_type" == "") ]]
		then
			log_info "> IPv4 is not configured. Skipping IPv4 rule."
			return 0
	fi
	#
	# Ensure the child chain exists
	log_info "> Checking existence of child chain: $child_chain"
	if ! $iptables_cmd -L $child_chain > /dev/null 2>&1
		then
			log_error "     [ABORDING] Child chain $child_chain does not exist. Exiting..."
			return 1
	else
		# Clean any existing rule referencing this ipset in parent_chain before adding the updated one
		local existing_rules=$($iptables_cmd -L "$parent_chain" -n --line-numbers | grep -E "match-set $ipset_name $direction" | awk '{print $1}' | sort -rn)
		for rnum in $existing_rules; do
			$iptables_cmd -D "$parent_chain" "$rnum" 2>/dev/null || true
		done

		local action_rule=("$parent_chain" "-m" "set" "--match-set" "$ipset_name" "$direction")
		if [ -n "$ctstate_filter" ]; then
			action_rule+=("-m" "conntrack" "--ctstate" "$ctstate_filter")
		fi
		action_rule+=("-j" "$child_chain")

		log_info "> Adding action rule to parent chain [ $parent_chain ] for child chain [ $child_chain ]"
		if ! $iptables_cmd -C "${action_rule[@]}" 2>/dev/null
			then
				$iptables_cmd -A "${action_rule[@]}" >> "${LOG_FILE}" 2>&1
				log_info "Action rule added: ${action_rule[*]}"
		else
			log_info "Action rule already exists: ${action_rule[*]}"
		fi
	fi
	#
	log_info "> Configuration complete for PARENT chain: $parent_chain."
		}
#
# Apply local whitelist.txt (supports # and ; comments) to CustomRBLIntegrator and IPFire's native ipblocklist sets in memory
apply_whitelist_to_native_ipsets() {
	if [ ! -f "${WHITELIST_FILE}" ]; then
		return 0
	fi
	log_step "Purging whitelisted IPs/subnets from active ipset lists..."
	local target_sets=("${IPV4_IPSET_NAME}")
	if [ "${APPLY_WHITELIST_TO_NATIVE_IPBLOCKLIST:-1}" -eq 1 ]; then
		local native_sets=($(ipset list -n 2>/dev/null | grep -v -E "^(${IPV4_IPSET_NAME}|${IPV6_IPSET_NAME}|${IPV4_IPSET_NAME}_swap|${IPV6_IPSET_NAME}_swap)$"))
		target_sets+=("${native_sets[@]}")
	fi
	local purged_total=0
	while IFS= read -r wl_entry; do
		[ -z "$wl_entry" ] && continue
		for nset in "${target_sets[@]}"; do
			if ipset test "$nset" "$wl_entry" &>/dev/null; then
				if ipset del "$nset" "$wl_entry" &>/dev/null; then
					log_result "Removed whitelisted entry [ $wl_entry ] from ipset [ $nset ]"
					((purged_total++))
				fi
			fi
		done
	done < <(sed -e 's/[#;].*$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "${WHITELIST_FILE}" | grep -v '^$')
	log_info "> Whitelist check complete ($purged_total entries removed from active ipsets)."
}
#
# Checking or updating Iptables rules
check_update_iptables_rules() {
	#
	# Checking or Updating iptables rules for inbound and outbound traffic on IPV4 Ipset custom list [ $IPV4_IPSET_NAME ]
	if [ "$network_type" == "ipv4" ] || [ "$network_type" == "dual" ]
		then
			log_info "> Checking or updating Iptables CHILD rules for INBOUND traffic on IPV4 Ipset custom list [ $IPV4_IPSET_NAME ]"
			iptables -F "$IPV4_IPTABLES_CHILD_CUSTOM_IN_CHAIN" 2>/dev/null || true
			add_iptables_child_rule "$IPV4_IPTABLES_PARENT_CUSTOM_IN_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_IN_CHAIN" "$IPV4_IPSET_NAME" "${IPTABLES_LOG_PREFIX}: " "$IPTABLES_LOG_LIMIT_RATE" "$IPTABLES_LOG_LIMIT_BURST" "LOG"
			add_iptables_child_rule "$IPV4_IPTABLES_PARENT_CUSTOM_IN_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_IN_CHAIN" "$IPV4_IPSET_NAME" "" "" "" "$IPTABLES_RULE"

			# If BLOCK_OUTBOUND=0, only match NEW inbound connections in BLOCKLISTIN so return traffic (ESTABLISHED,RELATED) for LAN-initiated connections is never dropped!
			local in_ctstate=""
			if [ "${BLOCK_OUTBOUND:-0}" -eq 0 ]; then
				in_ctstate="NEW"
			fi
			add_iptables_parent_rule "$IPV4_IPTABLES_PARENT_CUSTOM_IN_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_IN_CHAIN" "$IPV4_IPSET_NAME" "src" "$in_ctstate"

			# Handle Outbound blocking or Outbound Audit/Alert rules based on BLOCK_OUTBOUND and OUTBOUND_ALERT_CUSTOM_RBL
			if [ "${BLOCK_OUTBOUND:-0}" -eq 1 ]; then
				log_info "> Outbound blocking ENABLED [ BLOCK_OUTBOUND=1 ]. Updating OUTBOUND DROP rules on [ $IPV4_IPSET_NAME ]"
				iptables -F "$IPV4_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" 2>/dev/null || true
				add_iptables_child_rule "$IPV4_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV4_IPSET_NAME" "${IPTABLES_LOG_PREFIX}: " "$IPTABLES_LOG_LIMIT_RATE" "$IPTABLES_LOG_LIMIT_BURST" "LOG"
				add_iptables_child_rule "$IPV4_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV4_IPSET_NAME" "" "" "" "$IPTABLES_RULE"
				add_iptables_parent_rule "$IPV4_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV4_IPSET_NAME" "dst" ""
			elif [ "${OUTBOUND_ALERT_CUSTOM_RBL:-1}" -eq 1 ]; then
				log_info "> Outbound Audit/Alert mode ENABLED [ BLOCK_OUTBOUND=0, OUTBOUND_ALERT_CUSTOM_RBL=1 ]. Logging NEW outbound hits without blocking LAN."
				iptables -F "$IPV4_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" 2>/dev/null || true
				add_iptables_child_rule "$IPV4_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV4_IPSET_NAME" "${IPTABLES_OUT_AUDIT_LOG_PREFIX:-CUSTRBL_OUT_ALERT}: " "5/minute" "5" "LOG"
				add_iptables_parent_rule "$IPV4_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV4_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV4_IPSET_NAME" "dst" "NEW"
			else
				log_info "> Outbound blocking & alerting DISABLED. Cleaning OUTBOUND rules."
				clean_iptables_rules "$IPV4_IPSET_NAME" "outbound_only" 2>/dev/null || true
			fi
			log_info "> Iptables rules have been created or checked for Ipset custom list [ $IPV4_IPSET_NAME ]."
	fi
	#
	# Also ensure whitelisted IPs are purged from IPFire native sets
	apply_whitelist_to_native_ipsets
	#
	# Checking or Updating iptables rules for inbound and outbound traffic on IPV6 Ipset custom list [ $IPV6_IPSET_NAME ]
	if [ "$network_type" == "ipv6" ] || [ "$network_type" == "dual" ]
		then
			log_info "> Checking or updating Iptables CHILD rules for INBOUND traffic on IPV6 Ipset custom list [ $IPV6_IPSET_NAME ]"
			add_iptables_child_rule "$IPV6_IPTABLES_PARENT_CUSTOM_IN_CHAIN" "$IPV6_IPTABLES_CHILD_CUSTOM_IN_CHAIN" "$IPV6_IPSET_NAME" "${IPTABLES_LOG_PREFIX}: " "$IPTABLES_LOG_LIMIT_RATE" "$IPTABLES_LOG_LIMIT_BURST" "LOG"
			add_iptables_child_rule "$IPV6_IPTABLES_PARENT_CUSTOM_IN_CHAIN" "$IPV6_IPTABLES_CHILD_CUSTOM_IN_CHAIN" "$IPV6_IPSET_NAME" "" "" "" "$IPTABLES_RULE"
			add_iptables_parent_rule "$IPV6_IPTABLES_PARENT_CUSTOM_IN_CHAIN" "$IPV6_IPTABLES_CHILD_CUSTOM_IN_CHAIN" "$IPV6_IPSET_NAME" "src"

			if [ "${BLOCK_OUTBOUND:-0}" -eq 1 ]; then
				log_info "> Outbound blocking ENABLED [ BLOCK_OUTBOUND=1 ]. Updating OUTBOUND rules on [ $IPV6_IPSET_NAME ]"
				add_iptables_child_rule "$IPV6_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV6_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV6_IPSET_NAME" "${IPTABLES_LOG_PREFIX}: " "$IPTABLES_LOG_LIMIT_RATE" "$IPTABLES_LOG_LIMIT_BURST" "LOG"
				add_iptables_child_rule "$IPV6_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV6_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV6_IPSET_NAME" "" "" "" "$IPTABLES_RULE"
				add_iptables_parent_rule "$IPV6_IPTABLES_PARENT_CUSTOM_OUT_CHAIN" "$IPV6_IPTABLES_CHILD_CUSTOM_OUT_CHAIN" "$IPV6_IPSET_NAME" "dst"
			fi
			log_info "> Iptables rules have been created or checked for Ipset custom list [ $IPV6_IPSET_NAME ]."
	fi
}
#
# Updating IPSET rules...
update_ipset() {
	log_info "> Updating IPSET tables for $IPV4_IPSET_NAME and $IPV6_IPSET_NAME (Atomic Swap Mode)"
	log_info "Calculating IPSET_MAX_ELEM and IPSET_HASH_SIZE based on $REFERENCE_FILE..."
	total_entries=$(grep -vP '^(#|$)' "$REFERENCE_FILE" | wc -l)
	IPSET_MAX_ELEM=$((total_entries + 10000)) # Safety margin
	IPSET_HASH_SIZE=$(awk 'BEGIN{for(i=1;i<65536;i*=2)if(i>='$((IPSET_MAX_ELEM / 8))') {print i; break}}')
	log_info "Found $total_entries entries in $REFERENCE_FILE. Setting maxelem=$IPSET_MAX_ELEM, hashsize=$IPSET_HASH_SIZE"

	# Update IPV4_IPSET with Atomic Swap
	if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv4" ]; then
		# Ensure primary set exists
		if ! ipset list "$IPV4_IPSET_NAME" &>/dev/null; then
			log_info "> Initial creation of IPSET $IPV4_IPSET_NAME..."
			ipset create "$IPV4_IPSET_NAME" hash:net family inet hashsize $IPSET_HASH_SIZE maxelem $IPSET_MAX_ELEM >> "${LOG_FILE}" 2>&1
		fi

		# Create temporary set for staging
		local temp_ipv4_set="${IPV4_IPSET_NAME}_swap"
		ipset flush "$temp_ipv4_set" &>/dev/null || true
		ipset destroy "$temp_ipv4_set" &>/dev/null || true
		log_info "> Creating staging swap set $temp_ipv4_set..."
		ipset create "$temp_ipv4_set" hash:net family inet hashsize $IPSET_HASH_SIZE maxelem $IPSET_MAX_ELEM >> "${LOG_FILE}" 2>&1

		# Load entries into staging set
		log_info "Fast-loading IPv4 addresses into $temp_ipv4_set using ipset restore..."
		grep -vP '^(#|$)' "${REFERENCE_FILE}" | grep -v ':' | sed "s/^/add $temp_ipv4_set /" | ipset restore >> "${LOG_FILE}" 2>&1

		# Atomic swap (instantaneous transition, 0 downtime, iptables intact)
		log_step "Executing zero-downtime ATOMIC SWAP from $temp_ipv4_set to $IPV4_IPSET_NAME..."
		ipset swap "$temp_ipv4_set" "$IPV4_IPSET_NAME" >> "${LOG_FILE}" 2>&1

		# Destroy staging set
		ipset destroy "$temp_ipv4_set" &>/dev/null || true

		# Save state
		log_info "> Saving updated IPSET to ${IPV4_IPSET_SAVE_FILE}..."
		ipset save "$IPV4_IPSET_NAME" > "$IPV4_IPSET_SAVE_FILE" 2>> "${LOG_FILE}"
	fi

	# Update IPV6_IPSET with Atomic Swap
	if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv6" ]; then
		if ! ipset list "$IPV6_IPSET_NAME" &>/dev/null; then
			log_info "> Initial creation of IPSET $IPV6_IPSET_NAME..."
			ipset create "$IPV6_IPSET_NAME" hash:net family inet6 hashsize $IPSET_HASH_SIZE maxelem $IPSET_MAX_ELEM >> "${LOG_FILE}" 2>&1
		fi

		local temp_ipv6_set="${IPV6_IPSET_NAME}_swap"
		ipset flush "$temp_ipv6_set" &>/dev/null || true
		ipset destroy "$temp_ipv6_set" &>/dev/null || true
		log_info "> Creating staging swap set $temp_ipv6_set..."
		ipset create "$temp_ipv6_set" hash:net family inet6 hashsize $IPSET_HASH_SIZE maxelem $IPSET_MAX_ELEM >> "${LOG_FILE}" 2>&1

		log_info "Fast-loading IPv6 addresses into $temp_ipv6_set using ipset restore..."
		grep -vP '^(#|$)' "${REFERENCE_FILE}" | grep ':' | sed "s/^/add $temp_ipv6_set /" | ipset restore >> "${LOG_FILE}" 2>&1

		log_step "Executing zero-downtime ATOMIC SWAP from $temp_ipv6_set to $IPV6_IPSET_NAME..."
		ipset swap "$temp_ipv6_set" "$IPV6_IPSET_NAME" >> "${LOG_FILE}" 2>&1

		ipset destroy "$temp_ipv6_set" &>/dev/null || true

		log_info "> Saving updated IPSET to ${IPV6_IPSET_SAVE_FILE}..."
		ipset save "$IPV6_IPSET_NAME" > "$IPV6_IPSET_SAVE_FILE" 2>> "${LOG_FILE}"
	fi

	log_info "> IPSET tables for $IPV4_IPSET_NAME and $IPV6_IPSET_NAME updated cleanly without dropping rules."
	log_info "> Checking or updating IPTABLES rules."
	check_update_iptables_rules
	email_to_send=true
}
#
# Implement IPs from the reference file
implement_ips_from_file() {
	# Check if IPSET exists before creating
	log_info "> Check if IPSET exists before creating"
	#
	if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv4" ]
		then
			log_info "> Recreating IPSET $IPV4_IPSET_NAME"
			ipset flush "$IPV4_IPSET_NAME" &>/dev/null || true
			ipset destroy "$IPV4_IPSET_NAME" &>/dev/null || true
			ipset create $IPV4_IPSET_NAME hash:net family inet hashsize $IPSET_HASH_SIZE maxelem $IPSET_MAX_ELEM >> "${LOG_FILE}" 2>&1
	fi
	#
	if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv6" ]
		then
			log_info "> Recreating IPSET $IPV6_IPSET_NAME"
			ipset flush "$IPV6_IPSET_NAME" &>/dev/null || true
			ipset destroy "$IPV6_IPSET_NAME" &>/dev/null || true
			ipset create $IPV6_IPSET_NAME hash:net family inet6 hashsize $IPSET_HASH_SIZE maxelem $IPSET_MAX_ELEM >> "${LOG_FILE}" 2>&1
	fi
	#
	# Check if the IPV4_IPSET save file exists
	if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv4" ]
		then
			log_info "> Check if the IPV4_IPSET save file exists"
			if [ -f "${IPV4_IPSET_SAVE_FILE}" ]
				then
					log_info "${IPV4_IPSET_SAVE_FILE} exists...continuing"
				else
					log_info "${IPV4_IPSET_SAVE_FILE} does not exist, creating new one."
					# Ensure the directory exists and create it if it doesn't
					if [ ! -d "$(dirname "${IPV4_IPSET_SAVE_FILE}")" ]
						then
							mkdir -p "$(dirname "${IPV4_IPSET_SAVE_FILE}")"
					fi
					touch "${IPV4_IPSET_SAVE_FILE}"  # This step ensures that the file exists for future operations
			fi
	fi
	#
	# Check if the IPV6_IPSET save file exists
	if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv6" ]
		then
			log_info "> Check if the IPV6_IPSET save file exists"
			if [ -f "${IPV6_IPSET_SAVE_FILE}" ]
				then
					log_info "${IPV6_IPSET_SAVE_FILE} exists...continuing"
				else
					log_info "${IPV6_IPSET_SAVE_FILE} does not exist, creating new one."
					# Ensure the directory exists and create it if it doesn't
					if [ ! -d "$(dirname "${IPV6_IPSET_SAVE_FILE}")" ]
						then
							mkdir -p "$(dirname "${IPV6_IPSET_SAVE_FILE}")"
					fi
					touch "${IPV6_IPSET_SAVE_FILE}"  # This step ensures that the file exists for future operations
			fi
	fi
	#
	# Now check the conditions related to updating based on ${SORTED_CURRENT_IPS} and ${REFERENCE_FILE}
	log_info "> Check the conditions related to updating based on actual IPSET blacklist [ $IPV4_IPSET_NAME ] and/or [ $IPV6_IPSET_NAME ] charged on [ $SORTED_CURRENT_IPS ]"
	log_info "and reference file [ $REFERENCE_FILE ]"
	if [ -f "${REFERENCE_FILE}" ]
		then
			if [ -s "${SORTED_CURRENT_IPS}" ] && [ -s "${REFERENCE_FILE}" ]
				then
					# Create temporary sorted files
					sorted_current_ips_tmp=$(mktemp)
					sorted_reference_file_tmp=$(mktemp)
					#
					# Sorting files
					sort "${SORTED_CURRENT_IPS}" > "${sorted_current_ips_tmp}"
					sort "${REFERENCE_FILE}" > "${sorted_reference_file_tmp}"

					if ! diff "${sorted_current_ips_tmp}" "${sorted_reference_file_tmp}" > /dev/null
						then
														log_info "Differences found between actual IPSET blacklist [ $IPV4_IPSET_NAME ] and [ $IPV6_IPSET_NAME ] charged on [ ${SORTED_CURRENT_IPS} ]"
							log_info "and reference file [ ${REFERENCE_FILE} ]. Updating blacklist [ $IPV4_IPSET_NAME ] and [ $IPV6_IPSET_NAME ]..."
														log_info "> Checking or updating IPSET rules."
							update_ipset
						else
														log_info "No differences found between actual IPSET blacklist [ $IPV4_IPSET_NAME ] and [ $IPV6_IPSET_NAME ] charged on [ ${SORTED_CURRENT_IPS} ]"
							log_info "and reference file [ ${REFERENCE_FILE} ]."
							log_info "No update needed. Blacklist [ $IPV4_IPSET_NAME ] and [ $IPV6_IPSET_NAME ] unchanged."
														log_info "> Checking or updating IPTABLES rules."
							check_update_iptables_rules
					fi
					# Delete temporary sorted files
					rm -f "${sorted_current_ips_tmp}" "{$sorted_reference_file_tmp}"
				elif [ ! -s "${SORTED_CURRENT_IPS}" ]
					then
						if [ -s "${REFERENCE_FILE}" ]
							then
																log_step "Restoring IP lists into memory from local backup..."
																log_info "> Checking or updating IPSET rules."
								update_ipset
							else
																log_error "       - [ABORTING] actual IPSET blacklist [ ${SORTED_CURRENT_IPS} ] is empty AND reference file [ ${REFERENCE_FILE} ] is empty."
								log_error "         Please execute with -u option to update."
								return 1 # Return with error
						fi
				fi
		else
						log_warn "- Reference file [ ${REFERENCE_FILE} ] does not exist, Attempt to execute the -u (update) option automatically..."
			if [ "$attempt_update" -eq 1 ]
				then
					log_error "         - The update execution has already been attempted. An error occurs when attempting to update the RBLs !"
					return 1 # Return with error
				else
					update_rbl_list
					attempt_update=1
					implement_ips_from_file
			fi
	fi
}
#
# Resolve internal LAN IP to hostname via /var/ipfire/main/hosts, /var/ipfire/dhcp/fixleases, DHCP leases, or getent
resolve_lan_host() {
	local ip="$1"
	local h=""
	if [ -f /var/ipfire/main/hosts ]; then
		h=$(awk -F',' -v ip="$ip" '$1=="on" && $2==ip && $3!="" {print $3; exit}' /var/ipfire/main/hosts 2>/dev/null)
	fi
	if [ -z "$h" ] && [ -f /var/ipfire/dhcp/fixleases ]; then
		h=$(awk -F',' -v ip="$ip" '$2==ip && $7!="" {print $7; exit}' /var/ipfire/dhcp/fixleases 2>/dev/null)
	fi
	if [ -z "$h" ] && [ -f /var/state/dhcp/dhcpd.leases ]; then
		h=$(awk -v ip="$ip" '$1=="lease" && $2==ip {in_lease=1} in_lease && $1=="client-hostname" {gsub(/[";]/,"",$2); name=$2} in_lease && $1=="}" {in_lease=0} END {print name}' /var/state/dhcp/dhcpd.leases 2>/dev/null)
	fi
	if [ -z "$h" ]; then
		h=$(getent hosts "$ip" 2>/dev/null | awk '{print $2; exit}')
	fi
	echo "${h:-Inconnu}"
}
#
# Quick reverse DNS lookup for external IP (1s timeout)
resolve_ext_host() {
	local ip="$1"
	local ptr=""
	ptr=$(timeout 1 host -W 1 "$ip" 2>/dev/null | awk '/domain name pointer/ {sub(/\.$/, "", $NF); print $NF; exit}')
	echo "${ptr:--}"
}
#
# Outbound LAN -> RBL Anti-Storm Digest Alert (-a)
run_outbound_alert_check() {
	log_step "Running Outbound LAN -> RBL Alert Check (-a)..."
	local syslog_path="${SYSLOG_FILE:-/var/log/messages}"
	local state_file="${OUTBOUND_ALERT_STATE_FILE:-${REPORTS_DIR}/outbound_alert_cooldown.state}"
	local lastrun_file="${OUTBOUND_ALERT_LASTRUN_FILE:-${REPORTS_DIR}/outbound_alert_lastrun.state}"
	local cooldown="${OUTBOUND_ALERT_COOLDOWN:-43200}"
	local min_interval="${OUTBOUND_ALERT_MIN_INTERVAL:-900}"
	local now_ts=$(date +%s)

	mkdir -p "${REPORTS_DIR}" "${TEMP_RBL_DIR}"
	touch "$state_file"

	# Check global minimum interval between two alert digest emails
	if [ -f "$lastrun_file" ]; then
		local last_sent=$(cat "$lastrun_file" 2>/dev/null || echo 0)
		if (( now_ts - last_sent < min_interval )); then
			log_info "Global alert interval (${min_interval}s) not yet elapsed. Exiting."
			return 0
		fi
	fi

	# Prune expired entries (> cooldown) from state_file
	awk -v now="$now_ts" -v cd="$cooldown" '$1 + cd > now {print $0}' "$state_file" > "${state_file}.tmp" && mv "${state_file}.tmp" "$state_file"

	# Build regex pattern based on enabled options
	local pattern=""
	if [ "${OUTBOUND_ALERT_CUSTOM_RBL:-1}" -eq 1 ] && [ "${OUTBOUND_ALERT_NATIVE_IPBLOCKLIST:-1}" -eq 1 ]; then
		pattern="(${IPTABLES_OUT_AUDIT_LOG_PREFIX:-CUSTRBL_OUT_ALERT}|BLKLST_[A-Za-z0-9_]+).*OUT=ppp0"
	elif [ "${OUTBOUND_ALERT_CUSTOM_RBL:-1}" -eq 1 ]; then
		pattern="${IPTABLES_OUT_AUDIT_LOG_PREFIX:-CUSTRBL_OUT_ALERT}.*OUT=ppp0"
	elif [ "${OUTBOUND_ALERT_NATIVE_IPBLOCKLIST:-1}" -eq 1 ]; then
		pattern="BLKLST_[A-Za-z0-9_]+.*OUT=ppp0"
	else
		log_info "Both OUTBOUND_ALERT_CUSTOM_RBL and OUTBOUND_ALERT_NATIVE_IPBLOCKLIST are 0. Nothing to check."
		return 0
	fi

	local raw_hits="${TEMP_RBL_DIR}/outbound_hits_agg.txt"
	local offset_file="${REPORTS_DIR}/outbound_alert_offset.state"
	local cur_inode=$(stat -c '%i' "$syslog_path" 2>/dev/null || echo 0)
	local cur_lines=$(wc -l < "$syslog_path" 2>/dev/null || echo 0)
	local start_line=1
	if [ -f "$offset_file" ]; then
		local prev_inode prev_lines
		read -r prev_inode prev_lines < "$offset_file" 2>/dev/null || true
		if [ "$cur_inode" = "$prev_inode" ] && [ "${cur_lines:-0}" -ge "${prev_lines:-0}" ]; then
			start_line=$((prev_lines + 1))
		fi
	fi
	echo "${cur_inode} ${cur_lines}" > "$offset_file"

	if [ "$start_line" -gt "$cur_lines" ]; then
		log_info "No new lines in $syslog_path since last check."
		return 0
	fi

	tail -n +"$start_line" "$syslog_path" 2>/dev/null | grep -E "$pattern" 2>/dev/null | awk '
	{
		rbl="CustomRBL"; src=""; dst=""; proto=""; dpt="-"; iface="-";
		for(i=1;i<=NF;i++) {
			if ($i ~ /^BLKLST_/) { rbl=$i; sub(/:$/, "", rbl) }
			else if ($i ~ /^CUSTRBL_OUT_ALERT/) { rbl="CustomRBLIntegrator_V4" }
			else if ($i ~ /^IN=/) { iface=substr($i,4) }
			else if ($i ~ /^SRC=/) { src=substr($i,5) }
			else if ($i ~ /^DST=/) { dst=substr($i,5) }
			else if ($i ~ /^PROTO=/) { proto=substr($i,7) }
			else if ($i ~ /^DPT=/) { dpt=substr($i,5) }
		}
		if (src != "" && dst != "") {
			key = rbl "|" iface "|" src "|" dst "|" proto "|" dpt
			cnt[key]++
			last_time[key] = $1 " " $2 " " $3
		}
	}
	END {
		for (k in cnt) {
			print cnt[k] "|" k "|" last_time[k]
		}
	}' | sort -t'|' -k1,1nr > "$raw_hits"

	if [ ! -s "$raw_hits" ]; then
		log_info "No outbound LAN -> RBL hits found in $syslog_path."
		return 0
	fi

	# Filter out pairs already in cooldown state_file
	local new_alerts_rows=""
	local new_alerts_count=0
	while IFS='|' read -r count rbl iface src dst proto dpt ltime; do
		[ -z "$src" ] && continue
		local pair_key="${rbl}_${src}_${dst}"
		if grep -q " ${pair_key}$" "$state_file" 2>/dev/null; then
			continue
		fi
		# Record in state file with current timestamp
		echo "${now_ts} ${pair_key}" >> "$state_file"
		((new_alerts_count++))

		local lan_name=$(resolve_lan_host "$src")
		local ext_ptr=$(resolve_ext_host "$dst")
		local action_badge="<span style='background:#fef3c7;color:#92400e;padding:3px 8px;border-radius:12px;font-size:11px;font-weight:bold;'>Audit (Autorisé)</span>"
		if [[ "$rbl" == BLKLST_* ]]; then
			action_badge="<span style='background:#fee2e2;color:#991b1b;padding:3px 8px;border-radius:12px;font-size:11px;font-weight:bold;'>Bloqué (DROP)</span>"
		fi
		new_alerts_rows+="<tr>
			<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>Poste LAN : </span><strong>${src}</strong><br><span style='color:#64748b;font-size:11px;'>${lan_name} (${iface:-local})</span></td>
			<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;font-family:monospace;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>IP Cible : </span><strong>${dst}</strong><br><span style='color:#64748b;font-size:11px;font-family:sans-serif;'>${ext_ptr}</span></td>
			<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:center;font-size:12px;font-family:monospace;'><span class='m-lbl' style='display:none;'>Port : </span>${proto}/${dpt}</td>
			<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;font-weight:600;color:#1e293b;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>Liste RBL : </span>${rbl}</td>
			<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:center;'><span class='m-lbl' style='display:none;'>Action : </span>${action_badge}</td>
			<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-weight:bold;font-family:monospace;'><span class='m-lbl' style='display:none;'>Hits : </span>${count}</td>
		</tr>"
	done < "$raw_hits"

	if [ "$new_alerts_count" -eq 0 ]; then
		log_info "All detected outbound LAN -> RBL hits are already within their $((cooldown / 3600))h cooldown window. No email sent."
		return 0
	fi

	echo "$now_ts" > "$lastrun_file"

	if [ -z "$ADMIN_MAIL" ]; then
		log_info "ADMIN_MAIL is empty. Skipping outbound alert email."
		return 0
	fi

	local host_name=$(hostname)
	local run_date=$(date '+%d/%m/%Y à %H:%M:%S')
	local subject="⚠️ [ALERTE RBL SORTANT] $(hostname -s) — ${new_alerts_count} flux LAN vers IP(s) blacklistée(s)"

	{
		echo "From: ${FROM_MAIL:-$ADMIN_MAIL}"
		echo "To: $ADMIN_MAIL"
		echo "Subject: $subject"
		echo "MIME-Version: 1.0"
		echo "Content-Type: text/html; charset=UTF-8"
		echo ""
		cat << EOF
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>$subject</title>
<style>
  body { -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }
  .rbl-table { width: 100%; border-collapse: collapse; table-layout: fixed; }
  .rbl-table td, .rbl-table th { word-break: break-word; overflow-wrap: anywhere; }
  @media only screen and (max-width: 640px) {
    body { padding: 8px !important; }
    .mail-wrap { border-radius: 8px !important; }
    .mail-head, .mail-body, .mail-foot { padding: 14px 12px !important; }
    .mail-title { font-size: 17px !important; line-height: 1.3 !important; }
    .rbl-table { border: 0 !important; display: block !important; width: 100% !important; }
    .rbl-table thead { display: none !important; }
    .rbl-table tbody { display: block !important; width: 100% !important; }
    .rbl-table tr { display: block !important; background: #f8fafc !important; border: 1px solid #cbd5e1 !important; border-radius: 8px !important; padding: 10px 12px !important; margin-bottom: 10px !important; }
    .rbl-table td { display: block !important; width: auto !important; padding: 4px 0 !important; border: 0 !important; text-align: left !important; font-size: 13px !important; }
    .m-lbl { display: inline-block !important; color: #64748b !important; font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif !important; font-size: 11px !important; font-weight: 700 !important; text-transform: uppercase !important; margin-right: 4px !important; }
  }
</style>
</head>
<body style="margin:0;padding:20px;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#334155;">
<div class="mail-wrap" style="max-width:760px;margin:0 auto;background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 4px 6px rgba(0,0,0,0.08);border:1px solid #e2e8f0;">
  <div class="mail-head" style="background:#d97706;padding:22px 24px;color:#ffffff;">
    <div style="display:inline-block;background:rgba(255,255,255,0.22);padding:4px 10px;border-radius:20px;font-size:11px;font-weight:bold;margin-bottom:6px;">
      🚨 DÉTECTION TRAFIC LAN SORTANT VERS RBL (COOLDOWN $((cooldown / 3600))H ANTI-TEMPÊTE)
    </div>
    <h1 class="mail-title" style="margin:0;font-size:20px;font-weight:700;">Alerte de Supervision RBL Sortante — ${host_name}</h1>
    <p style="margin:6px 0 0 0;font-size:13px;opacity:0.92;">Détection du ${run_date} &bull; ${new_alerts_count} nouveau(x) couple(s) Poste LAN &rarr; IP RBL</p>
  </div>
  <div class="mail-body" style="padding:18px 24px;">
    <div style="background:#fffbeb;border-left:4px solid #f59e0b;padding:12px 14px;border-radius:4px;font-size:12px;color:#92400e;margin-bottom:16px;word-break:break-word;overflow-wrap:anywhere;">
      <strong>💡 Guide d'analyse rapide :</strong><br>
      &bull; <strong>1 seul poste interne</strong> vers un port inhabituel ou une liste C2 (<code>FEODO</code>, <code>EMERGING</code>, <code>AbuseIPDB</code>) : suspicion de <strong>machine infectée / adware</strong> &rarr; contrôler le poste.<br>
      &bull; <strong>Plusieurs postes internes</strong> vers la même IP sur <code>TCP/443</code> : probable <strong>faux positif Cloud/CDN</strong> &rarr; ajouter l'IP dans <code>/opt/CustomRBLIntegrator/whitelist.txt</code> puis lancer <code>/opt/CustomRBLIntegrator/CustomRBLIntegrator.sh -i</code>.
    </div>
    <table class="rbl-table" style="width:100%;border-collapse:collapse;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
      <thead>
        <tr style="background:#f8fafc;color:#475569;text-align:left;font-size:12px;">
          <th style="padding:10px;border-bottom:2px solid #cbd5e1;width:23%;">Poste Interne (LAN)</th>
          <th style="padding:10px;border-bottom:2px solid #cbd5e1;width:25%;">IP Externe Cible (PTR)</th>
          <th style="padding:10px;border-bottom:2px solid #cbd5e1;text-align:center;width:11%;">Port</th>
          <th style="padding:10px;border-bottom:2px solid #cbd5e1;width:20%;">Liste RBL</th>
          <th style="padding:10px;border-bottom:2px solid #cbd5e1;text-align:center;width:14%;">Action</th>
          <th style="padding:10px;border-bottom:2px solid #cbd5e1;text-align:right;width:7%;">Hits</th>
        </tr>
      </thead>
      <tbody>
        ${new_alerts_rows}
      </tbody>
    </table>
  </div>
  <div class="mail-foot" style="background:#f8fafc;padding:12px 24px;border-top:1px solid #e2e8f0;font-size:11px;color:#94a3b8;text-align:center;">
    CustomRBLIntegrator v0.4 &bull; Anti-Storm Cooldown actif ($((cooldown / 3600))h par couple IP) &bull; ${host_name}
  </div>
</div>
</body>
</html>
EOF
	} > "${TMPMAILFILE}"

	sendmail -f "${FROM_MAIL:-$ADMIN_MAIL}" -t < "${TMPMAILFILE}"
	rm -f "${TMPMAILFILE}"
	log_result "Outbound Alert Digest email sent for $new_alerts_count new LAN -> RBL event(s)."
}
#
# Daily 24h HTML Security & RBL Investigation Report (-d)
run_daily_investigation_report() {
	log_step "Generating 24h Daily HTML Security & RBL Investigation Report (-d)..."
	local syslog_path="${SYSLOG_FILE:-/var/log/messages}"
	local host_name=$(hostname)
	local run_date=$(date '+%d/%m/%Y à %H:%M')
	local file_date=$(date '+%Y-%m-%d')
	local html_report_file="${REPORTS_DIR}/daily_report_${file_date}.html"

	mkdir -p "${REPORTS_DIR}" "${TEMP_RBL_DIR}"

	local entries_v4=$(ipset list "$IPV4_IPSET_NAME" 2>/dev/null | awk '/^Number of entries:/ {print $4}')
	entries_v4=${entries_v4:-0}
	local native_entries=$(ipset list 2>/dev/null | awk -v custom="$IPV4_IPSET_NAME" '/^Name:/ {n=$2} /^Number of entries:/ && n!=custom {sum+=$4} END {print sum+0}')

	# 1. Outbound LAN -> RBL analysis
	local out_agg="${TEMP_RBL_DIR}/daily_out.txt"
	grep -E "(${IPTABLES_OUT_AUDIT_LOG_PREFIX:-CUSTRBL_OUT_ALERT}|BLKLST_[A-Za-z0-9_]+).*OUT=ppp0" "$syslog_path" 2>/dev/null | awk '
	{
		rbl="CustomRBL"; src=""; dst=""; proto=""; dpt="-"; iface="-";
		for(i=1;i<=NF;i++) {
			if ($i ~ /^BLKLST_/) { rbl=$i; sub(/:$/, "", rbl) }
			else if ($i ~ /^CUSTRBL_OUT_ALERT/) { rbl="CustomRBLIntegrator_V4" }
			else if ($i ~ /^IN=/) { iface=substr($i,4) }
			else if ($i ~ /^SRC=/) { src=substr($i,5) }
			else if ($i ~ /^DST=/) { dst=substr($i,5) }
			else if ($i ~ /^PROTO=/) { proto=substr($i,7) }
			else if ($i ~ /^DPT=/) { dpt=substr($i,5) }
		}
		if (src != "" && dst != "") {
			key = rbl "|" iface "|" src "|" dst "|" proto "|" dpt
			cnt[key]++
			dst_hosts[dst, src] = 1
		}
	}
	END {
		for (d_s in dst_hosts) {
			split(d_s, arr, SUBSEP)
			dst_unique_srcs[arr[1]]++
		}
		for (k in cnt) {
			split(k, f, "|")
			dst_ip = f[4]
			print cnt[k] "|" k "|" dst_unique_srcs[dst_ip]
		}
	}' | sort -t'|' -k1,1nr > "$out_agg"

	local total_out_hits=$(awk -F'|' '{s+=$1} END {print s+0}' "$out_agg")
	local unique_lan_srcs=$(awk -F'|' '{print $4}' "$out_agg" | sort -u | wc -l)

	local out_rows=""
	if [ -s "$out_agg" ]; then
		while IFS='|' read -r cnt rbl iface src dst proto dpt uniq_srcs; do
			[ -z "$src" ] && continue
			local lan_name=$(resolve_lan_host "$src")
			local ext_ptr=$(resolve_ext_host "$dst")
			local verdict="<span style='background:#fee2e2;color:#991b1b;padding:3px 7px;border-radius:10px;font-size:11px;font-weight:bold;'>🚨 Poste isolé (1 PC)</span>"
			if [ "${uniq_srcs:-1}" -ge 3 ] && [[ "$dpt" =~ ^(80|443)$ ]]; then
				verdict="<span style='background:#e0f2fe;color:#0369a1;padding:3px 7px;border-radius:10px;font-size:11px;font-weight:bold;'>🔍 Faux positif probable (${uniq_srcs} PCs)</span>"
			elif [ "${uniq_srcs:-1}" -ge 2 ]; then
				verdict="<span style='background:#fef3c7;color:#92400e;padding:3px 7px;border-radius:10px;font-size:11px;font-weight:bold;'>⚠️ ${uniq_srcs} PCs concernés</span>"
			fi
			out_rows+="<tr>
				<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>Poste LAN : </span><strong>${src}</strong><br><span style='color:#64748b;font-size:11px;'>${lan_name} (${iface:-local})</span></td>
				<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;font-family:monospace;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>IP Cible : </span><strong>${dst}</strong><br><span style='color:#64748b;font-size:11px;font-family:sans-serif;'>${ext_ptr}</span></td>
				<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:center;font-size:12px;font-family:monospace;'><span class='m-lbl' style='display:none;'>Port : </span>${proto}/${dpt}</td>
				<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;font-weight:600;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>Liste RBL : </span>${rbl}</td>
				<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:center;'><span class='m-lbl' style='display:none;'>Diagnostic : </span>${verdict}</td>
				<td style='padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-weight:bold;font-family:monospace;'><span class='m-lbl' style='display:none;'>Hits : </span>${cnt}</td>
			</tr>"
		done < <(head -n 25 "$out_agg")
	else
		out_rows="<tr><td colspan='6' class='rbl-empty' style='padding:14px;text-align:center;color:#059669;font-weight:600;'>✅ Aucune tentative de connexion sortante du LAN vers une IP RBL détectée dans les journaux.</td></tr>"
	fi

	# 2. Inbound Attacks Blocked Breakdown by RBL + Top 15 Attackers
	local in_rbl_agg="${TEMP_RBL_DIR}/daily_in_rbl.txt"
	local in_ips_agg="${TEMP_RBL_DIR}/daily_in_ips.txt"
	grep -E "(${IPTABLES_LOG_PREFIX:-CUSTRBLINTEGR_BLOCK}|BLKLST_[A-Za-z0-9_]+).*IN=ppp0" "$syslog_path" 2>/dev/null | awk '
	{
		rbl="CustomRBLIntegrator_V4"; src=""; proto=""; dpt="-";
		for(i=1;i<=NF;i++) {
			if ($i ~ /^BLKLST_/) { rbl=$i; sub(/:$/, "", rbl) }
			else if ($i ~ /^CUSTRBLINTEGR_BLOCK/) { rbl="CustomRBLIntegrator_V4" }
			else if ($i ~ /^SRC=/) { src=substr($i,5) }
			else if ($i ~ /^PROTO=/) { proto=substr($i,7) }
			else if ($i ~ /^DPT=/) { dpt=substr($i,5) }
		}
		if (src != "") {
			rbl_cnt[rbl]++
			rbl_uniq[rbl, src] = 1
			ip_cnt[src "|" rbl "|" proto "/" dpt]++
		}
	}
	END {
		for (r_s in rbl_uniq) {
			split(r_s, a, SUBSEP)
			rbl_u_cnt[a[1]]++
		}
		for (r in rbl_cnt) {
			print "RBL|" rbl_cnt[r] "|" r "|" rbl_u_cnt[r]
		}
		for (ik in ip_cnt) {
			print "IP|" ip_cnt[ik] "|" ik
		}
	}' > "${TEMP_RBL_DIR}/daily_in_all.txt"

	grep "^RBL|" "${TEMP_RBL_DIR}/daily_in_all.txt" | cut -d'|' -f2- | sort -t'|' -k1,1nr > "$in_rbl_agg"
	grep "^IP|" "${TEMP_RBL_DIR}/daily_in_all.txt" | cut -d'|' -f2- | sort -t'|' -k1,1nr | head -n 15 > "$in_ips_agg"

	local total_in_blocks=$(awk -F'|' '{s+=$1} END {print s+0}' "$in_rbl_agg")

	local in_rbl_rows=""
	if [ -s "$in_rbl_agg" ]; then
		while IFS='|' read -r cnt rbl uips; do
			in_rbl_rows+="<tr>
				<td style='padding:8px 12px;border-bottom:1px solid #e2e8f0;font-weight:600;color:#1e293b;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>Liste RBL : </span>${rbl}</td>
				<td style='padding:8px 12px;border-bottom:1px solid #e2e8f0;text-align:right;font-family:monospace;'><span class='m-lbl' style='display:none;'>IPs uniques : </span>${uips}</td>
				<td style='padding:8px 12px;border-bottom:1px solid #e2e8f0;text-align:right;font-weight:bold;font-family:monospace;color:#dc2626;'><span class='m-lbl' style='display:none;'>Paquets bloqués : </span>${cnt}</td>
			</tr>"
		done < "$in_rbl_agg"
	else
		in_rbl_rows="<tr><td colspan='3' class='rbl-empty' style='padding:12px;text-align:center;color:#64748b;'>Aucun blocage entrant journalisé.</td></tr>"
	fi

	local in_ip_rows=""
	if [ -s "$in_ips_agg" ]; then
		while IFS='|' read -r cnt src rbl port; do
			local ptr=$(resolve_ext_host "$src")
			in_ip_rows+="<tr>
				<td style='padding:7px 10px;border-bottom:1px solid #e2e8f0;font-family:monospace;font-size:12px;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>IP Attaquante : </span><strong>${src}</strong> <span style='color:#64748b;font-family:sans-serif;font-size:11px;'>(${ptr})</span></td>
				<td style='padding:7px 10px;border-bottom:1px solid #e2e8f0;text-align:center;font-family:monospace;font-size:12px;'><span class='m-lbl' style='display:none;'>Port : </span>${port}</td>
				<td style='padding:7px 10px;border-bottom:1px solid #e2e8f0;font-size:12px;word-break:break-word;overflow-wrap:anywhere;'><span class='m-lbl' style='display:none;'>Liste RBL : </span>${rbl}</td>
				<td style='padding:7px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-weight:bold;font-family:monospace;'><span class='m-lbl' style='display:none;'>Tentatives : </span>${cnt}</td>
			</tr>"
		done < "$in_ips_agg"
	fi

	local subject="📊 [RAPPORT RBL JOURNALIER] $(hostname -s) — ${total_in_blocks} attaques bloquées | ${total_out_hits} alertes LAN (${file_date})"

	cat << EOF > "$html_report_file"
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>$subject</title>
<style>
  body { -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }
  .rbl-table { width: 100%; border-collapse: collapse; table-layout: fixed; }
  .rbl-table td, .rbl-table th { word-break: break-word; overflow-wrap: anywhere; }
  @media only screen and (max-width: 640px) {
    body { padding: 8px !important; }
    .mail-wrap { border-radius: 8px !important; }
    .mail-head, .mail-sec, .mail-foot { padding: 14px 12px !important; }
    .mail-title { font-size: 18px !important; line-height: 1.3 !important; }
    .kpi-table, .kpi-table tbody, .kpi-table tr { display: block !important; width: 100% !important; }
    .kpi-cell { display: inline-block !important; width: 49% !important; box-sizing: border-box !important; vertical-align: top !important; }
    .rbl-table { border: 0 !important; display: block !important; width: 100% !important; }
    .rbl-table thead { display: none !important; }
    .rbl-table tbody { display: block !important; width: 100% !important; }
    .rbl-table tr { display: block !important; background: #f8fafc !important; border: 1px solid #cbd5e1 !important; border-radius: 8px !important; padding: 10px 12px !important; margin-bottom: 10px !important; }
    .rbl-table td { display: block !important; width: auto !important; padding: 4px 0 !important; border: 0 !important; text-align: left !important; font-size: 13px !important; }
    .rbl-table td.rbl-empty { text-align: center !important; }
    .m-lbl { display: inline-block !important; color: #64748b !important; font-family: -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif !important; font-size: 11px !important; font-weight: 700 !important; text-transform: uppercase !important; margin-right: 4px !important; }
  }
</style>
</head>
<body style="margin:0;padding:20px;background-color:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#334155;">
<div class="mail-wrap" style="max-width:780px;margin:0 auto;background:#ffffff;border-radius:12px;overflow:hidden;box-shadow:0 4px 6px rgba(0,0,0,0.08);border:1px solid #e2e8f0;">
  <div class="mail-head" style="background:#1e293b;padding:24px;color:#ffffff;">
    <div style="display:inline-block;background:#3b82f6;padding:4px 10px;border-radius:20px;font-size:11px;font-weight:bold;margin-bottom:8px;">
      🛡️ RAPPORT D'INVESTIGATION QUOTIDIEN RBL &amp; IPBLOCKLIST
    </div>
    <h1 class="mail-title" style="margin:0;font-size:22px;font-weight:700;">Bilan de Sécurité RBL — ${host_name}</h1>
    <p style="margin:6px 0 0 0;font-size:13px;opacity:0.85;">Généré le ${run_date} &bull; Analyse combinée CustomRBLIntegrator v0.4 + RBL Natives IPFire</p>
  </div>

  <!-- KPI Cards -->
  <div class="mail-sec" style="padding:20px 24px 10px 24px;">
    <table class="kpi-table" style="width:100%;border-collapse:collapse;">
      <tr>
        <td class="kpi-cell" style="width:25%;padding:5px;">
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px;text-align:center;">
            <div style="font-size:10px;text-transform:uppercase;color:#64748b;font-weight:bold;">IPs Custom RBL</div>
            <div style="font-size:20px;font-weight:800;color:#0f172a;margin-top:4px;">${entries_v4}</div>
          </div>
        </td>
        <td class="kpi-cell" style="width:25%;padding:5px;">
          <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:12px;text-align:center;">
            <div style="font-size:10px;text-transform:uppercase;color:#64748b;font-weight:bold;">IPs RBL Natives</div>
            <div style="font-size:20px;font-weight:800;color:#0f172a;margin-top:4px;">${native_entries}</div>
          </div>
        </td>
        <td class="kpi-cell" style="width:25%;padding:5px;">
          <div style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:12px;text-align:center;">
            <div style="font-size:10px;text-transform:uppercase;color:#991b1b;font-weight:bold;">Attaques Entrantes</div>
            <div style="font-size:20px;font-weight:800;color:#dc2626;margin-top:4px;">${total_in_blocks}</div>
          </div>
        </td>
        <td class="kpi-cell" style="width:25%;padding:5px;">
          <div style="background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:12px;text-align:center;">
            <div style="font-size:10px;text-transform:uppercase;color:#92400e;font-weight:bold;">Hits Sortants LAN</div>
            <div style="font-size:20px;font-weight:800;color:#d97706;margin-top:4px;">${total_out_hits} <span style="font-size:11px;font-weight:normal;">(${unique_lan_srcs} PC)</span></div>
          </div>
        </td>
      </tr>
    </table>
  </div>

  <!-- Section 1: Outbound LAN -> RBL -->
  <div class="mail-sec" style="padding:12px 24px;">
    <h3 style="margin:0 0 10px 0;font-size:15px;color:#0f172a;">🔎 1. Connexions SORTANTES du LAN vers des IPs Blacklistées (Diagnostic Machines &amp; Faux Positifs)</h3>
    <table class="rbl-table" style="width:100%;border-collapse:collapse;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;">
      <thead>
        <tr style="background:#f1f5f9;color:#475569;text-align:left;font-size:12px;">
          <th style="padding:9px 10px;border-bottom:2px solid #cbd5e1;width:22%;">Poste Interne (LAN)</th>
          <th style="padding:9px 10px;border-bottom:2px solid #cbd5e1;width:24%;">IP Externe (PTR)</th>
          <th style="padding:9px 10px;border-bottom:2px solid #cbd5e1;text-align:center;width:11%;">Port</th>
          <th style="padding:9px 10px;border-bottom:2px solid #cbd5e1;width:19%;">Liste RBL</th>
          <th style="padding:9px 10px;border-bottom:2px solid #cbd5e1;text-align:center;width:17%;">Diagnostic Automatique</th>
          <th style="padding:9px 10px;border-bottom:2px solid #cbd5e1;text-align:right;width:7%;">Hits</th>
        </tr>
      </thead>
      <tbody>
        ${out_rows}
      </tbody>
    </table>
  </div>

  <!-- Section 2: Inbound Breakdown by RBL -->
  <div class="mail-sec" style="padding:12px 24px;">
    <h3 style="margin:0 0 10px 0;font-size:15px;color:#0f172a;">🛡️ 2. Répartition des Attaques ENTRANTES Bloquées par Liste RBL (WAN ppp0)</h3>
    <table class="rbl-table" style="width:100%;border-collapse:collapse;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;font-size:13px;">
      <thead>
        <tr style="background:#f1f5f9;color:#475569;text-align:left;">
          <th style="padding:9px 12px;border-bottom:2px solid #cbd5e1;width:52%;">Liste de Blocage (RBL)</th>
          <th style="padding:9px 12px;border-bottom:2px solid #cbd5e1;text-align:right;width:24%;">Attaquants Uniques (IPs)</th>
          <th style="padding:9px 12px;border-bottom:2px solid #cbd5e1;text-align:right;width:24%;">Paquets Bloqués</th>
        </tr>
      </thead>
      <tbody>
        ${in_rbl_rows}
      </tbody>
    </table>
  </div>

  <!-- Section 3: Top 15 Inbound Attackers -->
  <div class="mail-sec" style="padding:12px 24px 22px 24px;">
    <h3 style="margin:0 0 10px 0;font-size:15px;color:#0f172a;">🌐 3. Top 15 des IPs Attaquantes ENTRANTES &amp; Ports Ciblés</h3>
    <table class="rbl-table" style="width:100%;border-collapse:collapse;border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;font-size:12px;">
      <thead>
        <tr style="background:#f1f5f9;color:#475569;text-align:left;">
          <th style="padding:8px 10px;border-bottom:2px solid #cbd5e1;width:44%;">IP Attaquante (Reverse DNS)</th>
          <th style="padding:8px 10px;border-bottom:2px solid #cbd5e1;text-align:center;width:16%;">Port Ciblé</th>
          <th style="padding:8px 10px;border-bottom:2px solid #cbd5e1;width:26%;">Intercepté par</th>
          <th style="padding:8px 10px;border-bottom:2px solid #cbd5e1;text-align:right;width:14%;">Tentatives</th>
        </tr>
      </thead>
      <tbody>
        ${in_ip_rows}
      </tbody>
    </table>
  </div>

  <div class="mail-foot" style="background:#f8fafc;padding:14px 24px;border-top:1px solid #e2e8f0;font-size:11px;color:#64748b;text-align:center;word-break:break-word;overflow-wrap:anywhere;">
    Rapport sauvegardé dans <code>${html_report_file}</code> &bull; CustomRBLIntegrator v0.4 (${host_name})
  </div>
</div>
</body>
</html>
EOF

	log_result "Daily HTML report saved to [ $html_report_file ]."

	# Rotate old daily HTML reports (keep REPORTS_RETENTION_DAYS, default 30 days)
	local retention_days="${REPORTS_RETENTION_DAYS:-30}"
	if [[ "$retention_days" =~ ^[0-9]+$ ]] && [ "$retention_days" -gt 0 ]; then
		local deleted_reports=$(find "${REPORTS_DIR}" -maxdepth 1 -type f -name "daily_report_*.html" -mtime +"$retention_days" -print -delete 2>/dev/null | wc -l)
		if [ "$deleted_reports" -gt 0 ]; then
			log_info "Rotated [ $deleted_reports ] daily HTML report(s) older than ${retention_days} days."
		fi
	fi

	if [ -n "$ADMIN_MAIL" ]; then
		{
			echo "From: ${FROM_MAIL:-$ADMIN_MAIL}"
			echo "To: $ADMIN_MAIL"
			echo "Subject: $subject"
			echo "MIME-Version: 1.0"
			echo "Content-Type: text/html; charset=UTF-8"
			echo ""
			cat "$html_report_file"
		} > "${TMPMAILFILE}"
		sendmail -f "${FROM_MAIL:-$ADMIN_MAIL}" -t < "${TMPMAILFILE}"
		rm -f "${TMPMAILFILE}"
		log_result "Daily HTML investigation report emailed to [ $ADMIN_MAIL ]."
	fi
}
#
# -----------------
# -----------------
#
##############
# Start script
##############
#
# Check if the PID file already exists
if [ -e "${PIDFILE}" ]
	then
		# Get the age of the PID file in seconds
		file_age=$(($(date +%s) - $(stat -c %Y "${PIDFILE}")))
		#
		# Check if PID file is older than MAX_AGE
		if [ "$file_age" -gt "$MAX_AGE" ]
			then
								echo "[WARNING] The PID file is older than $((MAX_AGE / 3600)) hours. Delete it and continue."
								cleanup
			else
								echo "[INFO] Another instance of this script is already running. We can't go on"
				echo "Try again later"
								exit 1
		fi
fi
#
# Create PID file
echo $$ > "${PIDFILE}"
#
# Ensure the PID file is deleted when the script exits or is interrupted
trap cleanup EXIT
trap 'cleanup; echo; exit 1' SIGHUP SIGINT SIGTERM
#
# Creating temporary and reports directories early so all modes (-b, -a, -d) can use them safely
rm -rf "${TEMP_RBL_DIR}"
mkdir -m 700 -p "${TEMP_RBL_DIR}"
mkdir -p "${REPORTS_DIR}"
#
# Fast-path for Alert Check mode (-a) and Daily HTML Report mode (-d) (do not overwrite main update log)
if $alert_check_mode; then
	run_outbound_alert_check
	rm -rf "${TEMP_RBL_DIR}"
	exit 0
fi
if $daily_report_mode; then
	run_daily_investigation_report
	rm -rf "${TEMP_RBL_DIR}"
	exit 0
fi
#
# Clean log file
> "${LOG_FILE}"
#
# Get the user and UID
CURRENT_USER=$(whoami)
CURRENT_UID=$UID
#
echo "" >> "${LOG_FILE}"
log_info "+++++ Script start at: `date` by user: $CURRENT_USER (UID: $CURRENT_UID) +++++"
echo "+++++ Script start at: `date` by user: $CURRENT_USER (UID: $CURRENT_UID) +++++"
#
# Check boot mode
if [ "$boot_mode" = true ]
	then
		threshold=${BOOT_DELAY_THRESHOLD:-300}
		uptime_seconds=$(cat /proc/uptime | awk '{print int($1)}')
		
		# Format uptime
		d=$((uptime_seconds / 86400))
		h=$(( (uptime_seconds % 86400) / 3600 ))
		m=$(( (uptime_seconds % 3600) / 60 ))
		s=$(( uptime_seconds % 60 ))
		
		if [ $d -gt 0 ]; then
			uptime_formatted="${d}d ${h}h ${m}m ${s}s"
		elif [ $h -gt 0 ]; then
			uptime_formatted="${h}h ${m}m ${s}s"
		elif [ $m -gt 0 ]; then
			uptime_formatted="${m}m ${s}s"
		else
			uptime_formatted="${s}s"
		fi
		
		# Calculate boot date
		boot_date=$(date -d "@$(($(date +%s) - uptime_seconds))" "+%Y-%m-%d %H:%M:%S" 2>/dev/null || echo "Unknown")

		if [ "$uptime_seconds" -lt "$threshold" ]
			then
				log_result "Boot mode (-b) enabled. System started on [ ${boot_date} ] (Uptime: ${uptime_formatted}). Exiting to avoid slowing down the boot process."
				rm -rf "${TEMP_RBL_DIR}"
				exit 0
			else
				log_result "Boot mode (-b) enabled. System started on [ ${boot_date} ] (Uptime: ${uptime_formatted}). Continuing execution."
		fi
fi
#
# Initialise the network_type variable
network_type=""
#
# Check for the presence of IPv4 addresses interface
if ip addr show | grep -q "inet "
	then
		log_info "IPv4 is configured for this computer"
		network_type="ipv4"
fi
#
# Check for the presence of IPv6 addresses interface
if ip -6 addr show | grep -q "inet6 "
	then
		log_info "IPv6 is configured for this computer"
		if [ -z "$network_type" ]
			then
				network_type="ipv6"
			else
				network_type="dual"
		fi
fi
#
# Check that no address is configured for interfaces
if [ -z "$network_type" ]
	then
		log_error "[ERROR] Neither IPv4 nor IPv6 is configured for this computer"
		exit 1
fi
#
log_info "Network type determined: $network_type"
#
# Save current ipset to file and sort it if it exists
#
if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv4" ]
	then
		log_step "Analyzing current active IPv4 firewall rules in memory..."
		if ipset list $IPV4_IPSET_NAME > /dev/null 2>&1
			then
				log_info "IPSet [ $IPV4_IPSET_NAME ] exist, create a new pre-sorted list [ ${IPV4_SORTED_CURRENT_IPS} ]"
				ipset save $IPV4_IPSET_NAME | grep -oP '(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?' | sort -u > "${IPV4_SORTED_CURRENT_IPS}"
			else
				log_info "IPSet [ $IPV4_IPSET_NAME ] does not exist, skipping save and create empty file for pre-sorted list [ ${IPV4_SORTED_CURRENT_IPS} ]"
				touch "${IPV4_SORTED_CURRENT_IPS}"
		fi
		cat "${IPV4_SORTED_CURRENT_IPS}" > "${SORTED_CURRENT_IPS}"
fi
#
if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv6" ]
	then
		log_step "Analyzing current active IPv6 firewall rules in memory..."
		if ipset list $IPV6_IPSET_NAME > /dev/null 2>&1
			then
				log_info "IPSet [ $IPV6_IPSET_NAME ] exist, create a new pre-sorted list [ ${IPV6_SORTED_CURRENT_IPS} ]"
				ipset save $IPV6_IPSET_NAME | grep -oP '(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?' | sort -u >> "${IPV6_SORTED_CURRENT_IPS}"
			else
				log_info "IPSet [ $IPV6_IPSET_NAME ] does not exist, skipping save and create empty file for pre-sorted list [ ${IPV6_SORTED_CURRENT_IPS} ]"
				touch "${IPV6_SORTED_CURRENT_IPS}"
		fi
		cat "${IPV6_SORTED_CURRENT_IPS}" >> "${SORTED_CURRENT_IPS}"
fi
#
# Count the current IPs and subnets in the single Ipset list [ $IPSET_NAME ] and/or [ $IPV6_IPSET_NAME ] BEFORE the update process.
log_step "Counting currently active IPs and subnets before update..."
initial_counts=$(count_ips_and_subnets ${SORTED_CURRENT_IPS})
log_result "Currently active firewall rules: $initial_counts"
#
# Execute based on flags
if $check_presence_custom_RBL
	then
		FILL_GLOBAL_INFO_FILE=0
				log_step "Checking if custom firewall rules are present and active in memory..."
				echo "> Option -c chosen ...check presence of custom ipset list..."
		#
		if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv4" ]
			then
				if ! ipset list "$IPV4_IPSET_NAME" &>/dev/null
					then
						echo "   - The custom RBL [ $IPV4_IPSET_NAME ] not found on ipset list...create custom RBL [ $IPV4_IPSET_NAME ]"
						log_step "Missing IPv4 rules detected in memory. Initiating restoration..."
						implement_ips_from_file
					else
						echo "   - The custom RBL [ $IPV4_IPSET_NAME ] found on ipset list...ensuring iptables rules and native whitelist are active."
						log_info "The custom RBL [ $IPV4_IPSET_NAME ] found on ipset list...ensuring iptables rules and native whitelist are active."
						check_update_iptables_rules
				fi
		fi
		#
		if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv6" ]
			then
				if ! ipset list "$IPV6_IPSET_NAME" &>/dev/null
					then
						echo "   - The custom RBL [ $IPV6_IPSET_NAME ] not found on ipset list...create custom RBL [ $IPV6_IPSET_NAME ]"
						log_step "Missing IPv6 rules detected in memory. Initiating restoration..."
						implement_ips_from_file
					else
						echo "   - The custom RBL [ $IPV6_IPSET_NAME ]found on ipset list...nothing to do"
						log_info "The custom RBL [ $IPV6_IPSET_NAME ]found on ipset list...nothing to do"
				fi
		fi
fi
if $update_only
	then
				log_step "Starting RBL lists update from external sources..."
				echo "> > Option -u chosen ...update RBL List..."
		update_rbl_list
fi
#
#
if $implement_ips
	then
				log_step "Applying downloaded IP lists to the firewall..."
				echo "> Option -i chosen ...implement IPs from file..."
		implement_ips_from_file
fi
#
#
log_step "Validating new IP lists and subnets..."
#
# Get the full list of ipset details
ipset_list_output=$(ipset list)
#
# Use awk to process the output and extract details
echo "$ipset_list_output" | awk '
BEGIN {
	print "[IPSTATS] IPSet Details:"
	print "[IPSTATS] ---------------------"
	totalEntries = 0
}

/^Name:/ {
	name = $2
}

/^Number of entries:/ {
	entries = $4
	totalEntries += entries
}

/^Size in memory:/ {
	memory = $4 " " $5
}

/^Members:/ {
	print "[IPSTATS] Name: " name
	print "[IPSTATS] Entries: " entries
	print "[IPSTATS] Size in Memory: " memory
	print "[IPSTATS] ---------------------"
}

END {
	print "[IPSTATS] \n[IPSTATS] Total Entries: " totalEntries
}' >> "${LOG_FILE}"
#
echo "" >> "${LOG_FILE}"
#
# Count the current IPs and subnets in the single Ipset list [ $IPV4_IPSET_NAME ] and/or [ $IPV6_IPSET_NAME ] AFTER the update process.
log_step "Counting newly active IPs and subnets after update..."
#
if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv4" ]
	then
		log_step "Verifying final IPv4 firewall state..."
		if ipset list $IPV4_IPSET_NAME > /dev/null 2>&1
			then
				log_info "IPSet [ $IPV4_IPSET_NAME ] exist, create a new pre-sorted list [ ${CURRENT_IPV4_COUNT_CUSTOM_IPSET} ]"
				ipset save $IPV4_IPSET_NAME | grep -oP '(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?' | sort -u > "${CURRENT_IPV4_COUNT_CUSTOM_IPSET}"
			else
				log_info "IPSet [ $IPV4_IPSET_NAME ] does not exist, skipping save and create empty file for pre-sorted list [ ${CURRENT_IPV4_COUNT_CUSTOM_IPSET} ]"
				touch "${CURRENT_IPV4_COUNT_CUSTOM_IPSET}"
		fi
		cat "${CURRENT_IPV4_COUNT_CUSTOM_IPSET}" > "${CURRENT_COUNT_CUSTOM_IPSET}"
fi
#
if [ "$network_type" == "dual" ] || [ "$network_type" == "ipv6" ]
	then
		log_step "Verifying final IPv6 firewall state..."
		if ipset list $IPV6_IPSET_NAME > /dev/null 2>&1
			then
				log_info "IPSet [ $IPV6_IPSET_NAME ] exist, create a new pre-sorted list [ ${CURRENT_IPV6_COUNT_CUSTOM_IPSET} ]"
				ipset save $IPV6_IPSET_NAME | grep -oP '(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?' | sort -u >> "${CURRENT_IPV6_COUNT_CUSTOM_IPSET}"
			else
				log_info "IPSet [ $IPV6_IPSET_NAME ] does not exist, skipping save and create empty file for pre-sorted list [ ${CURRENT_IPV6_COUNT_CUSTOM_IPSET} ]"
				touch "${CURRENT_IPV6_COUNT_CUSTOM_IPSET}"
		fi
		cat "${CURRENT_IPV6_COUNT_CUSTOM_IPSET}" >> "${CURRENT_COUNT_CUSTOM_IPSET}"
fi
last_counts=$(count_ips_and_subnets ${CURRENT_COUNT_CUSTOM_IPSET})
log_result "Final Firewall Blocklist Status: [ $last_counts ]"
#
# Check and delete temporary files, if any
[ -f "${CURRENT_IPV4_COUNT_CUSTOM_IPSET}" ] && rm "${CURRENT_IPV4_COUNT_CUSTOM_IPSET}"
[ -f "${CURRENT_IPV6_COUNT_CUSTOM_IPSET}" ] && rm "${CURRENT_IPV6_COUNT_CUSTOM_IPSET}"
[ -f "${CURRENT_COUNT_CUSTOM_IPSET}" ] && rm "${CURRENT_COUNT_CUSTOM_IPSET}"
#
if [ "$FILL_GLOBAL_INFO_FILE" -eq 1 ]
	then
		echo "" >> "${GLOBAL_INFO_FILE}"
		echo "Actual custom RBL reference file counts: [ $last_counts ]" >> "${GLOBAL_INFO_FILE}"
fi
#
# Check and send email if changes were detected and ADMIN_MAIL is set
if $email_to_send || $error_occurred
	then
		ELAPSED_TIME=$(( SECONDS - START_TIME ))
		log_step "How to manually verify the firewall state:"
		log_result "To view loaded IPs: ipset list ${IPV4_IPSET_NAME} | head -n 20"
		log_result "To view firewall rules: iptables -L ${IPV4_IPTABLES_PARENT_CUSTOM_IN_CHAIN} -n -v"
		
		# Send e-mail
		log_step "Send e-mail to admin [ $ADMIN_MAIL ]"
		log_step "Script execution completed in ${ELAPSED_TIME} seconds."
		log_info "+++++ script end at: $(date) +++++"
		if $verbose; then
			echo "> Send e-mail to admin [ $ADMIN_MAIL ]"
			echo "> Script execution completed in ${ELAPSED_TIME} seconds."
			echo "+++++ script end at: $(date) +++++"
		fi
		echo "" >> "${LOG_FILE}"
		send_mail
	else
		ELAPSED_TIME=$(( SECONDS - START_TIME ))
		log_step "Script execution completed in ${ELAPSED_TIME} seconds."
		log_info "+++++ script end at: $(date) +++++"
		if $verbose; then
			echo "> Script execution completed in ${ELAPSED_TIME} seconds."
			echo "+++++ script end at: $(date) +++++"
		fi
		echo "" >> "${LOG_FILE}"
fi
#
if [ -d "$TEMP_RBL_DIR" ]
	then
				rm -rf "$TEMP_RBL_DIR"
fi
#
exit 0

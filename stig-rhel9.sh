#!/usr/bin/env bash
# -----------------------------------------------------------------------------
# STIG Deploy & Checklist Generator — RHEL 9 (with optional PRE-HARDENING)
# - Pre-harden (optional, guarded): SELinux enforce, FIPS, auditd, chrony, pwquality,
#   and conservative SSH toggles (no root login/empty password). RHEL 9 relies more
#   on system crypto policies; we avoid hard-coding SSH ciphers/MACs here.
# - Scan + Remediate using OpenSCAP (SSG RHEL9 content)
# - Exports HTML/XML/ARF and tries to produce a DISA .ckl (if converter exists)
#
# EXAMPLES:
#   sudo ./stig-rhel9.sh --pre-harden --action both --host-asset "RHEL9-LAB-01" -v
#   sudo ./stig-rhel9.sh --pre-harden --assume-yes --action remediate -v
#   sudo ./stig-rhel9.sh --action scan --tailoring /root/tailoring.xml
# -----------------------------------------------------------------------------

set -euo pipefail
IFS=$'\n\t'

# --- logging -------------------------------------------------------------------
BOLD=$'\033[1m'; DIM=$'\033[2m'; RED=$'\033[31m'; GREEN=$'\033[32m'
YELLOW=$'\033[33m'; BLUE=$'\033[34m'; RESET=$'\033[0m'
log(){ printf "%s\n" "$*" >&2; }
info(){ log "${BLUE}[INFO]${RESET} $*"; }
warn(){ log "${YELLOW}[WARN]${RESET} $*"; }
ok(){ log "${GREEN}[ OK ]${RESET} $*"; }
err(){ log "${RED}[ERR ]${RESET} $*"; }
die(){ err "$*"; exit 1; }

# --- defaults ------------------------------------------------------------------
ACTION="scan"   # scan | remediate | both
PROFILE="xccdf_org.ssgproject.content_profile_stig"
CONTENT="/usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml"
TAILORING=""
OUTDIR=""
VERBOSE=false
INSTALL_PREREQS=false
HOST_ASSET="$(hostname -s 2>/dev/null || echo host)"

PRE_HARDEN=false
ASSUME_YES=false  # non-interactive "yes" to guarded prompts

START_TS=$(date +%s)

# --- args ----------------------------------------------------------------------
while (( "$#" )); do
  case "${1-}" in
    --action)          ACTION="${2-}"; shift 2 ;;
    --profile)         PROFILE="${2-}"; shift 2 ;;
    --tailoring)       TAILORING="${2-}"; shift 2 ;;
    --out)             OUTDIR="${2-}"; shift 2 ;;
    --host-asset)      HOST_ASSET="${2-}"; shift 2 ;;
    --install-prereqs) INSTALL_PREREQS=true; shift ;;
    --pre-harden)      PRE_HARDEN=true; shift ;;
    --assume-yes|-y)   ASSUME_YES=true; shift ;;
    -v|--verbose)      VERBOSE=true; shift ;;
    -h|--help)
      sed -n '1,120p' "$0" | sed '1,1d'; exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "Run as root (sudo)."

need(){ command -v "$1" >/dev/null 2>&1; }

install_prereqs() {
  info "Installing prerequisites with dnf/yum..."
  if need dnf; then
    dnf -y install openscap-scanner scap-security-guide python3 policycoreutils-python-utils \
      audit audit-libs chrony authselect passwd cracklib-dicts libpwquality openssh-server || \
    yum -y install openscap-scanner scap-security-guide python3 policycoreutils-python-utils \
      audit audit-libs chrony authselect passwd cracklib-dicts libpwquality openssh-server
  else
    yum -y install openscap-scanner scap-security-guide python3 policycoreutils-python-utils \
      audit audit-libs chrony authselect passwd cracklib-dicts libpwquality openssh-server
  fi
  ok "Prerequisites installed."
}

$INSTALL_PREREQS && install_prereqs

need oscap || die "Missing 'oscap' (openscap-scanner). Try --install-prereqs."
[[ -f "$CONTENT" ]] || die "SCAP content not found: $CONTENT"

TS="$(date +%Y%m%d_%H%M%S)"
OUTDIR="${OUTDIR:-"./stig_rhel9_${HOST_ASSET}_${TS}"}"
mkdir -p "$OUTDIR"

$VERBOSE && info "Profile: $PROFILE"
$VERBOSE && info "Content: $CONTENT"
$VERBOSE && [[ -n "$TAILORING" ]] && info "Tailoring: $TAILORING"
$VERBOSE && info "Out dir: $OUTDIR"
$VERBOSE && info "Host asset: $HOST_ASSET"
$VERBOSE && info "Action: $ACTION"
$VERBOSE && $PRE_HARDEN && info "Pre-hardening: ENABLED (assume-yes=$ASSUME_YES)"

ask() {
  local prompt="${1-}"; local default="${2-N}"
  if $ASSUME_YES; then
    echo "Y"; return 0
  fi
  local ans; read -r -p "$prompt [y/N]: " ans || true
  ans=${ans:-$default}
  [[ "$ans" =~ ^[Yy]$ ]] && echo "Y" || echo "N"
}

# --- PRE-HARDENING (guarded) ---------------------------------------------------
pre_harden() {
  info "Starting PRE-HARDENING (guarded). Snapshots/backups recommended."

  # 1) SELinux to enforcing
  if [[ -f /etc/selinux/config ]]; then
    cur=$(getenforce 2>/dev/null || echo "Unknown")
    resp=$(ask "Set SELinux to ENFORCING (current: $cur)?" "N")
    if [[ "$resp" == "Y" ]]; then
      setenforce 1 2>/dev/null || true
      sed -ri 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
      ok "SELinux set to enforcing (runtime & persistent)."
    else
      warn "Skipped SELinux enforcing."
    fi
  fi

  # 2) FIPS mode (requires reboot)
  resp=$(ask "Enable FIPS mode (requires reboot after this run)?" "N")
  if [[ "$resp" == "Y" ]]; then
    if need fips-mode-setup; then
      fips-mode-setup --enable || warn "fips-mode-setup failed."
      ok "FIPS mode enabled (pending reboot)."
    else
      warn "fips-mode-setup not found. Install dracut-fips and retry."
    fi
  else
    warn "Skipped FIPS."
  fi

  # 3) auditd base config & enable service
  systemctl enable auditd.service --now || true
  AUD="/etc/audit/auditd.conf"
  if [[ -f "$AUD" ]]; then
    sed -ri 's/^max_log_file\s*=.*/max_log_file = 50/' "$AUD"
    sed -ri 's/^space_left_action\s*=.*/space_left_action = email/' "$AUD"
    sed -ri 's/^admin_space_left_action\s*=.*/admin_space_left_action = halt/' "$AUD"
    sed -ri 's/^max_log_file_action\s*=.*/max_log_file_action = rotate/' "$AUD"
    ok "auditd baseline set; service enabled."
  fi

  # 4) chrony for NTP/time sync
  systemctl enable chronyd --now || true
  ok "chrony enabled."

  # 5) pwquality for password complexity (mild baseline)
  PWQ="/etc/security/pwquality.conf"
  if [[ -f "$PWQ" ]]; then
    grep -q '^minlen' "$PWQ" || echo "minlen = 14" >> "$PWQ"
    grep -q '^dcredit' "$PWQ" || echo "dcredit = -1" >> "$PWQ"
    grep -q '^ucredit' "$PWQ" || echo "ucredit = -1" >> "$PWQ"
    grep -q '^lcredit' "$PWQ" || echo "lcredit = -1" >> "$PWQ"
    grep -q '^ocredit' "$PWQ" || echo "ocredit = -1" >> "$PWQ"
    ok "pwquality baseline set."
  fi

  # 6) SSH hardening (conservative toggles only; let crypto policies/SSG handle ciphers)
  SSHD="/etc/ssh/sshd_config"
  if [[ -f "$SSHD" ]]; then
    resp=$(ask "Apply conservative SSH toggles (no root login, no empty passwords)?" "N")
    if [[ "$resp" == "Y" ]]; then
      sed -ri 's/^\s*#?\s*PermitRootLogin\s+.*/PermitRootLogin no/' "$SSHD"
      sed -ri 's/^\s*#?\s*PermitEmptyPasswords\s+.*/PermitEmptyPasswords no/' "$SSHD"
      sed -ri 's/^\s*#?\s*Protocol\s+.*/Protocol 2/' "$SSHD"
      systemctl reload sshd || systemctl restart sshd || true
      ok "SSH hardened (conservative)."
    else
      warn "Skipped SSH hardening."
    fi
  fi

  # 7) Authselect minimal baseline (keeps system consistent)
  if need authselect; then
    if ! authselect check 2>/dev/null; then
      authselect select sssd with-pamaccess with-faillock --force || true
      ok "authselect baseline selected (sssd + pamaccess + faillock)."
    fi
  fi

  info "PRE-HARDENING complete. Some changes may require reboot."
}

# --- CKL converter helper ------------------------------------------------------
find_ckl_converter() {
  local paths=(
    "/usr/share/scap-security-guide/utils/xccdf2ckl.py"
    "/usr/share/openscap/xccdf2ckl.py"
    "/usr/local/bin/xccdf2ckl.py"
    "/usr/bin/xccdf2ckl.py"
  )
  for p in "${paths[@]}"; do [[ -f "$p" ]] && { echo "$p"; return 0; }; done
  return 1
}

make_ckl() {
  local results_xml="$1"
  [[ -f "$results_xml" ]] || { warn "No results XML to convert: $results_xml"; return 1; }

  local conv
  if conv="$(find_ckl_converter)"; then
    info "Generating DISA .ckl via $conv"
    if python3 "$conv" -i "$results_xml" -o "$OUTDIR/scan.ckl" -b "$CONTENT" -a "$HOST_ASSET" 2>/dev/null; then
      ok "Checklist generated: $OUTDIR/scan.ckl"; return 0
    elif python3 "$conv" --results "$results_xml" --output "$OUTDIR/scan.ckl" --benchmark "$CONTENT" --hostname "$HOST_ASSET" 2>/dev/null; then
      ok "Checklist generated: $OUTDIR/scan.ckl"; return 0
    fi
    warn "Converter present but args not accepted. See CKL_README.txt."
  else
    warn "No xccdf->CKL converter found. (Usually ships with scap-security-guide utils.)"
  fi

  cat > "$OUTDIR/CKL_README.txt" <<EOF
No .ckl generated automatically.

Install/locate a converter (often):
  dnf install scap-security-guide
  Path: /usr/share/scap-security-guide/utils/xccdf2ckl.py

Then run one of:
  python3 /usr/share/scap-security-guide/utils/xccdf2ckl.py -i "$results_xml" -o "$OUTDIR/scan.ckl" -b "$CONTENT" -a "$HOST_ASSET"
  # or
  python3 /usr/share/scap-security-guide/utils/xccdf2ckl.py --results "$results_xml" --output "$OUTDIR/scan.ckl" --benchmark "$CONTENT" --hostname "$HOST_ASSET"

Artifacts:
  Results XML: $results_xml
  Benchmark  : $CONTENT
  Host/Asset : $HOST_ASSET

Open scan.ckl in STIG Viewer to annotate and export.
EOF
  ok "Wrote guidance: $OUTDIR/CKL_README.txt"
  return 1
}

# --- OpenSCAP actions ----------------------------------------------------------
do_scan() {
  info "OpenSCAP evaluation (no remediation)..."
  if [[ -n "$TAILORING" ]]; then
    oscap xccdf eval \
      --profile "$PROFILE" \
      --tailoring-file "$TAILORING" \
      --oval-results \
      --results "$OUTDIR/results.xml" \
      --results-arf "$OUTDIR/results.arf" \
      --report "$OUTDIR/report.html" \
      "$CONTENT"
  else
    oscap xccdf eval \
      --profile "$PROFILE" \
      --oval-results \
      --results "$OUTDIR/results.xml" \
      --results-arf "$OUTDIR/results.arf" \
      --report "$OUTDIR/report.html" \
      "$CONTENT"
  fi
  ok "Scan complete → report.html, results.xml, results.arf"
}

do_remediate() {
  info "OpenSCAP remediation (this may change system settings)..."
  if [[ -n "$TAILORING" ]]; then
    oscap xccdf eval \
      --remediate \
      --profile "$PROFILE" \
      --tailoring-file "$TAILORING" \
      --oval-results \
      --results "$OUTDIR/results_postfix.xml" \
      --results-arf "$OUTDIR/results_postfix.arf" \
      --report "$OUTDIR/report_postfix.html" \
      "$CONTENT"
  else
    oscap xccdf eval \
      --remediate \
      --profile "$PROFILE" \
      --oval-results \
      --results "$OUTDIR/results_postfix.xml" \
      --results-arf "$OUTDIR/results_postfix.arf" \
      --report "$OUTDIR/report_postfix.html" \
      "$CONTENT"
  fi
  ok "Remediation pass complete."

  info "Verification scan..."
  if [[ -n "$TAILORING" ]]; then
    oscap xccdf eval \
      --profile "$PROFILE" \
      --tailoring-file "$TAILORING" \
      --oval-results \
      --results "$OUTDIR/results_verify.xml" \
      --results-arf "$OUTDIR/results_verify.arf" \
      --report "$OUTDIR/report_verify.html" \
      "$CONTENT"
  else
    oscap xccdf eval \
      --profile "$PROFILE" \
      --oval-results \
      --results "$OUTDIR/results_verify.xml" \
      --results-arf "$OUTDIR/results_verify.arf" \
      --report "$OUTDIR/report_verify.html" \
      "$CONTENT"
  fi
  ok "Verification complete."
}

# --- dispatcher ----------------------------------------------------------------
$PRE_HARDEN && pre_harden

case "$ACTION" in
  scan)
    do_scan
    make_ckl "$OUTDIR/results.xml" || true
    ;;
  remediate)
    do_remediate
    if [[ -f "$OUTDIR/results_verify.xml" ]]; then
      make_ckl "$OUTDIR/results_verify.xml" || true
    else
      make_ckl "$OUTDIR/results_postfix.xml" || true
    fi
    ;;
  both)
    do_scan
    make_ckl "$OUTDIR/results.xml" || true
    do_remediate
    if [[ -f "$OUTDIR/results_verify.xml" ]]; then
      make_ckl "$OUTDIR/results_verify.xml" || true
    else
      make_ckl "$OUTDIR/results_postfix.xml" || true
    fi
    ;;
  *) die "--action must be one of: scan | remediate | both" ;;
esac

END_TS=$(date +%s); DUR=$((END_TS-START_TS))
ok "All done in ${DUR}s → $OUTDIR"


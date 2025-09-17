# STIG RHEL 9 Hardening & Checklist Generator

This repository contains a Bash script (`stig-rhel9.sh`) that automates:

- **Pre-hardening** (optional):
  - SELinux → Enforcing
  - FIPS mode (requires reboot)
  - Auditd baseline
  - Chrony time sync
  - Password complexity (pwquality)
  - SSH toggles (disable root login, no empty passwords)
  - Authselect baseline
- **OpenSCAP evaluation** against the DISA STIG profile.
- **Optional remediation** of failed rules.
- **Report generation** (`report.html`, `results.xml`, `results.arf`).
- **DISA Checklist (.ckl)** export if `xccdf2ckl.py` is available, or fallback instructions.

---

## Prerequisites

```bash
sudo dnf -y install openscap-scanner scap-security-guide python3 policycoreutils-python-utils \
  audit audit-libs chrony authselect passwd cracklib-dicts libpwquality openssh-server git

# Make executable
chmod +x stig-rhel9.sh

# Install prerequisites
sudo ./stig-rhel9.sh --install-prereqs --action scan -v

# Run scan only
sudo ./stig-rhel9.sh --action scan --host-asset "RHEL9-TEST-01" -v

# Pre-harden + remediate (interactive prompts)
sudo ./stig-rhel9.sh --pre-harden --action both --host-asset "RHEL9-TEST-01" -v

# Non-interactive pre-harden + remediation
sudo ./stig-rhel9.sh --pre-harden --assume-yes --action both -v


Testing Directions
Snapshot VM before running remediation or pre-hardening.
Baseline scan:
sudo ./stig-rhel9.sh --action scan --host-asset "RHEL9-TEST-01" -v
Check report.html and results.xml.
Generate CKL:
python3 /usr/share/scap-security-guide/utils/xccdf2ckl.py \
  -i ./stig_rhel9_*/results.xml \
  -o ./stig_rhel9_*/scan.ckl \
  -b /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml \
  -a RHEL9-TEST-01
If not found, import results.xml into DISA STIG Viewer.
Pre-hardening (optional):
sudo ./stig-rhel9.sh --pre-harden --action scan -v
Remediation:
sudo ./stig-rhel9.sh --pre-harden --assume-yes --action both -v
Validate improvements by comparing fail counts in results.xml before vs. after.
Issues Encountered & Notes
SSH disabled: Pre-hardening may set PermitRootLogin no. To restore SSH:
sudo nano /etc/ssh/sshd_config
PermitRootLogin yes
PasswordAuthentication yes
sudo systemctl restart sshd
Add admin user:
sudo adduser adminuser
sudo passwd adminuser
sudo usermod -aG wheel adminuser
Root SSH login: Strongly discouraged, but can be re-enabled via:
PermitRootLogin yes
PasswordAuthentication yes
xccdf2ckl.py missing: Not a package. Either:
Find under /usr/share/scap-security-guide/utils/
Or clone ComplianceAsCode/content and use /opt/ssg/utils/xccdf2ckl.py
Or import results.xml into STIG Viewer manually.
FIPS mode: Requires fips-mode-setup --enable and reboot.
Disclaimer
⚠️ This script changes system security settings. Use only on test systems or with full backups/snapshots. For production STIG compliance, always review tailoring and remediation policies with your IA/security team.

---

## 3. Push to GitHub

```bash
git init
git add stig-rhel9.sh README.md
git commit -m "Initial commit: RHEL9 STIG hardening script and docs"
git branch -M main
git remote add origin https://github.com/<your-username>/stig-rhel9-hardening.git
git push -u origin main

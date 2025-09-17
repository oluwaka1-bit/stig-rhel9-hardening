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


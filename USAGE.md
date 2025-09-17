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


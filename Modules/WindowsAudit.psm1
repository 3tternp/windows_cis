
function New-AuditResult {
    param(
        [string]$CheckID,
        [string]$Name,
        [string]$Category,
        [ValidateSet('Critical','High','Medium','Low','Info')]
        [string]$Severity,
        [ValidateSet('Pass','Fail','Warning','Error')]
        [string]$Status,
        [string]$CurrentValue,
        [string]$ExpectedValue,
        [string]$Description,
        [string]$BusinessImpact,
        [string]$Remediation,
        [string]$Evidence
    )
    [PSCustomObject]@{
        CheckID       = $CheckID
        Name          = $Name
        Category      = $Category
        Severity      = $Severity
        Status        = $Status
        CurrentValue  = $CurrentValue
        ExpectedValue = $ExpectedValue
        Description   = $Description
        BusinessImpact= $BusinessImpact
        Remediation   = $Remediation
        Evidence      = $Evidence
        Timestamp     = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
    }
}

function Get-RegistryValue {
    param([string]$Path, [string]$Name)
    try {
        $val = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $val.$Name
    } catch { return $null }
}

function Get-SecurityPolicyValue {
    param([string]$Section, [string]$Key)
    try {
        $tmpFile = [System.IO.Path]::GetTempFileName()
        secedit /export /cfg $tmpFile /quiet 2>$null
        $content = Get-Content $tmpFile -ErrorAction Stop
        Remove-Item $tmpFile -Force -ErrorAction SilentlyContinue
        $line = $content | Where-Object { $_ -match "^\s*$Key\s*=" }
        if ($line) {
            return ($line -split '=',2)[1].Trim()
        }
    } catch {}
    return $null
}

function Invoke-AccountPolicyChecks {
    $results = @()

    # WS-01 Password History
    $val = Get-SecurityPolicyValue -Key 'PasswordHistorySize'
    $intVal = [int]($val -replace '[^0-9]','')
    $results += New-AuditResult `
        -CheckID 'WS-01' -Name 'Enforce Password History' -Category 'Account Policies' `
        -Severity 'High' `
        -Status $(if ($intVal -ge 24) { 'Pass' } else { 'Fail' }) `
        -CurrentValue "$intVal passwords remembered" -ExpectedValue '>= 24' `
        -Description 'Ensures users cannot reuse recent passwords, reducing the risk of cyclic password reuse attacks.' `
        -BusinessImpact 'Without password history enforcement, users may reuse compromised credentials, allowing attackers persistent access even after password resets.' `
        -Remediation 'Set Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Enforce password history to 24 or more passwords.' `
        -Evidence "secedit export shows PasswordHistorySize = $val"

    # WS-02 Max Password Age
    $val = Get-SecurityPolicyValue -Key 'MaximumPasswordAge'
    $intVal = [int]($val -replace '[^0-9]','')
    $results += New-AuditResult `
        -CheckID 'WS-02' -Name 'Maximum Password Age' -Category 'Account Policies' `
        -Severity 'High' `
        -Status $(if ($intVal -gt 0 -and $intVal -le 365) { 'Pass' } else { 'Fail' }) `
        -CurrentValue "$intVal days" -ExpectedValue '1-365 days (CIS: <= 365)' `
        -Description 'Limits how long a password can be used before it must be changed, reducing the window of opportunity for credential-based attacks.' `
        -BusinessImpact 'Passwords that never expire remain valid indefinitely after a breach, giving attackers long-term access with stolen credentials.' `
        -Remediation 'Set Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Maximum password age to 365 days or fewer (90 days recommended).' `
        -Evidence "secedit export shows MaximumPasswordAge = $val"

    # WS-03 Min Password Age
    $val = Get-SecurityPolicyValue -Key 'MinimumPasswordAge'
    $intVal = [int]($val -replace '[^0-9]','')
    $results += New-AuditResult `
        -CheckID 'WS-03' -Name 'Minimum Password Age' -Category 'Account Policies' `
        -Severity 'Medium' `
        -Status $(if ($intVal -ge 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue "$intVal days" -ExpectedValue '>= 1 day' `
        -Description 'Prevents users from immediately cycling through passwords to defeat password history requirements.' `
        -BusinessImpact 'Without a minimum age, users can rapidly cycle through the password history list to return to a previously used (possibly compromised) password.' `
        -Remediation 'Set Minimum password age to 1 or more days in the Password Policy GPO setting.' `
        -Evidence "secedit export shows MinimumPasswordAge = $val"

    # WS-04 Min Password Length
    $val = Get-SecurityPolicyValue -Key 'MinimumPasswordLength'
    $intVal = [int]($val -replace '[^0-9]','')
    $results += New-AuditResult `
        -CheckID 'WS-04' -Name 'Minimum Password Length' -Category 'Account Policies' `
        -Severity 'High' `
        -Status $(if ($intVal -ge 14) { 'Pass' } else { 'Fail' }) `
        -CurrentValue "$intVal characters" -ExpectedValue '>= 14 characters' `
        -Description 'Enforces a minimum password length to resist brute-force and dictionary attacks.' `
        -BusinessImpact 'Short passwords are highly susceptible to brute-force attacks. An 8-character password can be cracked in minutes with modern hardware.' `
        -Remediation 'Set Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Minimum password length to 14 or more characters.' `
        -Evidence "secedit export shows MinimumPasswordLength = $val"

    # WS-05 Password Complexity
    $val = Get-SecurityPolicyValue -Key 'PasswordComplexity'
    $results += New-AuditResult `
        -CheckID 'WS-05' -Name 'Password Must Meet Complexity Requirements' -Category 'Account Policies' `
        -Severity 'High' `
        -Status $(if ($val -eq '1') { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($val -eq '1') { 'Enabled' } else { 'Disabled' }) -ExpectedValue 'Enabled (1)' `
        -Description 'Requires passwords to contain characters from at least three of four categories: uppercase, lowercase, digits, and symbols.' `
        -BusinessImpact 'Simple passwords lacking complexity are trivially cracked. Dictionary and hybrid attacks succeed rapidly against non-complex passwords.' `
        -Remediation 'Enable Password must meet complexity requirements in Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy.' `
        -Evidence "secedit export shows PasswordComplexity = $val"

    # WS-06 Reversible Encryption
    $val = Get-SecurityPolicyValue -Key 'ClearTextPassword'
    $results += New-AuditResult `
        -CheckID 'WS-06' -Name 'Store Passwords Using Reversible Encryption' -Category 'Account Policies' `
        -Severity 'Critical' `
        -Status $(if ($val -eq '0' -or $null -eq $val) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($val -eq '1') { 'Enabled (INSECURE)' } else { 'Disabled' }) -ExpectedValue 'Disabled (0)' `
        -Description 'If enabled, passwords are stored in a reversible format equivalent to plaintext, allowing any admin to recover passwords.' `
        -BusinessImpact 'An attacker with domain admin access or access to the NTDS.dit database can retrieve plaintext passwords for all accounts, enabling lateral movement across the entire environment.' `
        -Remediation 'Ensure "Store passwords using reversible encryption" is set to Disabled in the Password Policy GPO. Reset any accounts that had this option enabled.' `
        -Evidence "secedit export shows ClearTextPassword = $val"

    return $results
}

function Invoke-AccountLockoutChecks {
    $results = @()

    # WS-07 Lockout Duration
    $val = Get-SecurityPolicyValue -Key 'LockoutDuration'
    $intVal = [int]($val -replace '[^0-9]','')
    $results += New-AuditResult `
        -CheckID 'WS-07' -Name 'Account Lockout Duration' -Category 'Account Lockout Policy' `
        -Severity 'Medium' `
        -Status $(if ($intVal -ge 15) { 'Pass' } else { 'Fail' }) `
        -CurrentValue "$intVal minutes" -ExpectedValue '>= 15 minutes' `
        -Description 'Specifies the number of minutes a locked account remains locked before automatically unlocking.' `
        -BusinessImpact 'A short lockout duration enables rapid automated brute-force attacks as accounts unlock quickly after being locked.' `
        -Remediation 'Set Account lockout duration to 15 or more minutes in Account Lockout Policy (0 = lockout until admin unlocks, which is more secure).' `
        -Evidence "secedit export shows LockoutDuration = $val"

    # WS-08 Lockout Threshold
    $val = Get-SecurityPolicyValue -Key 'LockoutBadCount'
    $intVal = [int]($val -replace '[^0-9]','')
    $results += New-AuditResult `
        -CheckID 'WS-08' -Name 'Account Lockout Threshold' -Category 'Account Lockout Policy' `
        -Severity 'High' `
        -Status $(if ($intVal -gt 0 -and $intVal -le 10) { 'Pass' } elseif ($intVal -eq 0) { 'Fail' } else { 'Warning' }) `
        -CurrentValue $(if ($intVal -eq 0) { 'Disabled (No Lockout)' } else { "$intVal attempts" }) -ExpectedValue '1-10 attempts' `
        -Description 'Number of failed login attempts before an account is locked. Setting of 0 disables account lockout entirely.' `
        -BusinessImpact 'Without account lockout, attackers can attempt unlimited password guesses against any account, making online brute-force attacks trivially feasible.' `
        -Remediation 'Set Account lockout threshold to 5-10 invalid logon attempts in Account Lockout Policy. Never set to 0.' `
        -Evidence "secedit export shows LockoutBadCount = $val"

    # WS-09 Reset Lockout Counter
    $val = Get-SecurityPolicyValue -Key 'ResetLockoutCount'
    $intVal = [int]($val -replace '[^0-9]','')
    $results += New-AuditResult `
        -CheckID 'WS-09' -Name 'Reset Account Lockout Counter After' -Category 'Account Lockout Policy' `
        -Severity 'Medium' `
        -Status $(if ($intVal -ge 15) { 'Pass' } else { 'Fail' }) `
        -CurrentValue "$intVal minutes" -ExpectedValue '>= 15 minutes' `
        -Description 'Determines the time that must elapse after a failed login attempt before the failed attempt counter resets to zero.' `
        -BusinessImpact 'A short reset window allows slow-and-low brute-force attacks that stay just below the lockout threshold, indefinitely guessing passwords without triggering lockout.' `
        -Remediation 'Set Reset account lockout counter after to 15 or more minutes in Account Lockout Policy.' `
        -Evidence "secedit export shows ResetLockoutCount = $val"

    return $results
}

function Invoke-FirewallChecks {
    $results = @()

    try {
        $fwProfiles = Get-NetFirewallProfile -ErrorAction Stop

        foreach ($profile in $fwProfiles) {
            $profileName = $profile.Name
            $enabled = $profile.Enabled
            $inbound = $profile.DefaultInboundAction
            $outbound = $profile.DefaultOutboundAction

            # Firewall Enabled
            $results += New-AuditResult `
                -CheckID "WS-FW-$profileName-01" `
                -Name "Windows Firewall: $profileName Profile Enabled" `
                -Category 'Windows Firewall' `
                -Severity 'High' `
                -Status $(if ($enabled) { 'Pass' } else { 'Fail' }) `
                -CurrentValue $(if ($enabled) { 'Enabled' } else { 'Disabled' }) `
                -ExpectedValue 'Enabled' `
                -Description "Windows Firewall $profileName profile should be active to filter network traffic." `
                -BusinessImpact "Disabled firewall on $profileName profile exposes the system to unrestricted network-based attacks including port scanning, exploitation, and lateral movement." `
                -Remediation "Enable Windows Firewall for $profileName profile via: Set-NetFirewallProfile -Profile $profileName -Enabled True" `
                -Evidence "Get-NetFirewallProfile -Name $profileName shows Enabled = $enabled"

            # Default Inbound
            $results += New-AuditResult `
                -CheckID "WS-FW-$profileName-02" `
                -Name "Windows Firewall: $profileName Default Inbound Block" `
                -Category 'Windows Firewall' `
                -Severity 'High' `
                -Status $(if ($inbound -eq 'Block') { 'Pass' } else { 'Fail' }) `
                -CurrentValue $inbound.ToString() -ExpectedValue 'Block' `
                -Description "Default inbound action for $profileName profile should block all unsolicited inbound connections." `
                -BusinessImpact "Allowing inbound by default exposes all listening services to attack. Attackers can connect to any open port including RPC, SMB, and WMI." `
                -Remediation "Set-NetFirewallProfile -Profile $profileName -DefaultInboundAction Block" `
                -Evidence "Get-NetFirewallProfile shows DefaultInboundAction = $inbound"
        }
    } catch {
        $results += New-AuditResult `
            -CheckID 'WS-FW-ERR' -Name 'Windows Firewall Check' -Category 'Windows Firewall' `
            -Severity 'High' -Status 'Error' `
            -CurrentValue 'Unable to query' -ExpectedValue 'Enabled' `
            -Description 'Could not retrieve Windows Firewall profile settings.' `
            -BusinessImpact 'Unknown firewall state poses potential network security risk.' `
            -Remediation 'Ensure Windows Firewall service is running and accessible.' `
            -Evidence "Error: $($_.Exception.Message)"
    }

    return $results
}

function Invoke-AuditPolicyChecks {
    $results = @()

    $auditCategories = @(
        @{ ID='WS-AUD-01'; Name='Audit Account Logon Events'; SubCategory='Credential Validation'; Severity='High';
           Desc='Records authentication events for domain account credentials, enabling detection of brute-force and credential stuffing attacks.';
           Impact='Without this audit, failed login attempts from attackers go undetected, making it impossible to identify password spray attacks or compromised credential usage.' },
        @{ ID='WS-AUD-02'; Name='Audit Account Management'; SubCategory='Security Group Management'; Severity='High';
           Desc='Records changes to user accounts and security groups, detecting unauthorized privilege escalation.';
           Impact='Unaudited account management changes allow attackers to create backdoor accounts or add themselves to privileged groups without detection.' },
        @{ ID='WS-AUD-03'; Name='Audit Logon Events'; SubCategory='Logon'; Severity='High';
           Desc='Records interactive and network logon/logoff events on the local machine.';
           Impact='Without logon auditing, lateral movement via pass-the-hash, RDP, or network shares cannot be traced to compromised accounts.' },
        @{ ID='WS-AUD-04'; Name='Audit Object Access'; SubCategory='File System'; Severity='Medium';
           Desc='Records access to files, folders, registry keys, and other securable objects.';
           Impact='Without object access auditing, data exfiltration and unauthorized file access go undetected.' },
        @{ ID='WS-AUD-05'; Name='Audit Policy Change'; SubCategory='Audit Policy Change'; Severity='High';
           Desc='Records changes to audit and security policies, detecting attempts to disable auditing.';
           Impact='Attackers who disable auditing to cover their tracks will not be detected if policy changes themselves are not audited.' },
        @{ ID='WS-AUD-06'; Name='Audit Privilege Use'; SubCategory='Sensitive Privilege Use'; Severity='High';
           Desc='Records use of sensitive privileges such as acting as OS, creating tokens, and debugging programs.';
           Impact='Unaudited privilege use allows escalation attacks to go undetected until post-incident forensics.' },
        @{ ID='WS-AUD-07'; Name='Audit System Events'; SubCategory='Security System Extension'; Severity='Medium';
           Desc='Records system-level events such as restart, shutdown, and security subsystem changes.';
           Impact='Without system event auditing, system tampering and security component modifications are invisible to defenders.' }
    )

    foreach ($cat in $auditCategories) {
        try {
            $auditResult = auditpol /get /subcategory:"$($cat.SubCategory)" 2>$null
            $line = $auditResult | Where-Object { $_ -match $cat.SubCategory }
            $setting = if ($line) { ($line -split '\s{2,}')[-1].Trim() } else { 'Unknown' }
            $pass = $setting -match 'Success' -or $setting -match 'Failure' -or $setting -match 'Success and Failure'
        } catch {
            $setting = 'Error querying'
            $pass = $false
        }

        $results += New-AuditResult `
            -CheckID $cat.ID -Name $cat.Name -Category 'Audit Policy' `
            -Severity $cat.Severity `
            -Status $(if ($pass) { 'Pass' } else { 'Fail' }) `
            -CurrentValue $setting -ExpectedValue 'Success and Failure' `
            -Description $cat.Desc `
            -BusinessImpact $cat.Impact `
            -Remediation "Run: auditpol /set /subcategory:`"$($cat.SubCategory)`" /success:enable /failure:enable. Or configure via GPO: Computer Config > Windows Settings > Security Settings > Advanced Audit Policy Configuration." `
            -Evidence "auditpol /get /subcategory:`"$($cat.SubCategory)`" returned: $setting"
    }

    return $results
}

function Invoke-SecurityOptionsChecks {
    $results = @()

    # LAN Manager Auth Level
    $lmLevel = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LmCompatibilityLevel'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-01' -Name 'LAN Manager Authentication Level' -Category 'Network Security' `
        -Severity 'Critical' `
        -Status $(if ($lmLevel -ge 5) { 'Pass' } elseif ($lmLevel -ge 3) { 'Warning' } else { 'Fail' }) `
        -CurrentValue $(switch ($lmLevel) { 0{'Send LM & NTLM'} 1{'Send LM & NTLM + NTLMv2 if negotiated'} 2{'Send NTLM only'} 3{'Send NTLMv2 only'} 4{'Send NTLMv2 only, refuse LM'} 5{'Send NTLMv2 only, refuse LM & NTLM'} default{"Unknown ($lmLevel)"} }) `
        -ExpectedValue 'Level 5 (Send NTLMv2 only, refuse LM & NTLM)' `
        -Description 'Controls which challenge/response authentication protocol is used for network logons. LM and NTLM are cryptographically weak and vulnerable to relay and cracking attacks.' `
        -BusinessImpact 'LM hashes can be cracked in seconds. NTLM is vulnerable to pass-the-hash, NTLM relay, and relay attacks. An attacker on the network can capture and crack or relay credentials to gain unauthorized access.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel to 5. Configure via GPO: Computer Config > Windows Settings > Security Settings > Local Policies > Security Options > Network security: LAN Manager authentication level.' `
        -Evidence "Registry HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel = $lmLevel"

    # NoLMHash
    $noLM = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'NoLMHash'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-02' -Name 'Do Not Store LAN Manager Hash' -Category 'Network Security' `
        -Severity 'Critical' `
        -Status $(if ($noLM -eq 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($noLM -eq 1) { 'LM Hash Not Stored' } else { 'LM Hash Stored (INSECURE)' }) `
        -ExpectedValue 'Enabled (1)' `
        -Description 'Prevents Windows from storing the weak LAN Manager hash when a password is set or changed. LM hashes are trivially cracked.' `
        -BusinessImpact 'If NTDS.dit or SAM database is compromised, LM hashes can be cracked in seconds revealing plaintext passwords for lateral movement.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\NoLMHash to 1. Enforce via GPO Security Options.' `
        -Evidence "Registry HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\NoLMHash = $noLM"

    # WDigest
    $wdigest = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-03' -Name 'WDigest Authentication Disabled' -Category 'Credential Protection' `
        -Severity 'Critical' `
        -Status $(if ($wdigest -eq 0 -or $null -eq $wdigest) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($wdigest -eq 1) { 'Enabled (Cleartext creds in memory)' } elseif ($null -eq $wdigest) { 'Not configured (Safe on modern OS)' } else { 'Disabled' }) `
        -ExpectedValue 'Disabled (0)' `
        -Description 'WDigest when enabled stores cleartext credentials in LSASS memory, making them extractable by Mimikatz and similar tools.' `
        -BusinessImpact 'Enabled WDigest allows any attacker with local admin (or SYSTEM) access to extract plaintext credentials of logged-on users using memory-scraping tools like Mimikatz.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential to 0. Deploy via GPO.' `
        -Evidence "Registry WDigest\UseLogonCredential = $wdigest"

    # LSASS Protection (RunAsPPL)
    $lsaPPL = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-04' -Name 'LSASS Protected Process Light (PPL)' -Category 'Credential Protection' `
        -Severity 'High' `
        -Status $(if ($lsaPPL -ge 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($lsaPPL -ge 1) { 'Enabled (RunAsPPL)' } else { 'Disabled' }) `
        -ExpectedValue 'Enabled (1 or 2)' `
        -Description 'Configures LSASS to run as a Protected Process Light, preventing non-protected processes from reading LSASS memory for credential harvesting.' `
        -BusinessImpact 'Without PPL, any local admin can use tools like Mimikatz to dump all credentials from LSASS memory. This is the #1 post-exploitation technique for lateral movement.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL to 1. Requires Secure Boot. Deploy via GPO: Computer Config > Windows Settings > Security Settings > Local Policies > Security Options > Local Security Authority.' `
        -Evidence "Registry Lsa\RunAsPPL = $lsaPPL"

    # SMB Signing Client
    $smbClientSigning = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -Name 'RequireSecuritySignature'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-05' -Name 'SMB Client Packet Signing Required' -Category 'Network Security' `
        -Severity 'High' `
        -Status $(if ($smbClientSigning -eq 1) { 'Pass' } else { 'Warning' }) `
        -CurrentValue $(if ($smbClientSigning -eq 1) { 'Required' } elseif ($smbClientSigning -eq 0) { 'Not Required' } else { 'Not configured' }) `
        -ExpectedValue 'Required (1)' `
        -Description 'Requires SMB packet signing on the client side, preventing man-in-the-middle attacks against SMB communications.' `
        -BusinessImpact 'Without SMB signing, attackers can perform NTLM relay attacks (e.g., via Responder/ntlmrelayx) to authenticate to other servers as the victim, leading to full domain compromise.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\RequireSecuritySignature to 1. Configure via GPO Security Options: Microsoft network client: Digitally sign communications (always).' `
        -Evidence "Registry LanmanWorkstation\RequireSecuritySignature = $smbClientSigning"

    # SMB Signing Server
    $smbServerSigning = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'RequireSecuritySignature'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-06' -Name 'SMB Server Packet Signing Required' -Category 'Network Security' `
        -Severity 'High' `
        -Status $(if ($smbServerSigning -eq 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($smbServerSigning -eq 1) { 'Required' } elseif ($smbServerSigning -eq 0) { 'Not Required' } else { 'Not configured' }) `
        -ExpectedValue 'Required (1)' `
        -Description 'Requires SMB packet signing on the server side, ensuring all incoming SMB sessions are authenticated and integrity-protected.' `
        -BusinessImpact 'Unsigned SMB server sessions enable relay attacks where attackers forward captured authentication to the server, impersonating legitimate users.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\RequireSecuritySignature to 1. Configure via GPO: Microsoft network server: Digitally sign communications (always).' `
        -Evidence "Registry LanmanServer\RequireSecuritySignature = $smbServerSigning"

    # LDAP Signing
    $ldapSigning = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -Name 'LDAPServerIntegrity'
    if ($null -eq $ldapSigning) {
        $ldapSigning = Get-RegistryValue -Path 'HKLM:\System\CurrentControlSet\Services\NTDS\Parameters' -Name 'LdapEnforceChannelBinding'
    }
    $results += New-AuditResult `
        -CheckID 'WS-SEC-07' -Name 'LDAP Server Signing Requirements' -Category 'Network Security' `
        -Severity 'High' `
        -Status $(if ($ldapSigning -ge 2) { 'Pass' } elseif ($ldapSigning -eq 1) { 'Warning' } else { 'Fail' }) `
        -CurrentValue $(switch ($ldapSigning) { 0{'None'} 1{'Negotiated Signing'} 2{'Require Signing'} default{"Not configured ($ldapSigning)"} }) `
        -ExpectedValue 'Require Signing (2)' `
        -Description 'Requires LDAP clients to sign LDAP requests, preventing LDAP relay attacks that could allow attackers to perform unauthorized directory operations.' `
        -BusinessImpact 'Without LDAP signing, attackers can perform LDAP relay attacks to create or modify Active Directory objects, potentially creating admin accounts or modifying ACLs.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity to 2. Configure via GPO: Computer Config > Security Settings > Security Options > Domain controller: LDAP server signing requirements = Require signing.' `
        -Evidence "Registry NTDS\Parameters\LDAPServerIntegrity = $ldapSigning"

    # Anonymous Enumeration SAM
    $anonSAM = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RestrictAnonymousSAM'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-08' -Name 'Restrict Anonymous Access to SAM' -Category 'Network Security' `
        -Severity 'High' `
        -Status $(if ($anonSAM -eq 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($anonSAM -eq 1) { 'Restricted' } else { 'Not Restricted (INSECURE)' }) `
        -ExpectedValue 'Restricted (1)' `
        -Description 'Prevents anonymous (unauthenticated) connections from enumerating SAM account names and shares.' `
        -BusinessImpact 'Anonymous enumeration allows attackers to gather usernames for targeted attacks without any authentication, facilitating password spraying and phishing campaigns.' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM to 1. Configure via GPO: Network access: Do not allow anonymous enumeration of SAM accounts = Enabled.' `
        -Evidence "Registry Lsa\RestrictAnonymousSAM = $anonSAM"

    # UAC Admin Approval Mode
    $uacAAM = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-09' -Name 'User Account Control: Run All Admins in AAM' -Category 'User Account Control' `
        -Severity 'High' `
        -Status $(if ($uacAAM -eq 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($uacAAM -eq 1) { 'Enabled' } else { 'Disabled (UAC OFF)' }) `
        -ExpectedValue 'Enabled (1)' `
        -Description 'Ensures all administrators run with standard user privileges by default, requiring explicit elevation for administrative tasks.' `
        -BusinessImpact 'Disabled UAC allows any process launched by an admin user to run with full admin privileges without consent prompts, enabling privilege escalation via DLL hijacking or COM object abuse.' `
        -Remediation 'Set HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA to 1. Configure via GPO: Computer Config > Security Settings > Local Policies > Security Options > User Account Control: Run all administrators in Admin Approval Mode.' `
        -Evidence "Registry Policies\System\EnableLUA = $uacAAM"

    # LLMNR
    $llmnr = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'EnableMulticast'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-10' -Name 'Link-Local Multicast Name Resolution (LLMNR) Disabled' -Category 'Network Security' `
        -Severity 'High' `
        -Status $(if ($llmnr -eq 0) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($llmnr -eq 0) { 'Disabled' } else { 'Enabled (INSECURE)' }) `
        -ExpectedValue 'Disabled (0)' `
        -Description 'LLMNR is a legacy name resolution protocol that can be abused by attackers to perform network poisoning attacks.' `
        -BusinessImpact 'LLMNR poisoning (via Responder) allows an attacker on the local network to capture NetNTLM hashes from any system that fails DNS resolution, enabling offline cracking or relay attacks.' `
        -Remediation 'Set HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast to 0. Configure via GPO: Computer Config > Admin Templates > Network > DNS Client > Turn off Multicast Name Resolution = Enabled.' `
        -Evidence "Registry DNSClient\EnableMulticast = $llmnr"

    # NBT-NS / NetBIOS
    try {
        $adapters = Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -ErrorAction Stop
        $netbiosEnabled = @($adapters | Where-Object { $_.TcpipNetbiosOptions -ne 2 })
        $netbiosStatus = if ($netbiosEnabled.Count -gt 0) { "Enabled on $($netbiosEnabled.Count) adapter(s)" } else { 'Disabled on all adapters' }
        $netbiosPass = ($netbiosEnabled.Count -eq 0)
    } catch {
        $netbiosStatus = 'Unable to query'
        $netbiosPass = $false
    }
    $results += New-AuditResult `
        -CheckID 'WS-SEC-11' -Name 'NetBIOS Over TCP/IP Disabled' -Category 'Network Security' `
        -Severity 'Medium' `
        -Status $(if ($netbiosPass) { 'Pass' } else { 'Warning' }) `
        -CurrentValue $netbiosStatus -ExpectedValue 'Disabled (TcpipNetbiosOptions = 2)' `
        -Description 'NetBIOS over TCP/IP is a legacy protocol that enables name resolution and session services but is frequently abused for network attacks.' `
        -BusinessImpact 'Active NetBIOS enables NBT-NS poisoning attacks (similar to LLMNR), NetBIOS name spoofing, and exposes additional network attack surface.' `
        -Remediation 'Disable NetBIOS over TCP/IP on all network adapters: Network Adapter Properties > TCP/IPv4 > Advanced > WINS tab > Disable NetBIOS over TCP/IP.' `
        -Evidence "WMI Win32_NetworkAdapterConfiguration query: $netbiosStatus"

    # Print Spooler
    try {
        $spooler = Get-Service -Name 'Spooler' -ErrorAction Stop
        $spoolerStatus = $spooler.Status
        $spoolerStartType = $spooler.StartType
    } catch {
        $spoolerStatus = 'Unknown'
        $spoolerStartType = 'Unknown'
    }
    $results += New-AuditResult `
        -CheckID 'WS-SEC-12' -Name 'Print Spooler Service' -Category 'Services' `
        -Severity 'High' `
        -Status $(if ($spoolerStatus -eq 'Stopped' -and $spoolerStartType -eq 'Disabled') { 'Pass' } elseif ($spoolerStatus -eq 'Running') { 'Fail' } else { 'Warning' }) `
        -CurrentValue "Status: $spoolerStatus, StartType: $spoolerStartType" `
        -ExpectedValue 'Stopped and Disabled (on non-print servers)' `
        -Description 'The Print Spooler service has been exploited by multiple critical vulnerabilities including PrintNightmare (CVE-2021-34527) and related RCE/LPE vulnerabilities.' `
        -BusinessImpact 'PrintNightmare and similar exploits allow unauthenticated RCE and local privilege escalation. Particularly dangerous on Domain Controllers where exploitation leads to immediate domain compromise.' `
        -Remediation 'Disable Print Spooler on servers that do not require printing: Stop-Service Spooler -Force; Set-Service Spooler -StartupType Disabled. On DCs, this should always be disabled.' `
        -Evidence "Get-Service Spooler: Status=$spoolerStatus, StartType=$spoolerStartType"

    # Remote Registry
    try {
        $remReg = Get-Service -Name 'RemoteRegistry' -ErrorAction Stop
        $remRegStatus = $remReg.Status
        $remRegStart = $remReg.StartType
    } catch { $remRegStatus = 'Unknown'; $remRegStart = 'Unknown' }
    $results += New-AuditResult `
        -CheckID 'WS-SEC-13' -Name 'Remote Registry Service Disabled' -Category 'Services' `
        -Severity 'Medium' `
        -Status $(if ($remRegStatus -eq 'Stopped') { 'Pass' } else { 'Warning' }) `
        -CurrentValue "Status: $remRegStatus, StartType: $remRegStart" `
        -ExpectedValue 'Stopped/Disabled' `
        -Description 'The Remote Registry service allows remote users to modify registry settings, which can be exploited by attackers with network access.' `
        -BusinessImpact 'An attacker with valid credentials can use Remote Registry to modify system settings, disable security tools, or establish persistence without interactive access.' `
        -Remediation 'Stop-Service RemoteRegistry; Set-Service RemoteRegistry -StartupType Disabled' `
        -Evidence "Get-Service RemoteRegistry: Status=$remRegStatus"

    # RDP Encryption / NLA
    $rdpNLA = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication'
    $rdpEncLevel = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'MinEncryptionLevel'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-14' -Name 'RDP Network Level Authentication (NLA) Enabled' -Category 'Remote Access' `
        -Severity 'High' `
        -Status $(if ($rdpNLA -eq 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(if ($rdpNLA -eq 1) { 'NLA Required' } else { 'NLA Not Required' }) `
        -ExpectedValue 'Enabled (1)' `
        -Description 'NLA requires users to authenticate before an RDP session is fully established, preventing unauthenticated access to the Windows login screen.' `
        -BusinessImpact 'Without NLA, the Windows login screen is exposed to unauthenticated attackers who can exploit pre-authentication RDP vulnerabilities (e.g., BlueKeep CVE-2019-0708, DejaBlue).' `
        -Remediation 'Set HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication to 1. Enable NLA via System Properties > Remote > "Allow connections only from computers running Remote Desktop with Network Level Authentication".' `
        -Evidence "Registry RDP-Tcp\UserAuthentication = $rdpNLA"

    # AutoPlay/AutoRun
    $autoPlay = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun'
    $results += New-AuditResult `
        -CheckID 'WS-SEC-15' -Name 'AutoPlay/AutoRun Disabled' -Category 'System Security' `
        -Severity 'Medium' `
        -Status $(if ($autoPlay -eq 255 -or $autoPlay -eq 0xFF) { 'Pass' } elseif ($null -ne $autoPlay) { 'Warning' } else { 'Fail' }) `
        -CurrentValue $(if ($null -eq $autoPlay) { 'Not configured (AutoRun potentially enabled)' } else { "NoDriveTypeAutoRun = $autoPlay" }) `
        -ExpectedValue '255 (0xFF) - Disabled for all drives' `
        -Description 'AutoPlay and AutoRun automatically execute code when removable media is inserted, a common malware distribution vector.' `
        -BusinessImpact 'AutoRun malware (like early Stuxnet propagation mechanism) can automatically execute when an infected USB drive is inserted, bypassing user awareness.' `
        -Remediation 'Set HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun to 255. Configure via GPO: Computer Config > Admin Templates > Windows Components > AutoPlay Policies > Turn off AutoPlay = Enabled (All drives).' `
        -Evidence "Registry Explorer\NoDriveTypeAutoRun = $autoPlay"

    return $results
}

function Invoke-CredentialGuardCheck {
    $results = @()

    $cgEnabled = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Name 'EnableVirtualizationBasedSecurity'
    $cgConfig = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LsaCfgFlags'

    try {
        $deviceGuardStatus = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
        $cgRunning = $deviceGuardStatus.SecurityServicesRunning -contains 1
        $cgConfigured = $deviceGuardStatus.SecurityServicesConfigured -contains 1
        $evidence = "Win32_DeviceGuard: SecurityServicesRunning=$($deviceGuardStatus.SecurityServicesRunning -join ','), Configured=$($deviceGuardStatus.SecurityServicesConfigured -join ',')"
    } catch {
        $cgRunning = $false
        $cgConfigured = $cgEnabled -ge 1
        $evidence = "Registry: EnableVirtualizationBasedSecurity=$cgEnabled, LsaCfgFlags=$cgConfig"
    }

    $results += New-AuditResult `
        -CheckID 'WS-CG-01' -Name 'Windows Defender Credential Guard Enabled' -Category 'Credential Protection' `
        -Severity 'High' `
        -Status $(if ($cgRunning) { 'Pass' } elseif ($cgConfigured) { 'Warning' } else { 'Fail' }) `
        -CurrentValue $(if ($cgRunning) { 'Running' } elseif ($cgConfigured) { 'Configured but not running' } else { 'Disabled/Not configured' }) `
        -ExpectedValue 'Enabled and Running' `
        -Description 'Credential Guard uses virtualization-based security to isolate the LSASS process, preventing credential theft even if the OS kernel is compromised.' `
        -BusinessImpact 'Without Credential Guard, an attacker who achieves SYSTEM privilege can dump all domain credentials from LSASS memory using tools like Mimikatz, enabling instant lateral movement across the entire domain.' `
        -Remediation 'Enable via GPO: Computer Config > Admin Templates > System > Device Guard > Turn On Virtualization Based Security. Requires UEFI Secure Boot, 64-bit CPU with VT-x/AMD-V, and IOMMU (VT-d/AMD-Vi).' `
        -Evidence $evidence

    return $results
}

function Invoke-WindowsUpdateCheck {
    $results = @()

    $wuAutoUpdate = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'AUOptions'
    $wuEnabled = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate'

    try {
        $hotfixes = Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending
        $lastPatch = if ($hotfixes) { $hotfixes[0].InstalledOn } else { $null }
        $daysSince = if ($lastPatch) { (New-TimeSpan -Start $lastPatch -End (Get-Date)).Days } else { 9999 }
        $patchEvidence = if ($lastPatch) { "Last patch: $($lastPatch.ToString('yyyy-MM-dd')), $daysSince days ago. Total hotfixes: $(@($hotfixes).Count)" } else { "No hotfix history found" }
    } catch {
        $lastPatch = $null
        $daysSince = 9999
        $patchEvidence = "Unable to query hotfix history: $($_.Exception.Message)"
    }

    $results += New-AuditResult `
        -CheckID 'WS-UPD-01' -Name 'Windows Update - Recent Patches Applied' -Category 'Patch Management' `
        -Severity $(if ($daysSince -gt 90) { 'Critical' } elseif ($daysSince -gt 60) { 'High' } elseif ($daysSince -gt 30) { 'Medium' } else { 'Low' }) `
        -Status $(if ($daysSince -le 30) { 'Pass' } elseif ($daysSince -le 60) { 'Warning' } else { 'Fail' }) `
        -CurrentValue "Last patched: $(if ($lastPatch) { $lastPatch.ToString('yyyy-MM-dd') } else { 'Unknown' }) ($daysSince days ago)" `
        -ExpectedValue 'Within 30 days' `
        -Description 'Regular patching addresses known vulnerabilities. Unpatched systems are primary targets for exploitation using publicly available exploits.' `
        -BusinessImpact "Systems unpatched for $daysSince days may be vulnerable to publicly disclosed exploits. Critical vulnerabilities like EternalBlue (MS17-010) or PrintNightmare are frequently weaponized against unpatched systems." `
        -Remediation 'Apply all outstanding Windows updates immediately. Implement an automated patch management process (WSUS, SCCM, or Intune) to ensure patches are applied within 30 days of release (critical patches within 7 days).' `
        -Evidence $patchEvidence

    $results += New-AuditResult `
        -CheckID 'WS-UPD-02' -Name 'Automatic Windows Update Configuration' -Category 'Patch Management' `
        -Severity 'Medium' `
        -Status $(if ($wuEnabled -eq 0 -or ($null -eq $wuEnabled)) { 'Pass' } else { 'Fail' }) `
        -CurrentValue $(switch ($wuAutoUpdate) { 2{'Notify before download'} 3{'Auto download, notify for install'} 4{'Auto download and schedule install'} 5{'Allow local admin to choose'} default{"Not configured (AUOptions=$wuAutoUpdate, NoAutoUpdate=$wuEnabled)"} }) `
        -ExpectedValue 'Auto Update Enabled (not disabled)' `
        -Description 'Automatic updates ensure security patches are applied promptly without requiring manual intervention.' `
        -BusinessImpact 'Disabling auto-updates increases the window of vulnerability. Without automated patching, critical security updates may go uninstalled indefinitely.' `
        -Remediation 'Enable automatic updates via GPO: Computer Config > Admin Templates > Windows Components > Windows Update. Configure WSUS or use Windows Update for Business for enterprise environments.' `
        -Evidence "Registry WindowsUpdate\AU: AUOptions=$wuAutoUpdate, NoAutoUpdate=$wuEnabled"

    return $results
}

function Invoke-WindowsDefenderCheck {
    $results = @()

    try {
        $mpStatus = Get-MpComputerStatus -ErrorAction Stop
        $avEnabled = $mpStatus.AntivirusEnabled
        $rtEnabled = $mpStatus.RealTimeProtectionEnabled
        $defSigAge = $mpStatus.AntivirusSignatureAge
        $tamperProtection = $mpStatus.IsTamperProtected

        $results += New-AuditResult `
            -CheckID 'WS-AV-01' -Name 'Windows Defender Antivirus Enabled' -Category 'Endpoint Protection' `
            -Severity 'Critical' `
            -Status $(if ($avEnabled -and $rtEnabled) { 'Pass' } else { 'Fail' }) `
            -CurrentValue "AV Enabled: $avEnabled, Real-Time Protection: $rtEnabled" `
            -ExpectedValue 'Both Enabled' `
            -Description 'Windows Defender provides baseline protection against malware, ransomware, and malicious files.' `
            -BusinessImpact 'Disabled antivirus leaves systems completely unprotected against malware. Ransomware, trojans, and other malware can execute without detection or prevention.' `
            -Remediation 'Enable Windows Defender: Set-MpPreference -DisableRealtimeMonitoring $false. Ensure no conflicting third-party AV has disabled Defender without providing replacement protection.' `
            -Evidence "Get-MpComputerStatus: AntivirusEnabled=$avEnabled, RealTimeProtectionEnabled=$rtEnabled"

        $results += New-AuditResult `
            -CheckID 'WS-AV-02' -Name 'Windows Defender Signature Age' -Category 'Endpoint Protection' `
            -Severity $(if ($defSigAge -gt 7) { 'High' } elseif ($defSigAge -gt 3) { 'Medium' } else { 'Low' }) `
            -Status $(if ($defSigAge -le 3) { 'Pass' } elseif ($defSigAge -le 7) { 'Warning' } else { 'Fail' }) `
            -CurrentValue "$defSigAge days old" -ExpectedValue '<= 3 days' `
            -Description 'Antivirus signatures must be regularly updated to detect the latest malware variants.' `
            -BusinessImpact "Signatures $defSigAge days old may miss recently released malware. New ransomware families and zero-day exploits are frequently released and require current signatures." `
            -Remediation 'Update signatures: Update-MpSignature. Ensure Windows Update or WSUS is configured to distribute definition updates. Signatures should update daily.' `
            -Evidence "Get-MpComputerStatus: AntivirusSignatureAge = $defSigAge days"

        $results += New-AuditResult `
            -CheckID 'WS-AV-03' -Name 'Windows Defender Tamper Protection' -Category 'Endpoint Protection' `
            -Severity 'High' `
            -Status $(if ($tamperProtection) { 'Pass' } else { 'Warning' }) `
            -CurrentValue $(if ($tamperProtection) { 'Enabled' } else { 'Disabled' }) `
            -ExpectedValue 'Enabled' `
            -Description 'Tamper Protection prevents unauthorized changes to Windows Defender settings by malware or users.' `
            -BusinessImpact 'Without Tamper Protection, malware can disable Windows Defender through registry or policy changes before executing its payload, removing the last line of defense.' `
            -Remediation 'Enable via Windows Security app > Virus & threat protection settings > Tamper Protection = On. Or via Intune/Endpoint Manager for managed devices.' `
            -Evidence "Get-MpComputerStatus: IsTamperProtected = $tamperProtection"

    } catch {
        $results += New-AuditResult `
            -CheckID 'WS-AV-ERR' -Name 'Windows Defender Status Check' -Category 'Endpoint Protection' `
            -Severity 'High' -Status 'Error' `
            -CurrentValue 'Unable to query' -ExpectedValue 'Enabled' `
            -Description 'Could not retrieve Windows Defender status.' `
            -BusinessImpact 'Unknown AV state may indicate Defender is disabled or replaced by unverified third-party AV.' `
            -Remediation 'Verify antivirus solution is installed, running, and up to date. Check Get-MpComputerStatus output.' `
            -Evidence "Error: $($_.Exception.Message)"
    }

    return $results
}

function Invoke-WorkstationChecks {
    $results = @()

    $os = $null
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch {}
    $caption = if ($os) { [string]$os.Caption } else { '' }
    $productType = if ($os) { [int]$os.ProductType } else { 0 }
    $isWorkstation = ($productType -eq 1)
    $isWin10or11 = ($caption -match 'Windows 10' -or $caption -match 'Windows 11')

    $results += New-AuditResult `
        -CheckID 'WS-WKST-01' -Name 'Windows 10/11 Workstation Detected' -Category 'Workstation Baseline' `
        -Severity 'Info' `
        -Status $(if ($isWorkstation -and $isWin10or11) { 'Pass' } elseif ($isWorkstation) { 'Warning' } else { 'Info' }) `
        -CurrentValue $(if ($caption) { $caption } else { 'Unknown' }) -ExpectedValue 'Windows 10 or Windows 11 (Workstation)' `
        -Description 'Identifies whether this system is a Windows 10/11 workstation so workstation-focused baseline checks can be applied.' `
        -BusinessImpact 'Applying server benchmarks to workstations can produce misleading results. Workstation baselines focus on endpoint hardening (BitLocker, UAC, SMBv1 removal, etc.).' `
        -Remediation 'If this is a workstation, apply CIS Windows 10/11 benchmarks or enterprise endpoint hardening baselines (Intune/GPO).' `
        -Evidence "Win32_OperatingSystem: Caption='$caption', ProductType=$productType (1=Workstation)"

    if (-not $isWorkstation) { return $results }

    $uac = Get-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA'
    $results += New-AuditResult `
        -CheckID 'WS-WKST-02' -Name 'User Account Control (UAC) Enabled' -Category 'Workstation Baseline' `
        -Severity 'High' `
        -Status $(if ($uac -eq 1) { 'Pass' } else { 'Fail' }) `
        -CurrentValue "EnableLUA=$uac" -ExpectedValue 'EnableLUA=1' `
        -Description 'UAC reduces the risk of silent privilege escalation by requiring consent for administrative actions.' `
        -BusinessImpact 'With UAC disabled, malware and users can elevate privileges more easily, increasing the impact of compromise.' `
        -Remediation 'Enable UAC: set EnableLUA to 1 and reboot. Configure via GPO: Security Options > User Account Control settings.' `
        -Evidence "Registry HKLM:\\...\\Policies\\System EnableLUA = $uac"

    $smb1State = $null
    $smb1Evidence = $null
    try {
        $feat = Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction Stop
        $smb1State = $feat.State
        $smb1Evidence = "Get-WindowsOptionalFeature SMB1Protocol: State=$smb1State"
    } catch {
        $smb1Reg = Get-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -Name 'SMB1'
        $smb1Evidence = "Fallback registry check: LanmanServer\\Parameters SMB1=$smb1Reg"
        if ($smb1Reg -eq 0) { $smb1State = 'Disabled' } elseif ($smb1Reg -eq 1) { $smb1State = 'Enabled' } else { $smb1State = 'Unknown' }
    }
    $results += New-AuditResult `
        -CheckID 'WS-WKST-03' -Name 'SMBv1 Disabled' -Category 'Workstation Baseline' `
        -Severity 'Critical' `
        -Status $(if ($smb1State -eq 'Disabled' -or $smb1State -eq 'DisabledWithPayloadRemoved') { 'Pass' } elseif ($smb1State -eq 'Enabled') { 'Fail' } else { 'Warning' }) `
        -CurrentValue "SMB1Protocol=$smb1State" -ExpectedValue 'Disabled (payload removed if possible)' `
        -Description 'SMBv1 is obsolete and vulnerable (e.g., EternalBlue/WannaCry). It should be disabled/removed on endpoints.' `
        -BusinessImpact 'If SMBv1 is enabled, an attacker can exploit legacy SMB weaknesses for remote code execution and lateral movement.' `
        -Remediation 'Disable/Remove SMBv1: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart. Ensure legacy devices are updated before removal.' `
        -Evidence $smb1Evidence

    $bitlockerStatus = 'Unknown'
    $bitlockerEvidence = 'Unable to query'
    try {
        $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
        $bitlockerStatus = [string]$bl.ProtectionStatus
        $bitlockerEvidence = "Get-BitLockerVolume $($env:SystemDrive): ProtectionStatus=$bitlockerStatus, VolumeStatus=$($bl.VolumeStatus)"
    } catch {
        $bitlockerEvidence = "Error: $($_.Exception.Message)"
    }
    $results += New-AuditResult `
        -CheckID 'WS-WKST-04' -Name 'BitLocker OS Drive Protection Enabled' -Category 'Workstation Baseline' `
        -Severity 'High' `
        -Status $(if ($bitlockerStatus -eq 'On') { 'Pass' } elseif ($bitlockerStatus -eq 'Off') { 'Fail' } else { 'Warning' }) `
        -CurrentValue "ProtectionStatus=$bitlockerStatus" -ExpectedValue 'On' `
        -Description 'BitLocker protects workstation data at rest in case of device loss or theft.' `
        -BusinessImpact 'Without disk encryption, an attacker with physical access can extract sensitive data and credentials offline.' `
        -Remediation 'Enable BitLocker on the OS drive and store recovery keys in a secure location (Azure AD/AD DS). Enforce via Intune or GPO.' `
        -Evidence $bitlockerEvidence

    return $results
}

function Invoke-WindowsServerAudit {
    Write-Verbose "Starting Windows Server CIS Audit..."

    $allResults = @()
    $allResults += Invoke-AccountPolicyChecks
    $allResults += Invoke-AccountLockoutChecks
    $allResults += Invoke-FirewallChecks
    $allResults += Invoke-AuditPolicyChecks
    $allResults += Invoke-SecurityOptionsChecks
    $allResults += Invoke-CredentialGuardCheck
    $allResults += Invoke-WindowsUpdateCheck
    $allResults += Invoke-WindowsDefenderCheck
    $allResults += Invoke-WorkstationChecks

    return $allResults
}

Export-ModuleMember -Function Invoke-WindowsServerAudit, New-AuditResult

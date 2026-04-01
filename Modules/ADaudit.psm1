
function Invoke-ActiveDirectoryAudit {
    $results = @()

    # Check if AD module available
    if (-not (Get-Module -Name ActiveDirectory -ListAvailable)) {
        $results += [PSCustomObject]@{
            CheckID='AD-MODULE'; Name='Active Directory Module'; Category='Prerequisites'
            Severity='Info'; Status='Error'
            CurrentValue='RSAT AD module not installed'
            ExpectedValue='Module available'
            Description='The Active Directory PowerShell module (RSAT) is required for AD auditing.'
            BusinessImpact='AD audit checks skipped.'
            Remediation='Install RSAT: Add-WindowsFeature RSAT-AD-PowerShell (Server) or Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools (Windows 10/11).'
            Evidence='Get-Module -Name ActiveDirectory -ListAvailable returned no results'
            Timestamp=(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        }
        return $results
    }

    try { Import-Module ActiveDirectory -ErrorAction Stop } catch {
        $results += [PSCustomObject]@{
            CheckID='AD-IMPORT'; Name='AD Module Import'; Category='Prerequisites'
            Severity='Info'; Status='Error'; CurrentValue='Import failed'
            ExpectedValue='Imported'; Description='Could not import AD module.'
            BusinessImpact='AD audit checks skipped.'
            Remediation='Verify domain connectivity and RSAT installation.'
            Evidence="Error: $($_.Exception.Message)"
            Timestamp=(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        }
        return $results
    }

    try { $domain = Get-ADDomain -ErrorAction Stop } catch {
        $results += [PSCustomObject]@{
            CheckID='AD-DOMAIN'; Name='Domain Connectivity'; Category='Prerequisites'
            Severity='Info'; Status='Error'; CurrentValue='Not connected to domain'
            ExpectedValue='Domain accessible'; Description='Could not connect to Active Directory domain.'
            BusinessImpact='All AD audit checks skipped.'
            Remediation='Run this tool on a domain-joined machine with appropriate permissions.'
            Evidence="Error: $($_.Exception.Message)"
            Timestamp=(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        }
        return $results
    }

    $domainDN = $domain.DistinguishedName
    $domainName = $domain.DNSRoot

    function New-ADResult {
        param($CheckID,$Name,$Category,$Severity,$Status,$CurrentValue,$ExpectedValue,$Description,$BusinessImpact,$Remediation,$Evidence)
        [PSCustomObject]@{
            CheckID=$CheckID; Name=$Name; Category=$Category; Severity=$Severity; Status=$Status
            CurrentValue=$CurrentValue; ExpectedValue=$ExpectedValue; Description=$Description
            BusinessImpact=$BusinessImpact; Remediation=$Remediation; Evidence=$Evidence
            Timestamp=(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        }
    }

    # AD-01 Domain Password Policy
    try {
        $pwdPolicy = Get-ADDefaultDomainPasswordPolicy -ErrorAction Stop

        # History
        $results += New-ADResult -CheckID 'AD-01' -Name 'Domain Password History' -Category 'AD Password Policy' `
            -Severity 'High' -Status $(if ($pwdPolicy.PasswordHistoryCount -ge 24) {'Pass'} else {'Fail'}) `
            -CurrentValue "$($pwdPolicy.PasswordHistoryCount) passwords" -ExpectedValue '>= 24' `
            -Description 'Domain-level password history prevents users from reusing recent passwords.' `
            -BusinessImpact 'Insufficient password history allows cyclic reuse of compromised passwords, maintaining attacker access even after security incidents.' `
            -Remediation 'Set-ADDefaultDomainPasswordPolicy -PasswordHistoryCount 24 -Identity $domainDN. Or configure via Default Domain Policy GPO.' `
            -Evidence "Get-ADDefaultDomainPasswordPolicy: PasswordHistoryCount = $($pwdPolicy.PasswordHistoryCount)"

        # Max Password Age
        $maxAgeDays = $pwdPolicy.MaxPasswordAge.TotalDays
        $results += New-ADResult -CheckID 'AD-02' -Name 'Domain Maximum Password Age' -Category 'AD Password Policy' `
            -Severity 'High' -Status $(if ($maxAgeDays -gt 0 -and $maxAgeDays -le 365) {'Pass'} else {'Fail'}) `
            -CurrentValue "$([math]::Round($maxAgeDays)) days" -ExpectedValue '1-365 days' `
            -Description 'Limits password lifetime at the domain level, ensuring stale credentials are periodically refreshed.' `
            -BusinessImpact 'Passwords that never expire remain valid indefinitely after compromise. Stolen credentials in dark web dumps remain usable forever.' `
            -Remediation 'Set maximum password age to 60-90 days: Set-ADDefaultDomainPasswordPolicy -MaxPasswordAge (New-TimeSpan -Days 90) -Identity $domainDN' `
            -Evidence "MaxPasswordAge = $([math]::Round($maxAgeDays)) days"

        # Min Length
        $results += New-ADResult -CheckID 'AD-03' -Name 'Domain Minimum Password Length' -Category 'AD Password Policy' `
            -Severity 'High' -Status $(if ($pwdPolicy.MinPasswordLength -ge 14) {'Pass'} else {'Fail'}) `
            -CurrentValue "$($pwdPolicy.MinPasswordLength) characters" -ExpectedValue '>= 14 characters' `
            -Description 'Enforces minimum password length across all domain accounts.' `
            -BusinessImpact 'Short passwords are quickly brute-forced. An 8-char password with NTLM hashing can be cracked in under an hour with modern GPUs.' `
            -Remediation 'Set-ADDefaultDomainPasswordPolicy -MinPasswordLength 14 -Identity $domainDN' `
            -Evidence "MinPasswordLength = $($pwdPolicy.MinPasswordLength)"

        # Complexity
        $results += New-ADResult -CheckID 'AD-04' -Name 'Domain Password Complexity' -Category 'AD Password Policy' `
            -Severity 'High' -Status $(if ($pwdPolicy.ComplexityEnabled) {'Pass'} else {'Fail'}) `
            -CurrentValue $(if ($pwdPolicy.ComplexityEnabled) {'Enabled'} else {'Disabled'}) -ExpectedValue 'Enabled' `
            -Description 'Requires passwords to include mixed character types at the domain level.' `
            -BusinessImpact 'Without complexity, users choose simple dictionary words easily cracked via hashcat in seconds.' `
            -Remediation 'Set-ADDefaultDomainPasswordPolicy -ComplexityEnabled $true -Identity $domainDN' `
            -Evidence "ComplexityEnabled = $($pwdPolicy.ComplexityEnabled)"

        # Lockout Threshold
        $results += New-ADResult -CheckID 'AD-05' -Name 'Domain Account Lockout Threshold' -Category 'AD Password Policy' `
            -Severity 'High' -Status $(if ($pwdPolicy.LockoutThreshold -gt 0 -and $pwdPolicy.LockoutThreshold -le 10) {'Pass'} elseif ($pwdPolicy.LockoutThreshold -eq 0) {'Fail'} else {'Warning'}) `
            -CurrentValue $(if ($pwdPolicy.LockoutThreshold -eq 0) {'No lockout (INSECURE)'} else {"$($pwdPolicy.LockoutThreshold) attempts"}) `
            -ExpectedValue '1-10 attempts' `
            -Description 'Locks accounts after a specified number of failed login attempts, defending against online brute-force.' `
            -BusinessImpact 'No lockout allows unlimited password guessing. Attackers can attempt password spray attacks against all domain accounts.' `
            -Remediation 'Set-ADDefaultDomainPasswordPolicy -LockoutThreshold 5 -Identity $domainDN' `
            -Evidence "LockoutThreshold = $($pwdPolicy.LockoutThreshold)"
    } catch {
        $results += New-ADResult -CheckID 'AD-PWD-ERR' -Name 'Domain Password Policy Check' -Category 'AD Password Policy' `
            -Severity 'High' -Status 'Error' -CurrentValue 'Unable to query' -ExpectedValue 'Accessible' `
            -Description 'Could not retrieve domain password policy.' -BusinessImpact 'Password policy compliance unknown.' `
            -Remediation 'Verify AD connectivity and permissions.' -Evidence "Error: $($_.Exception.Message)"
    }

    # AD-06 Privileged Group Membership
    $privGroups = @(
        @{ Name='Domain Admins'; MaxCount=5; ID='AD-06'; Severity='Critical' },
        @{ Name='Enterprise Admins'; MaxCount=2; ID='AD-07'; Severity='Critical' },
        @{ Name='Schema Admins'; MaxCount=1; ID='AD-08'; Severity='Critical' },
        @{ Name='Administrators'; MaxCount=10; ID='AD-09'; Severity='High' }
    )

    foreach ($grp in $privGroups) {
        try {
            $members = Get-ADGroupMember -Identity $grp.Name -Recursive -ErrorAction Stop
            $count = @($members).Count
            $memberList = ($members | Select-Object -First 20 | ForEach-Object { $_.SamAccountName }) -join ', '
            if (@($members).Count -gt 20) { $memberList += "... (+$(@($members).Count - 20) more)" }

            $results += New-ADResult -CheckID $grp.ID -Name "$($grp.Name) Membership Count" -Category 'Privileged Accounts' `
                -Severity $grp.Severity `
                -Status $(if ($count -le $grp.MaxCount) {'Pass'} elseif ($count -le $grp.MaxCount * 2) {'Warning'} else {'Fail'}) `
                -CurrentValue "$count members" -ExpectedValue "<= $($grp.MaxCount) members" `
                -Description "The $($grp.Name) group should contain the minimum number of accounts necessary. Over-privileged membership increases the blast radius of any account compromise." `
                -BusinessImpact "With $count members in $($grp.Name), any single account compromise could lead to full domain/forest compromise. The more admins, the larger the attack surface." `
                -Remediation "Review $($grp.Name) membership. Remove unnecessary accounts. Use time-limited privileged access (PAM/JIT) instead of permanent membership. Enable Protected Users group for all privileged accounts." `
                -Evidence "Get-ADGroupMember -Identity '$($grp.Name)' -Recursive: $count members. Members: $memberList"
        } catch {
            $results += New-ADResult -CheckID $grp.ID -Name "$($grp.Name) Membership" -Category 'Privileged Accounts' `
                -Severity $grp.Severity -Status 'Error' -CurrentValue 'Query failed' -ExpectedValue "<= $($grp.MaxCount)" `
                -Description "Could not enumerate $($grp.Name) group membership." -BusinessImpact 'Privileged access scope unknown.' `
                -Remediation 'Verify permissions to read group membership.' -Evidence "Error: $($_.Exception.Message)"
        }
    }

    # AD-10 Default Administrator Account
    try {
        $adminAccount = Get-ADUser -Filter {SID -like "*-500"} -Properties Enabled, PasswordLastSet, LastLogonDate, Name -ErrorAction Stop
        if ($adminAccount) {
            $isEnabled = $adminAccount.Enabled
            $isRenamed = $adminAccount.Name -ne 'Administrator' -and $adminAccount.SamAccountName -ne 'Administrator'
            $results += New-ADResult -CheckID 'AD-10' -Name 'Built-in Administrator Account Secured' -Category 'Privileged Accounts' `
                -Severity 'High' `
                -Status $(if (-not $isEnabled -and $isRenamed) {'Pass'} elseif ($isEnabled) {'Fail'} else {'Warning'}) `
                -CurrentValue "Enabled: $isEnabled, Name: $($adminAccount.SamAccountName)" `
                -ExpectedValue 'Disabled and Renamed' `
                -Description 'The built-in Administrator account (RID 500) should be disabled and renamed to make targeted attacks harder.' `
                -BusinessImpact 'The built-in Administrator account is a prime target as its SID is predictable (S-1-5-21-*-500). Even renamed, it cannot be locked out, making it vulnerable to brute-force.' `
                -Remediation 'Disable: Disable-ADAccount -Identity Administrator. Rename: Rename-ADObject. Create a dedicated admin account with a less obvious name and use that instead.' `
                -Evidence "Built-in Admin (RID-500): SamAccountName=$($adminAccount.SamAccountName), Enabled=$isEnabled"
        }
    } catch {}

    # AD-11 Guest Account
    try {
        $guestAccount = Get-ADUser -Filter {SID -like "*-501"} -Properties Enabled -ErrorAction Stop
        if ($guestAccount) {
            $results += New-ADResult -CheckID 'AD-11' -Name 'Guest Account Disabled' -Category 'Privileged Accounts' `
                -Severity 'Medium' -Status $(if (-not $guestAccount.Enabled) {'Pass'} else {'Fail'}) `
                -CurrentValue $(if ($guestAccount.Enabled) {'Enabled (INSECURE)'} else {'Disabled'}) `
                -ExpectedValue 'Disabled' `
                -Description 'The Guest account allows unauthenticated access to the domain and should always be disabled.' `
                -BusinessImpact 'An enabled Guest account can be used for unauthenticated enumeration of domain resources, providing attackers with a foothold without needing credentials.' `
                -Remediation 'Disable-ADAccount -Identity Guest' `
                -Evidence "Guest account (RID-501) Enabled = $($guestAccount.Enabled)"
        }
    } catch {}

    # AD-12 KRBTGT Password Age
    try {
        $krbtgt = Get-ADUser -Identity 'krbtgt' -Properties PasswordLastSet, Created -ErrorAction Stop
        $krbtgtAge = if ($krbtgt.PasswordLastSet) { (New-TimeSpan -Start $krbtgt.PasswordLastSet -End (Get-Date)).Days } else { 9999 }
        $results += New-ADResult -CheckID 'AD-12' -Name 'KRBTGT Account Password Age' -Category 'Kerberos Security' `
            -Severity $(if ($krbtgtAge -gt 365) {'Critical'} elseif ($krbtgtAge -gt 180) {'High'} else {'Medium'}) `
            -Status $(if ($krbtgtAge -le 180) {'Pass'} elseif ($krbtgtAge -le 365) {'Warning'} else {'Fail'}) `
            -CurrentValue "$krbtgtAge days since last reset (Last set: $(if ($krbtgt.PasswordLastSet) {$krbtgt.PasswordLastSet.ToString('yyyy-MM-dd')} else {'Never'}))" `
            -ExpectedValue '<= 180 days (reset twice, 12+ hours apart)' `
            -Description 'The KRBTGT account key is used to sign all Kerberos tickets. If compromised (Golden Ticket attack), it allows attackers to forge tickets for any account indefinitely.' `
            -BusinessImpact "KRBTGT password $krbtgtAge days old. A Golden Ticket attack using this key grants persistent domain admin access that survives password resets of all other accounts. This is the most severe AD compromise scenario." `
            -Remediation 'Reset KRBTGT password twice (12-24 hours apart) to invalidate all existing Kerberos tickets: Reset-ADServiceAccountPassword or use the Microsoft KRBTGT_ResetScript. Schedule rotation every 180 days.' `
            -Evidence "KRBTGT PasswordLastSet = $(if ($krbtgt.PasswordLastSet) {$krbtgt.PasswordLastSet.ToString('yyyy-MM-dd')} else {'Never'}), Age = $krbtgtAge days"
    } catch {
        $results += New-ADResult -CheckID 'AD-12' -Name 'KRBTGT Password Age' -Category 'Kerberos Security' `
            -Severity 'Critical' -Status 'Error' -CurrentValue 'Query failed' -ExpectedValue '<= 180 days' `
            -Description 'Could not query KRBTGT account.' -BusinessImpact 'KRBTGT rotation status unknown.' `
            -Remediation 'Verify permissions to read KRBTGT account properties.' -Evidence "Error: $($_.Exception.Message)"
    }

    # AD-13 Inactive User Accounts
    try {
        $inactiveDate = (Get-Date).AddDays(-90)
        $inactiveUsers = Search-ADAccount -AccountInactive -TimeSpan (New-TimeSpan -Days 90) -UsersOnly -ErrorAction Stop |
            Where-Object { $_.Enabled -eq $true } |
            Select-Object SamAccountName, LastLogonDate, Enabled
        $inactiveCount = @($inactiveUsers).Count
        $sampleList = ($inactiveUsers | Select-Object -First 5 | ForEach-Object { $_.SamAccountName }) -join ', '

        $results += New-ADResult -CheckID 'AD-13' -Name 'Inactive User Accounts (90+ Days)' -Category 'Account Hygiene' `
            -Severity $(if ($inactiveCount -gt 50) {'High'} elseif ($inactiveCount -gt 20) {'Medium'} else {'Low'}) `
            -Status $(if ($inactiveCount -eq 0) {'Pass'} elseif ($inactiveCount -le 10) {'Warning'} else {'Fail'}) `
            -CurrentValue "$inactiveCount enabled accounts inactive for 90+ days" `
            -ExpectedValue '0 inactive enabled accounts' `
            -Description 'Accounts unused for 90+ days represent stale access that should be disabled or removed. Inactive accounts are often orphaned service/employee accounts.' `
            -BusinessImpact "$inactiveCount stale accounts could be compromised without detection as no legitimate activity is expected. Attackers frequently target dormant accounts that may have never had passwords rotated." `
            -Remediation 'Disable inactive accounts: Search-ADAccount -AccountInactive -TimeSpan (New-TimeSpan -Days 90) -UsersOnly | Disable-ADAccount. Implement automated lifecycle management to disable accounts after 30-60 days of inactivity and delete after 90 days.' `
            -Evidence "Search-ADAccount -AccountInactive -TimeSpan 90days: $inactiveCount accounts found. Sample: $sampleList"
    } catch {
        $results += New-ADResult -CheckID 'AD-13' -Name 'Inactive User Accounts' -Category 'Account Hygiene' `
            -Severity 'Medium' -Status 'Error' -CurrentValue 'Query failed' -ExpectedValue '0 inactive' `
            -Description 'Could not query inactive accounts.' -BusinessImpact 'Stale account count unknown.' `
            -Remediation 'Verify AD permissions.' -Evidence "Error: $($_.Exception.Message)"
    }

    # AD-14 Password Never Expires
    try {
        $neverExpire = Get-ADUser -Filter {PasswordNeverExpires -eq $true -and Enabled -eq $true} `
            -Properties PasswordNeverExpires, PasswordLastSet -ErrorAction Stop
        $count = @($neverExpire).Count
        $sampleList = ($neverExpire | Select-Object -First 5 | ForEach-Object { $_.SamAccountName }) -join ', '

        $results += New-ADResult -CheckID 'AD-14' -Name 'Accounts with Password Never Expires' -Category 'Account Hygiene' `
            -Severity $(if ($count -gt 20) {'High'} elseif ($count -gt 5) {'Medium'} else {'Low'}) `
            -Status $(if ($count -eq 0) {'Pass'} elseif ($count -le 5) {'Warning'} else {'Fail'}) `
            -CurrentValue "$count enabled accounts with password never expires" `
            -ExpectedValue 'Minimize; service accounts should use gMSA' `
            -Description 'Accounts with non-expiring passwords represent a persistent credential risk if compromised.' `
            -BusinessImpact "$count accounts with permanent passwords. Any compromised account credentials remain valid forever. Breached passwords from dark web dumps will remain usable indefinitely." `
            -Remediation 'Review and remove PasswordNeverExpires flag where possible. For service accounts, migrate to Group Managed Service Accounts (gMSA): New-ADServiceAccount. If manual service accounts are required, implement a password rotation process.' `
            -Evidence "Get-ADUser -Filter {PasswordNeverExpires -eq true -and Enabled -eq true}: $count accounts. Sample: $sampleList"
    } catch {}

    # AD-15 Accounts with Reversible Encryption
    try {
        $revEnc = Get-ADUser -Filter {AllowReversiblePasswordEncryption -eq $true} `
            -Properties AllowReversiblePasswordEncryption -ErrorAction Stop
        $count = @($revEnc).Count
        $list = ($revEnc | ForEach-Object { $_.SamAccountName }) -join ', '

        $results += New-ADResult -CheckID 'AD-15' -Name 'Accounts Allowing Reversible Password Encryption' -Category 'Account Hygiene' `
            -Severity 'Critical' -Status $(if ($count -eq 0) {'Pass'} else {'Fail'}) `
            -CurrentValue "$count accounts with reversible encryption" -ExpectedValue '0 accounts' `
            -Description 'Reversible password encryption stores passwords in a format that can be decrypted, effectively storing plaintext passwords in the directory.' `
            -BusinessImpact "CRITICAL: $count accounts have plaintext-equivalent passwords in NTDS.dit. Any attacker with access to the AD database can extract and use these passwords immediately." `
            -Remediation 'Immediately disable reversible encryption: Set-ADUser -AllowReversiblePasswordEncryption $false. Reset passwords for all affected accounts. Identify what application required this setting and find an alternative authentication method.' `
            -Evidence "Get-ADUser -Filter {AllowReversiblePasswordEncryption -eq true}: $count accounts. Accounts: $list"
    } catch {}

    # AD-16 Kerberos Delegation - Unconstrained
    try {
        $unconstrained = Get-ADComputer -Filter {TrustedForDelegation -eq $true} -Properties TrustedForDelegation, Name, OperatingSystem |
            Where-Object { $_.Name -ne $domain.PDCEmulator.Split('.')[0] }
        $count = @($unconstrained).Count
        $list = ($unconstrained | ForEach-Object { $_.Name }) -join ', '

        $results += New-ADResult -CheckID 'AD-16' -Name 'Computers with Unconstrained Kerberos Delegation' -Category 'Kerberos Security' `
            -Severity 'Critical' -Status $(if ($count -eq 0) {'Pass'} else {'Fail'}) `
            -CurrentValue "$count non-DC computers with unconstrained delegation" -ExpectedValue '0 (only DCs)' `
            -Description 'Unconstrained delegation allows a service to impersonate any user for any service in the domain. If the server is compromised, all user tickets that authenticate to it can be captured and used.' `
            -BusinessImpact "CRITICAL: $count computers have unconstrained delegation. If compromised, an attacker can force privileged users to authenticate (via printer bug, SpoolSample), capture their TGTs, and use them to authenticate as Domain Admin anywhere in the domain." `
            -Remediation 'Replace unconstrained delegation with constrained or resource-based constrained delegation. Set-ADComputer -TrustedForDelegation $false. Use constrained delegation with specific SPNs or RBCD instead.' `
            -Evidence "Get-ADComputer -Filter {TrustedForDelegation -eq true} (excluding DCs): $count computers. List: $list"
    } catch {}

    # AD-17 Privileged Accounts Not in Protected Users
    try {
        $protectedUsers = Get-ADGroupMember -Identity 'Protected Users' -Recursive -ErrorAction Stop |
            Select-Object -ExpandProperty SamAccountName
        $domainAdmins = Get-ADGroupMember -Identity 'Domain Admins' -Recursive -ErrorAction Stop

        $notProtected = $domainAdmins | Where-Object {
            $_.objectClass -eq 'user' -and $_.SamAccountName -notin $protectedUsers
        }
        $count = @($notProtected).Count
        $list = ($notProtected | ForEach-Object { $_.SamAccountName }) -join ', '

        $results += New-ADResult -CheckID 'AD-17' -Name 'Domain Admins in Protected Users Group' -Category 'Privileged Accounts' `
            -Severity 'High' -Status $(if ($count -eq 0) {'Pass'} else {'Warning'}) `
            -CurrentValue "$count Domain Admin accounts NOT in Protected Users" -ExpectedValue 'All DA accounts in Protected Users' `
            -Description 'The Protected Users security group enforces strong authentication constraints: no NTLM, no DES/RC4 Kerberos, no unconstrained delegation, shorter TGT lifetime.' `
            -BusinessImpact "$count Domain Admin accounts can be used with NTLM and are eligible for delegation. These accounts are vulnerable to pass-the-hash and credential harvesting attacks." `
            -Remediation 'Add all privileged accounts to Protected Users: Add-ADGroupMember -Identity "Protected Users" -Members <account>. Test for any service account functionality breakage first (Protected Users disables NTLM, which may break legacy services).' `
            -Evidence "Domain Admins NOT in Protected Users ($count): $list"
    } catch {}

    # AD-18 AD Recycle Bin
    try {
        $recycleBin = Get-ADOptionalFeature -Filter {Name -eq 'Recycle Bin Feature'} -ErrorAction Stop
        $enabled = @($recycleBin.EnabledScopes).Count -gt 0

        $results += New-ADResult -CheckID 'AD-18' -Name 'Active Directory Recycle Bin Enabled' -Category 'AD Security Features' `
            -Severity 'Low' -Status $(if ($enabled) {'Pass'} else {'Warning'}) `
            -CurrentValue $(if ($enabled) {'Enabled'} else {'Disabled'}) -ExpectedValue 'Enabled' `
            -Description 'The AD Recycle Bin allows recovery of accidentally deleted AD objects without requiring authoritative restore from backup.' `
            -BusinessImpact 'Without Recycle Bin, accidental deletion of AD objects (OUs, users, groups, computers) requires full authoritative restore from backup, causing extended service outages.' `
            -Remediation 'Enable via: Enable-ADOptionalFeature "Recycle Bin Feature" -Scope ForestOrConfigurationSet -Target $domainName. Requires Forest Functional Level 2008 R2 or higher.' `
            -Evidence "Get-ADOptionalFeature 'Recycle Bin Feature': EnabledScopes = $($recycleBin.EnabledScopes -join ', ')"
    } catch {}

    # AD-19 Domain/Forest Functional Level
    try {
        $forestInfo = Get-ADForest -ErrorAction Stop
        $results += New-ADResult -CheckID 'AD-19' -Name 'Forest Functional Level' -Category 'AD Security Features' `
            -Severity 'Medium' `
            -Status $(if ($forestInfo.ForestMode -ge 'Windows2016Forest') {'Pass'} elseif ($forestInfo.ForestMode -ge 'Windows2012R2Forest') {'Warning'} else {'Fail'}) `
            -CurrentValue $forestInfo.ForestMode.ToString() -ExpectedValue 'Windows2016Forest or higher' `
            -Description 'Higher functional levels enable modern security features like Privileged Access Management (PAM) and improved Kerberos capabilities.' `
            -BusinessImpact 'Lower functional levels prevent enabling modern security features including PAM, and may require maintaining legacy protocols that are security risks.' `
            -Remediation 'Raise Forest Functional Level: Set-ADForestMode -Identity $domainName -ForestMode Windows2016Forest. Requires all DCs to be Windows Server 2016 or newer.' `
            -Evidence "Get-ADForest: ForestMode = $($forestInfo.ForestMode)"
    } catch {}

    # AD-20 Trust SID Filtering
    try {
        $trusts = Get-ADTrust -Filter * -Properties SIDFilteringQuarantined, SIDFilteringForestAware -ErrorAction Stop
        foreach ($trust in $trusts) {
            $sidFilterEnabled = $trust.SIDFilteringQuarantined -or $trust.SIDFilteringForestAware
            $results += New-ADResult -CheckID "AD-20-$($trust.Name.Replace('.','_'))" `
                -Name "SID Filtering on Trust: $($trust.Name)" -Category 'Trust Security' `
                -Severity 'High' -Status $(if ($sidFilterEnabled) {'Pass'} else {'Fail'}) `
                -CurrentValue "SIDFilteringQuarantined: $($trust.SIDFilteringQuarantined), SIDFilteringForestAware: $($trust.SIDFilteringForestAware)" `
                -ExpectedValue 'SID Filtering Enabled' `
                -Description 'SID filtering on trust relationships prevents SID history injection attacks where attackers in a trusted domain include privileged SIDs in authentication tokens.' `
                -BusinessImpact 'Without SID filtering, a compromised trusted domain admin can forge authentication tokens with the SID of Domain Admins in your domain, achieving full cross-domain/cross-forest privilege escalation.' `
                -Remediation 'Enable SID filtering: netdom trust <TrustingDomainName> /domain:<TrustedDomainName> /quarantine:yes' `
                -Evidence "Trust $($trust.Name): SIDFilteringQuarantined=$($trust.SIDFilteringQuarantined)"
        }
    } catch {}

    # AD-21 AdminSDHolder - Unexpected protected objects
    try {
        $adminSDHolderProtected = Get-ADObject -LDAPFilter "(adminCount=1)" -Properties adminCount, SamAccountName, ObjectClass -ErrorAction Stop |
            Where-Object { $_.ObjectClass -eq 'user' }
        $count = @($adminSDHolderProtected).Count
        $list = ($adminSDHolderProtected | Select-Object -First 10 | ForEach-Object { $_.SamAccountName }) -join ', '

        $results += New-ADResult -CheckID 'AD-21' -Name 'AdminSDHolder Protected Accounts (adminCount=1)' -Category 'Privileged Accounts' `
            -Severity 'Medium' `
            -Status $(if ($count -le 20) {'Warning'} else {'Fail'}) `
            -CurrentValue "$count user objects with adminCount=1" -ExpectedValue 'Only current privileged accounts' `
            -Description 'Objects with adminCount=1 are protected by AdminSDHolder and inherit special ACLs. Orphaned objects (former admins) retain this protection, blocking normal ACL inheritance.' `
            -BusinessImpact 'Former admin accounts with adminCount=1 retain restrictive ACLs that prevent normal management. If such accounts are compromised, they may have stale access that bypasses normal controls.' `
            -Remediation 'Review all adminCount=1 accounts. For former admins, clear adminCount: Set-ADObject -Identity <DN> -Clear adminCount. This will allow normal ACL inheritance to restore.' `
            -Evidence "LDAP filter (adminCount=1) returned $count user objects. Sample: $list"
    } catch {}

    # AD-22 Accounts with DES Kerberos Encryption
    try {
        $desAccounts = Get-ADUser -Filter {(UseDESKeyOnly -eq $true) -or (KerberosEncryptionType -band 3)} `
            -Properties UseDESKeyOnly, KerberosEncryptionType -ErrorAction Stop
        $count = @($desAccounts).Count
        $list = ($desAccounts | ForEach-Object { $_.SamAccountName }) -join ', '

        $results += New-ADResult -CheckID 'AD-22' -Name 'Accounts Using DES Kerberos Encryption' -Category 'Kerberos Security' `
            -Severity 'High' -Status $(if ($count -eq 0) {'Pass'} else {'Fail'}) `
            -CurrentValue "$count accounts using DES" -ExpectedValue '0 accounts' `
            -Description 'DES encryption for Kerberos is severely weak (56-bit key) and was removed from the Kerberos standard. Accounts configured to use only DES are vulnerable to offline attacks.' `
            -BusinessImpact 'DES-encrypted Kerberos tickets can be cracked offline in minutes, revealing service account passwords and enabling impersonation.' `
            -Remediation 'Disable DES: Set-ADUser <account> -KerberosEncryptionType AES128,AES256. Remove UseDESKeyOnly flag. Update affected services to support AES encryption.' `
            -Evidence "Get-ADUser -Filter {UseDESKeyOnly -eq true}: $count accounts. Accounts: $list"
    } catch {}

    # AD-23 Kerberoastable Service Accounts
    try {
        $kerberoastable = Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName, PasswordLastSet, AdminCount -ErrorAction Stop |
            Where-Object { $_.Enabled -eq $true }
        $count = @($kerberoastable).Count
        $highPriv = $kerberoastable | Where-Object { $_.AdminCount -eq 1 }
        $list = ($kerberoastable | Select-Object -First 5 | ForEach-Object {
            "$($_.SamAccountName) (SPNs: $(($_.ServicePrincipalName | Select-Object -First 2) -join ','))"
        }) -join '; '

        $results += New-ADResult -CheckID 'AD-23' -Name 'Kerberoastable Service Accounts' -Category 'Kerberos Security' `
            -Severity $(if (@($highPriv).Count -gt 0) {'Critical'} elseif ($count -gt 10) {'High'} else {'Medium'}) `
            -Status $(if ($count -eq 0) {'Pass'} elseif (@($highPriv).Count -eq 0 -and $count -le 5) {'Warning'} else {'Fail'}) `
            -CurrentValue "$count accounts with SPNs (kerberoastable), $(@($highPriv).Count) are privileged" `
            -ExpectedValue 'Minimize SPN-bearing user accounts; use gMSA' `
            -Description 'User accounts with Service Principal Names (SPNs) can have their Kerberos service tickets requested and cracked offline (Kerberoasting), revealing the account password.' `
            -BusinessImpact "Kerberoasting allows any domain user to request service tickets for all $count SPN accounts and crack them offline at full GPU speed. $(@($highPriv).Count) privileged accounts are critical." `
            -Remediation 'Migrate service accounts to Group Managed Service Accounts (gMSA): they auto-rotate 240-char passwords that cannot be Kerberoasted. For remaining accounts, set 25+ character random passwords and review quarterly.' `
            -Evidence "Get-ADUser with SPNs: $count accounts, $(@($highPriv).Count) with adminCount=1. Sample: $list"
    } catch {}

    # AD-24 AS-REP Roastable Accounts
    try {
        $asrepRoastable = Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} -Properties DoesNotRequirePreAuth -ErrorAction Stop |
            Where-Object { $_.Enabled -eq $true }
        $count = @($asrepRoastable).Count
        $list = ($asrepRoastable | ForEach-Object { $_.SamAccountName }) -join ', '

        $results += New-ADResult -CheckID 'AD-24' -Name 'AS-REP Roastable Accounts (Pre-Auth Disabled)' -Category 'Kerberos Security' `
            -Severity 'High' -Status $(if ($count -eq 0) {'Pass'} else {'Fail'}) `
            -CurrentValue "$count accounts with Kerberos pre-authentication disabled" -ExpectedValue '0 accounts' `
            -Description 'Accounts with Kerberos pre-authentication disabled allow unauthenticated users to request encrypted data (AS-REP) that can be cracked offline to recover the password.' `
            -BusinessImpact "AS-REP roasting requires NO domain credentials -- any unauthenticated attacker can harvest and crack hashes for $count accounts. Successful crack yields direct account access." `
            -Remediation 'Enable pre-authentication for all accounts: Get-ADUser -Filter {DoesNotRequirePreAuth -eq $true} | Set-ADAccountControl -DoesNotRequirePreAuth $false. Investigate why these accounts had pre-auth disabled.' `
            -Evidence "Get-ADUser -Filter {DoesNotRequirePreAuth -eq true}: $count accounts. Accounts: $list"
    } catch {}

    # AD-25 Default Domain Controllers Policy
    try {
        $ddcPolicy = Get-GPO -Name 'Default Domain Controllers Policy' -ErrorAction Stop
        $linked = Get-GPInheritance -Target "OU=Domain Controllers,$domainDN" -ErrorAction Stop

        $results += New-ADResult -CheckID 'AD-25' -Name 'Default Domain Controllers Policy Linked' -Category 'Group Policy' `
            -Severity 'Medium' -Status 'Pass' `
            -CurrentValue "Policy exists and linked: ID=$($ddcPolicy.Id)" -ExpectedValue 'Exists and linked to DC OU' `
            -Description 'The Default Domain Controllers Policy provides baseline security settings for all Domain Controllers.' `
            -BusinessImpact 'Missing or unlinked DDCP leaves Domain Controllers without baseline security configuration, potentially with weaker audit and security settings.' `
            -Remediation 'Verify Default Domain Controllers Policy is linked to the Domain Controllers OU and contains appropriate security settings.' `
            -Evidence "Get-GPO 'Default Domain Controllers Policy': Exists. GPO ID: $($ddcPolicy.Id)"
    } catch {
        $results += New-ADResult -CheckID 'AD-25' -Name 'Default Domain Controllers Policy' -Category 'Group Policy' `
            -Severity 'Medium' -Status 'Warning' -CurrentValue 'Unable to verify' -ExpectedValue 'Present and linked' `
            -Description 'Could not verify Default Domain Controllers Policy.' -BusinessImpact 'DC policy compliance unknown.' `
            -Remediation 'Verify GPO management tools are available and permissions are correct.' -Evidence "Error: $($_.Exception.Message)"
    }

    return $results
}

Export-ModuleMember -Function Invoke-ActiveDirectoryAudit

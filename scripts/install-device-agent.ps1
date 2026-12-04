<#
.SYNOPSIS
    Vista Platform Device Agent installer for Windows.

.DESCRIPTION
    Windows counterpart to install-device-agent.sh. Installs the device agent
    as a Windows service that starts on boot and restarts on failure, writes
    its configuration readable by Administrators and SYSTEM only, starts it,
    and waits for the agent to enroll itself with the platform.

    The installer does not register the agent: the agent enrolls itself on
    first start with the registration key in its configuration. Re-running the
    installer with no key, or with the key it enrolled with, keeps the agent's
    enrollment and replaces only the binary, which is how to upgrade it. A
    different key is a fresh enrollment.

    Run it from the directory that holds the device agent: device-agent.exe
    from the release package, or the release file
    vista-device-agent_<version>_windows_<arch>.exe as downloaded.

.EXAMPLE
    .\install-device-agent.ps1 -Url https://vista.example.com -KeyStdin

    Prompts for the registration key, so it does not appear on the command
    line or in the process list. -Url is the address of your own Vista
    Platform console, as shown in your browser.

.EXAMPLE
    $env:VISTA_REGISTRATION_KEY = "REG-..."; .\install-device-agent.ps1 -Url https://vista.example.com

.EXAMPLE
    .\install-device-agent.ps1 -Url https://vista.example.com -Key REG-... -CaFingerprint 3f9a...

    For a platform whose certificate is signed by a private CA this host does
    not trust: the agent pins the platform's CA only if it has this SHA-256
    fingerprint.

.EXAMPLE
    .\install-device-agent.ps1 -CheckDependencies

    Checks that the agent binary runs on this host, then exits. Needs neither
    Administrator rights nor a key.

.EXAMPLE
    .\install-device-agent.ps1

    Upgrades an enrolled agent in place: no key or URL needed.

.EXAMPLE
    .\install-device-agent.ps1 -Uninstall

    Stops and deletes the service and deletes the install directory, which
    holds the configuration, certificates and private key. Uninstalling the
    device agent from Windows' installed apps (Settings -> Apps -> Installed apps, or
    Control Panel -> Programs and Features) runs the same thing.

.NOTES
    Must be run from an elevated (Administrator) PowerShell session, except
    with -CheckDependencies.
#>

[CmdletBinding()]
param(
    # Address of your own Vista Platform console, as shown in your browser.
    # Required on a first install; a re-run keeps the one in the config.
    [string]$Url = "",

    # Registration key minted in the console. A key on the command line is
    # visible to other users in the process list; prefer -KeyStdin or the
    # VISTA_REGISTRATION_KEY environment variable.
    [string]$Key = "",

    # Read the registration key from standard input (the first line) when it
    # is redirected, otherwise prompt for it without echoing it.
    [switch]$KeyStdin,

    # Expected SHA-256 fingerprint of the platform's CA certificate, for a
    # platform whose certificate this host does not already trust.
    [string]$CaFingerprint = "",

    # Install location. The service, its configuration and its data live here.
    [string]$InstallDir = "$env:ProgramFiles\VistaDeviceAgent",

    # Check that the agent binary runs on this host, then exit.
    [switch]$CheckDependencies,

    # Stop and delete the service, and delete the install directory.
    [switch]$Uninstall,

    # With -Uninstall, keep the window open until Enter is pressed. The entry
    # in Windows' installed apps passes it, so the result can be read.
    [switch]$FromInstalledApps
)

$ErrorActionPreference = "Stop"
$ServiceName = "VistaDeviceAgent"
$ServiceDisplay = "Vista Platform Device Agent"
$UrlHelp = "the address of your own Vista Platform console, as shown in your browser (for example -Url https://vista.example.com)"

function Write-Info  { param($m) Write-Host "[INFO]  $m" -ForegroundColor Green }
function Write-Warn  { param($m) Write-Host "[WARN]  $m" -ForegroundColor Yellow }
function Write-Err   { param($m) Write-Host "[ERROR] $m" -ForegroundColor Red }

#region agent-config
# Shared with cmd/device-agent/installer_config_ps1_test.go, which runs these
# functions under PowerShell against the agent's own config loader and writer.

# The binary's name in the release package (and once installed), and the
# release's own name for the loose download.
$InstalledBinaryName = "device-agent.exe"
$ReleaseBinaryPattern = "vista-device-agent_*_windows_*.exe"

# Single-quoted YAML scalar: backslashes are literal, a quote is doubled, and a
# "#" or ": " in a value cannot break the file.
function ConvertTo-YamlScalar([string]$v) { "'" + $v.Replace("'", "''") + "'" }

# The configuration the installer writes. It leaves the agent unenrolled: the
# agent enrolls itself with the key on first start and rewrites this file with
# its agent ID. The data path is inside the install directory.
function New-AgentConfigText([string]$url, [string]$key, [string]$dataDir) {
    @"
# Vista Platform Device Agent configuration (generated by install-device-agent.ps1)
platform_url: $(ConvertTo-YamlScalar $url)
registration_key: $(ConvertTo-YamlScalar $key)
poll_interval: 30s
data_path: $(ConvertTo-YamlScalar $dataDir)
"@
}

# Value of a top-level `key: value` line in the agent config. The installer
# writes single-quoted values and the agent rewrites them double-quoted; both
# are decoded.
function Get-ConfigValue([string]$path, [string]$key) {
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    $line = Get-Content -LiteralPath $path | Where-Object { $_ -match "^${key}:" } | Select-Object -First 1
    if (-not $line) { return $null }
    $v = ($line -replace "^${key}:\s*", '').Trim()
    if ($v.Length -ge 2 -and $v.StartsWith('"') -and $v.EndsWith('"')) {
        return $v.Substring(1, $v.Length - 2).Replace('\"', '"').Replace('\\', '\')
    }
    if ($v.Length -ge 2 -and $v.StartsWith("'") -and $v.EndsWith("'")) {
        return $v.Substring(1, $v.Length - 2).Replace("''", "'")
    }
    return $v
}

function Get-KeySha256([string]$value) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($value))) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

# True when the config at $path records that this host enrolled with $key:
# the key itself (until the platform has issued the per-agent secret that
# replaces it) or its SHA-256 fingerprint, which is all the agent keeps after.
# True when the config at $path records an enrolled agent.
function Test-Enrolled([string]$path) {
    $uuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    return ((Get-ConfigValue $path 'agent_id') -match $uuidPattern)
}

# The fingerprint as the agent compares it (shared/certificates): case, an
# optional sha256: prefix and separators do not matter. $null unless exactly
# 64 hexadecimal digits remain.
function ConvertTo-CaFingerprint([string]$value) {
    $normalized = ($value.Trim().ToLowerInvariant() -replace '^sha256:', '') -replace '[:\s-]', ''
    if ($normalized -notmatch '^[0-9a-f]{64}$') { return $null }
    return $normalized
}

function Test-EnrolledWithKey([string]$path, [string]$key) {
    $uuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    if (-not ((Get-ConfigValue $path 'agent_id') -match $uuidPattern)) { return $false }
    if ((Get-ConfigValue $path 'registration_key') -eq $key) { return $true }
    return ((Get-ConfigValue $path 'registration_key_sha256') -eq (Get-KeySha256 $key))
}

# The agent binary beside this script: the name the release package uses, or
# exactly one file with the release's own name, as downloaded.
function Find-AgentBinary([string]$dir) {
    $installed = Join-Path $dir $InstalledBinaryName
    if (Test-Path -LiteralPath $installed -PathType Leaf) { return $installed }
    $released = @(Get-ChildItem -LiteralPath $dir -Filter $ReleaseBinaryPattern -File -ErrorAction SilentlyContinue)
    if ($released.Count -eq 1) { return $released[0].FullName }
    if ($released.Count -gt 1) {
        throw "Found $($released.Count) files named $ReleaseBinaryPattern in $dir ($(($released | ForEach-Object { $_.Name }) -join ', ')). Keep the one for this host, or rename it to $InstalledBinaryName."
    }
    throw "No device agent binary in $dir. Put $InstalledBinaryName (from the release package) or the downloaded $ReleaseBinaryPattern next to this script."
}
#endregion agent-config

#region service-config
# Points the service at $PathName and makes it start on boot, then reads both
# back and throws unless they took. Windows PowerShell 5.1 mangles the quotes
# embedded in an argument to a native program, so the
# `sc.exe config <name> binPath= "<path with quotes>"` this replaced printed its
# usage text and changed nothing, unnoticed: a re-run never re-enabled a
# service the installer had disabled, and a new command line never reached an
# existing service. Win32_Service.Change takes the path as data, not as a
# command line. $Get and $Change stand in for Win32_Service in tests
# (scripts/install-*-ps1 tests); the read-back is what makes a no-op fail.
function Set-ServiceStartup {
    param(
        [string]$Name,
        [string]$PathName,
        [scriptblock]$Get = { param($n) Get-CimInstance -ClassName Win32_Service -Filter "Name='$n'" },
        [scriptblock]$Change = {
            param($svc, $path)
            (Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{ PathName = $path; StartMode = 'Automatic' }).ReturnValue
        }
    )
    $svc = & $Get $Name
    if (-not $svc) { throw "Service $Name does not exist." }
    $rc = & $Change $svc $PathName
    if ($rc -ne 0) { throw "Could not reconfigure service ${Name}: Win32_Service.Change returned $rc." }
    $after = & $Get $Name
    if ("$($after.PathName)" -ne $PathName -or "$($after.StartMode)" -ne 'Auto') {
        throw "Service $Name was not reconfigured: it runs '$($after.PathName)' and starts '$($after.StartMode)'; the installer set '$PathName' and Auto."
    }
}
#endregion service-config

# --- Layout ----------------------------------------------------------------
$DataDir    = Join-Path $InstallDir "data"
$ConfigPath = Join-Path $InstallDir "device-agent.yaml"
# The agent writes its log here when it runs as a service (stderr goes nowhere
# under the Service Control Manager); it rotates at 10 MB to device-agent.log.1.
$LogFile    = Join-Path $DataDir "logs\device-agent.log"
$uuidPattern = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

# True when the service exists. Get-Service exists on Windows only.
function Test-ServiceInstalled([string]$name) {
    try { return [bool](Get-Service -Name $name -ErrorAction SilentlyContinue) } catch { return $false }
}

function Assert-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Err "This installer must be run from an elevated (Administrator) PowerShell session."
        exit 1
    }
}

#region installed-apps
# The entry in Windows' list of installed apps (Settings -> Apps -> Installed
# apps; Control Panel -> Programs and Features), so the device agent can be removed
# from there. The entry runs the copy of this installer kept in the install
# directory, with -Uninstall. That directory is writable by Administrators and
# SYSTEM only, so the script Windows runs elevated cannot be replaced by
# another user. It cannot be read without elevation either, which is why the
# entry's command elevates first and opens the script second.
$AppsDisplayName = "Vista Platform Device Agent"
$AppsPublisher = "Vista Security"
$AppsAboutUrl = "https://github.com/VistaSecurity/VistaPlatform-Agents"
$InstalledScriptName = "install-device-agent.ps1"
# Windows PowerShell by its full path: it is on every supported Windows, and a
# name alone would be looked up on the PATH of whoever clicks Uninstall.
$WindowsPowerShell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
# The native view and the 32-bit view: an entry written from a 32-bit
# PowerShell lands in the second, and -Uninstall removes it from both.
$UninstallKeyRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)

# The command Windows runs for Uninstall. The outer PowerShell only asks for
# elevation (the UAC prompt) and starts the inner one, which runs the
# installed script. Inside -Command "..." a double quote is written \" and,
# inside the single-quoted argument list, an apostrophe is doubled.
function Get-AppsUninstallCommand([string]$powershell, [string]$scriptPath, [string]$installDir) {
    # A path ending in a backslash would escape its closing quote.
    $dir = $installDir.TrimEnd('\')
    $inner = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`" -Uninstall -FromInstalledApps -InstallDir `"$dir`""
    $argumentList = $inner.Replace("'", "''").Replace('"', '\"')
    return "`"$powershell`" -NoProfile -Command `"Start-Process -FilePath '$($powershell.Replace("'", "''"))' -Verb RunAs -ArgumentList '$argumentList'`""
}

# What the entry shows. Integers are written as DWORD, the rest as strings.
function Get-AppsEntryValues([string]$version, [string]$installDir, [string]$binaryPath, [string]$uninstallCommand) {
    $sizeKb = 0
    if (Test-Path -LiteralPath $binaryPath) { $sizeKb = [int][math]::Ceiling((Get-Item -LiteralPath $binaryPath).Length / 1024) }
    return [ordered]@{
        DisplayName     = $AppsDisplayName
        DisplayVersion  = $version
        Publisher       = $AppsPublisher
        InstallLocation = $installDir
        DisplayIcon     = $binaryPath
        UninstallString = $uninstallCommand
        URLInfoAbout    = $AppsAboutUrl
        InstallDate     = (Get-Date -Format 'yyyyMMdd')
        EstimatedSize   = $sizeKb
        NoModify        = 1
        NoRepair        = 1
    }
}

# Writes the entry, then reads it back and throws unless it took. $Write and
# $Read stand in for the registry in tests (scripts/install-*-ps1 tests).
function Register-InstalledApp {
    param(
        [string]$Name,
        [System.Collections.IDictionary]$Values,
        [scriptblock]$Write = {
            param($key, $values)
            if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
            foreach ($n in $values.Keys) {
                $type = if ($values[$n] -is [int]) { 'DWord' } else { 'String' }
                New-ItemProperty -LiteralPath $key -Name $n -Value $values[$n] -PropertyType $type -Force | Out-Null
            }
        },
        [scriptblock]$Read = { param($key) Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue }
    )
    $key = "$($UninstallKeyRoots[0])\$Name"
    & $Write $key $Values
    $after = & $Read $key
    foreach ($n in 'DisplayName', 'DisplayVersion', 'UninstallString') {
        if ("$($after.$n)" -ne "$($Values[$n])") {
            throw "The entry $key was not written: $n reads '$($after.$n)'."
        }
    }
}

# Removes the entry from both views. True when there was one.
function Unregister-InstalledApp {
    param(
        [string]$Name,
        [scriptblock]$Exists = { param($key) Test-Path -LiteralPath $key },
        [scriptblock]$Remove = { param($key) Remove-Item -LiteralPath $key -Recurse -Force }
    )
    $found = $false
    foreach ($root in $UninstallKeyRoots) {
        $key = "$root\$Name"
        if (& $Exists $key) { & $Remove $key; $found = $true }
    }
    return $found
}
#endregion installed-apps

#region uninstall
# -Uninstall: stops and deletes the service, then deletes the install
# directory, which holds the configuration, the certificates and the private
# key. Needs Administrator and nothing else; on a host with nothing installed
# it removes nothing and succeeds. A directory that holds no device agent install
# is left in place, so a mistyped -InstallDir cannot delete it. The entry in
# Windows' installed apps goes last, so an uninstall that fails part-way can
# be started from there again.
function Exit-Uninstall([int]$code) {
    if ($FromInstalledApps) {
        Write-Host ""
        [void](Read-Host "Press Enter to close this window")
    }
    exit $code
}

function Invoke-Uninstall {
    Assert-Administrator
    $removed = 0
    if (Test-ServiceInstalled $ServiceName) {
        Write-Info "Stopping and removing the service '$ServiceName'..."
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        & sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Err "Could not delete the service $ServiceName (sc.exe delete exit $LASTEXITCODE). Nothing else was removed."
            Exit-Uninstall 1
        }
        Write-Info "Removed the service $ServiceName"
        $removed++
    }
    if (Test-Path -LiteralPath $InstallDir) {
        $ours = @($ConfigPath, (Join-Path $InstallDir $InstalledBinaryName)) | Where-Object { Test-Path -LiteralPath $_ }
        $empty = -not (Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue)
        if ($ours -or $empty) {
            # The stopped service may hold its binary for a moment longer.
            for ($i = 1; $i -le 10; $i++) {
                try { Remove-Item -LiteralPath $InstallDir -Recurse -Force; break }
                catch {
                    if ($i -eq 10) { Write-Err "Could not remove ${InstallDir}: $($_.Exception.Message)"; Exit-Uninstall 1 }
                    Start-Sleep -Seconds 1
                }
            }
            Write-Info "Removed $InstallDir (configuration, certificates and private key)"
            $removed++
        } else {
            Write-Warn "Left $InstallDir in place: it does not hold a device agent install. Remove it by hand if it is one."
        }
    }
    if (Unregister-InstalledApp $ServiceName) {
        Write-Info "Removed '$AppsDisplayName' from Windows' installed apps"
        $removed++
    }
    if ($removed -eq 0) {
        Write-Info "Nothing to remove: the device agent is not installed on this host."
    } else {
        Write-Info "The device agent is uninstalled. It still appears in the console until you delete it there (Discovery -> Sensors & Agents)."
    }
    Exit-Uninstall 0
}
#endregion uninstall

if ($Uninstall) { Invoke-Uninstall }

# --- The binary runs on this host ------------------------------------------
# Running it proves it is a build for this architecture. -version exits before
# configuration or enrollment.
try {
    $BinarySource = Find-AgentBinary $PSScriptRoot
} catch {
    Write-Err $_.Exception.Message
    exit 1
}
$AgentVersion = $null
try {
    $versionOutput = @(& $BinarySource -version 2>$null)
    if ($LASTEXITCODE -eq 0 -and $versionOutput.Count -gt 0 -and "$($versionOutput[0])" -match ' v(\S+)$') { $AgentVersion = $Matches[1] }
} catch { }
if (-not $AgentVersion) {
    Write-Err "The device agent ($BinarySource) cannot run on this host. Installation stopped before anything was changed."
    Write-Err "Check that it is the Windows build for this host's architecture."
    exit 1
}
if ($CheckDependencies) {
    Write-Info "Device agent v$AgentVersion runs on this host."
    exit 0
}

# --- Arguments -------------------------------------------------------------
if ($KeyStdin) {
    if ([Console]::IsInputRedirected) {
        $Key = [Console]::In.ReadLine()
    } else {
        $secure = Read-Host -AsSecureString "Registration key"
        $Key = [System.Net.NetworkCredential]::new("", $secure).Password
    }
}
if ([string]::IsNullOrEmpty($Key) -and $env:VISTA_REGISTRATION_KEY) { $Key = $env:VISTA_REGISTRATION_KEY }
if ($null -ne $Key) { $Key = $Key.Trim() }
# A host with an install may be enrolled already and need no key or URL;
# whether it is enrolled is read as Administrator below.
$existingInstall = (Test-Path -LiteralPath $ConfigPath) -or (Test-ServiceInstalled $ServiceName)
if (([string]::IsNullOrWhiteSpace($Url) -or [string]::IsNullOrWhiteSpace($Key)) -and -not $existingInstall) {
    Write-Err "-Url and a registration key are required (-Key, -KeyStdin, or VISTA_REGISTRATION_KEY in the environment). -Url is $UrlHelp."
    Write-Host "  Example: .\install-device-agent.ps1 -Url https://vista.example.com -KeyStdin"
    exit 1
}
if ($CaFingerprint) {
    $normalized = ConvertTo-CaFingerprint $CaFingerprint
    if (-not $normalized) {
        Write-Err "-CaFingerprint must be a SHA-256 fingerprint: 64 hexadecimal characters (upper or lower case; colons and a sha256: prefix allowed)."
        exit 1
    }
    $CaFingerprint = $normalized
}

Assert-Administrator

# A host this key already enrolled keeps its identity, and so does one re-run
# with no key at all. Re-running the install (to upgrade the binary, or by
# mistake) must not discard the certificate and agent ID and send it back to
# enroll with a key it has already spent. A different key means a fresh
# enrollment. Nothing has changed yet.
$enrolled = Test-Enrolled $ConfigPath
if ([string]::IsNullOrWhiteSpace($Key) -and -not $enrolled) {
    Write-Err "-Url and a registration key are required: $ConfigPath does not record an enrolled agent."
    exit 1
}
$keepEnrollment = ($enrolled -and [string]::IsNullOrWhiteSpace($Key)) -or (Test-EnrolledWithKey $ConfigPath $Key)
# Without -Url, a host that has a config keeps the platform it names.
if ([string]::IsNullOrWhiteSpace($Url)) { $Url = Get-ConfigValue $ConfigPath 'platform_url' }
if ([string]::IsNullOrWhiteSpace($Url)) {
    Write-Err "-Url is required: $ConfigPath does not record a platform. It is $UrlHelp."
    exit 1
}

$maskedKey = if ([string]::IsNullOrEmpty($Key)) { "(none)" } elseif ($Key.Length -le 4) { "****" } else { "****" + $Key.Substring($Key.Length - 4) }

Write-Host ""
Write-Host "Vista Platform Device Agent Installer (Windows)" -ForegroundColor Cyan
Write-Host "===============================================" -ForegroundColor Cyan
Write-Info "Agent version : $AgentVersion"
Write-Info "Platform      : $Url"
Write-Info "Key           : $maskedKey"
Write-Info "Install dir   : $InstallDir"
if ($CaFingerprint) { Write-Info "CA fingerprint: $CaFingerprint" }
Write-Host ""

if ($keepEnrollment) {
    Write-Info "This host is already enrolled (agent $(Get-ConfigValue $ConfigPath 'agent_id')); keeping its identity and configuration."
}

# Stop a previous install: its binary cannot be replaced while it runs, and it
# must not rewrite the config while we replace it.
# Best effort: a service that will not stop keeps its binary locked, and the
# Copy-Item below then fails loudly.
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
}

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir | Out-Null

# --- Administrators and SYSTEM only ----------------------------------------
# The configuration holds the registration key until the agent redeems it, and
# data\certs holds the agent's private key. Program Files lets every user read
# what is under it, and the agent rewrites its config by replacing the file, so
# the protection is on the directory: inherited by everything created in it,
# then reset onto anything an earlier install left. SIDs, not names, so it
# works on a localised Windows: S-1-5-18 is SYSTEM, S-1-5-32-544 Administrators.
& icacls.exe $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /Q | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Err "Could not restrict $InstallDir to Administrators and SYSTEM (icacls exit $LASTEXITCODE). Nothing was written."
    exit 1
}
if (Get-ChildItem -LiteralPath $InstallDir -Force) {
    & icacls.exe (Join-Path $InstallDir "*") /reset /T /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Err "Could not reset the permissions under $InstallDir (icacls exit $LASTEXITCODE). Nothing was written."
        exit 1
    }
}

# A fresh enrollment must not inherit a previous agent's certificate.
if (-not $keepEnrollment) {
    $staleCerts = Join-Path $DataDir "certs"
    if (Test-Path -LiteralPath $staleCerts) { Remove-Item -Recurse -Force -LiteralPath $staleCerts }
}

Write-Info "Installing device agent binary..."
Copy-Item -Force -LiteralPath $BinarySource -Destination (Join-Path $InstallDir $InstalledBinaryName)

# --- Windows' installed apps -----------------------------------------------
# A copy of this installer stays in the install directory for the entry to
# run. Listed before the service starts: a device agent that then fails to enroll is
# still installed, and can still be removed from there.
$InstalledScript = Join-Path $InstallDir $InstalledScriptName
if ($PSCommandPath -ne $InstalledScript) {
    Copy-Item -Force -LiteralPath $PSCommandPath -Destination $InstalledScript
}
try {
    $uninstallCommand = Get-AppsUninstallCommand $WindowsPowerShell $InstalledScript $InstallDir
    Register-InstalledApp $ServiceName (Get-AppsEntryValues $AgentVersion $InstallDir (Join-Path $InstallDir $InstalledBinaryName) $uninstallCommand)
} catch {
    Write-Err "Could not list the device agent in Windows' installed apps: $($_.Exception.Message)"
    exit 1
}

# --- Configuration ---------------------------------------------------------
# The installer does NOT register the agent. The agent enrolls itself on first
# start: it generates its keypair locally (the private key never leaves the
# host), sends a CSR, and rewrites this file with the agent ID the platform
# accepted and the paths of the certificate it was issued.
if (-not $keepEnrollment) {
    Write-Info "Writing configuration to $ConfigPath"
    # UTF-8 without a BOM (Windows PowerShell's Out-File -Encoding utf8 adds one).
    [System.IO.File]::WriteAllText($ConfigPath, (New-AgentConfigText $Url $Key $DataDir), (New-Object System.Text.UTF8Encoding $false))
}

# --- Install + start the Windows service ----------------------------------
# Auto-start (survives a reboot) and restart-on-failure: the Windows
# equivalent of the systemd unit's WantedBy=multi-user.target and
# Restart=always.
Write-Info "Installing Windows service '$ServiceName'..."
$binPath = "`"$InstallDir\$InstalledBinaryName`" -config `"$ConfigPath`" -interactive=false"
if ($CaFingerprint) {
    # Pins the platform's CA on first start, verified against this
    # fingerprint; ignored once a CA is in the config.
    $binPath += " -ca-fingerprint $CaFingerprint"
}

$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
try {
    if ($existing) {
        Write-Warn "Service already exists - reconfiguring."
    } else {
        # A cmdlet, not a native command: it takes the path as data and
        # throws (ErrorActionPreference Stop) if it cannot create the service.
        New-Service -Name $ServiceName -DisplayName $ServiceDisplay `
            -BinaryPathName $binPath -StartupType Automatic `
            -Description "Vista Platform device interrogation agent" | Out-Null
    }
    # Both paths: an existing service may be Disabled (a rejected key does
    # that) or run an older command line; a new one is read back too.
    Set-ServiceStartup $ServiceName $binPath
} catch {
    Write-Err "Could not install the service: $($_.Exception.Message)"
    exit 1
}

# Restart on failure: reset the failure count daily, restart after 10s on each
# of the first three failures (the SCM repeats the last action for any later
# one). The failure flag makes the SCM act on the agent's own failure exit
# code too, which is how it honours a restart requested from the console.
# Neither argument list has a quote for Windows PowerShell 5.1 to mangle, but
# each exit status is still checked: without these the agent stays down after
# a crash or a console restart.
sc.exe failure $ServiceName reset= 86400 actions= restart/10000/restart/10000/restart/10000 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Err "Could not set the service's restart-on-failure actions (sc.exe failure exit $LASTEXITCODE)."
    exit 1
}
sc.exe failureflag $ServiceName 1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Err "Could not make the service restart after a failure exit (sc.exe failureflag exit $LASTEXITCODE)."
    exit 1
}

# Log lines this start wrote: everything past the log's current end. The
# agent keeps the file open, so share it for writing and for its rotation.
$logStartOffset = 0
if (Test-Path -LiteralPath $LogFile) { $logStartOffset = (Get-Item -LiteralPath $LogFile).Length }
function Get-NewLogText {
    if (-not (Test-Path -LiteralPath $LogFile)) { return "" }
    try {
        $stream = [System.IO.File]::Open($LogFile, 'Open', 'Read', 'ReadWrite, Delete')
        try {
            # A rotation since we started means the whole current file is new.
            if ($stream.Length -ge $logStartOffset) { [void]$stream.Seek($logStartOffset, 'Begin') }
            $reader = New-Object System.IO.StreamReader($stream, [System.Text.Encoding]::UTF8)
            return $reader.ReadToEnd()
        } finally { $stream.Dispose() }
    } catch { return "" }
}

Write-Info "Starting the device agent; it enrolls itself with the platform..."
# An agent that exits during startup (a rejected key does) makes Start-Service
# throw; the log says why, so carry on to the checks below.
$startError = $null
try {
    Start-Service -Name $ServiceName
} catch {
    $startError = $_.Exception.Message
}

# --- Wait for enrollment ---------------------------------------------------
# Enrollment is confirmed only by the agent itself: it rewrites agent_id with
# the ID the platform accepted. A running service is not an enrolled agent.
$timeoutSeconds = 90
Write-Info "Waiting up to ${timeoutSeconds}s for the agent to enroll..."
$agentId = $null
$rejected = $false
$deadline = (Get-Date).AddSeconds($timeoutSeconds)
while ((Get-Date) -lt $deadline) {
    $value = Get-ConfigValue $ConfigPath 'agent_id'
    if ($value -match $uuidPattern) { $agentId = $value; break }
    if ((Get-NewLogText) -match 'Registration was REJECTED|cannot store its enrollment') { $rejected = $true; break }
    Start-Sleep -Seconds 2
}

$svc = Get-Service -Name $ServiceName
if (-not $agentId) {
    Write-Host ""
    # The agent marks failures with these emoji. Built from code points: this
    # file has no BOM, so Windows PowerShell reads it as ANSI, not UTF-8.
    $failureMarks = "$([char]::ConvertFromUtf32(0x26D4))|$([char]::ConvertFromUtf32(0x274C))"
    (Get-NewLogText) -split "`r?`n" | Where-Object { $_ -match $failureMarks } |
        Select-Object -Last 8 | ForEach-Object { Write-Host "  $_" }
    Write-Host ""
    if ($rejected) {
        # A rejected key never succeeds; stop the service rather than leave the
        # SCM restarting it every 10 seconds. Disable first so a restart the
        # SCM has already queued cannot start it. Best effort: the install has
        # already failed and says so; a re-run re-enables it (Set-ServiceStartup).
        Set-Service -Name $ServiceName -StartupType Disabled -ErrorAction SilentlyContinue
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Write-Err "The agent could not enroll (see above). If the key was rejected it is invalid, expired, or already used."
        Write-Err "Generate a new key (Discovery -> Sensors & Agents -> Register -> Device agent) and re-run this installer with it."
        Write-Info "The device agent service has been stopped and disabled."
    } else {
        if ($startError) { Write-Err "Starting the service failed: $startError" }
        Write-Err "The agent did not enroll within ${timeoutSeconds}s (service status: $($svc.Status))."
        Write-Info "It keeps retrying; check that $Url is reachable from this host."
        Write-Info "Log: $LogFile"
    }
    exit 1
}
if ($svc.Status -ne 'Running') {
    Write-Err "The agent enrolled but the service is not running (status: $($svc.Status))."
    Write-Info "Log: $LogFile"
    exit 1
}

Write-Host ""
Write-Info "Device agent enrolled and running."
Write-Info "Agent ID      : $agentId"
Write-Info "Agent version : $AgentVersion"
Write-Info "Configuration : $ConfigPath"
Write-Host ""
Write-Host "Management:" -ForegroundColor Cyan
Write-Host "  Status:    Get-Service $ServiceName"
Write-Host "  Logs:      Get-Content -Tail 50 -Wait '$LogFile'"
Write-Host "  Events:    Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='$ServiceName'} -MaxEvents 20"
Write-Host "  Restart:   Restart-Service $ServiceName"
Write-Host "  Uninstall: Settings -> Apps -> Installed apps -> $AppsDisplayName"
Write-Host "             or: & '$InstalledScript' -Uninstall"
Write-Host ""
Write-Info "The agent polls for interrogation jobs. It appears under Discovery -> Sensors & Agents once its first heartbeat arrives."
